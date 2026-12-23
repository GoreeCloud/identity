#!/usr/bin/env python3
"""Rehearse the installation on a disposable GitHub-hosted machine, with the real host name.

Made-up people only. The name leads to this machine for the test's own browser,
so no visitor, public address or public certificate is involved.
"""
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
import identity  # noqa: E402
from access_token_fixture import test_service  # noqa: E402
from account_security_fixture import CODE, FORM, NEW_CODES, NEW_PASSKEY, NEW_PASSWORD, ONE_CODE, PASSKEY_BUTTON  # noqa: E402

HOST = "identity.goreecloud.com"
# The web server of this rehearsal, in the version that GoreeCloud runs.
CADDY = "docker.io/library/caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b"
WEB, FAMILY, OTHERS = "identity-rehearsal-web", "identity-rehearsal-family", "identity-rehearsal-others"
SUBNETS = {FAMILY: "10.213.77.0/24", OTHERS: "10.213.78.0/24"}
AT = f"/realms/{identity.SPACE}"
SIGNED_IN = 'a[href="/add-device"]'


def passed(text):
    print("PASS " + text, flush=True)


def docker(*args):
    return identity.run("docker", *args).strip()


def tool(*args, refused=None, source=False):
    """Run one command as the owner would."""
    script = HERE / "identity.py" if source else identity.HOME / "identity.py"
    done = subprocess.run([sys.executable, "-I", "-B", str(script), *map(str, args)], capture_output=True, text=True, timeout=1500)
    if refused is None:
        assert done.returncode == 0, (args[0], done.stdout[-600:], done.stderr[-2500:])
    else:
        assert done.returncode and refused in done.stderr and "Traceback" not in done.stderr, (args[0], refused, done.stdout[-600:], done.stderr[-900:])
    return done.stdout


def surroundings():
    return {"containers": sorted(docker("ps", "-a", "--format", "{{.Names}}").split()), "networks": sorted(docker("network", "ls", "--format", "{{.Name}}").split()),
            "listeners": sorted({line.split()[3] for line in identity.run("ss", "-ltnH").splitlines()})}


class WebServer:
    """The real web server with the generated part and its own private certificate authority."""

    def __init__(self, folder):
        (folder / "Caddyfile").write_text("{\n\tlocal_certs\n\tskip_install_trust\n\tadmin off\n}\n" + (identity.HOME / "identity.caddy").read_text())
        for name, subnet in SUBNETS.items():
            docker("network", "create", "--subnet", subnet, name)
        (folder / "Caddyfile").chmod(0o644)
        docker("run", "--detach", "--name", WEB, "--network", FAMILY, "--volume", f"{folder}/Caddyfile:/etc/caddy/Caddyfile:ro", CADDY)
        for name in (OTHERS, identity.NETWORK):
            docker("network", "connect", name, WEB)
        self.family, self.others = (docker("inspect", WEB, "--format", '{{(index .NetworkSettings.Networks "' + n + '").IPAddress}}') for n in (FAMILY, OTHERS))
        for _ in range(60):
            root = subprocess.run(["docker", "exec", WEB, "cat", "/data/caddy/pki/authorities/local/root.crt"], capture_output=True, text=True).stdout
            try:
                self.trust = ssl.create_default_context(cadata=root)
                with self.connect(self.family) as open_line:
                    leaf = open_line.getpeercert(True)
                break
            except (OSError, ValueError):
                time.sleep(0.5)
        else:
            raise AssertionError(docker("logs", "--tail", "20", WEB))
        self.certificate = folder / "leaf.crt"
        self.certificate.write_text(ssl.DER_cert_to_PEM_cert(leaf))

    def connect(self, address):
        return self.trust.wrap_socket(socket.create_connection((address, 443), 10), server_hostname=HOST)

    def ask(self, path, method="GET", body=None, headers=None, address=None):
        line = http.client.HTTPConnection(HOST)
        line.sock = self.connect(address or self.family)
        try:
            line.putrequest(method, path, skip_accept_encoding=True)
            for name, value in {"Content-Length": str(len(body or "")), **(headers or {})}.items():
                line.putheader(name, value)
            line.endheaders((body or "").encode() or None)
            answer = line.getresponse()
            return answer.status, answer.headers, answer.read().decode(errors="replace")
        finally:
            line.close()

    @staticmethod
    def remove():
        subprocess.run(["docker", "rm", "--force", "--volumes", WEB], capture_output=True)
        for name in SUBNETS:
            subprocess.run(["docker", "network", "rm", name], capture_output=True)


class Browsers:
    def __init__(self, service):
        self.service = service

    def ask(self, action, name, **values):
        answer = self.service.ask({"do": action, "name": name, **values})
        assert "error" not in answer, (action, name, values.get("selector"), answer)
        return answer

    def on(self, name, selector):
        seen = self.ask("wait", name, selector=selector)
        assert "timeout" not in seen, (selector, seen)
        return seen["text"]

    def press(self, name, selector, fields=None, text=None):
        self.ask("press", name, selector=selector, fields=fields or {}, **({"text": text} if text else {}))

    def visit(self, name, path="/"):
        self.ask("go", name, url=f"https://{HOST}{path}")

    def password(self, name, who, word):
        self.on(name, FORM)
        self.press(name, "#kc-login", {"#username": who, "#password": word})

    def second_step(self, name):
        """From the passkey request to the recovery code form. Returns the number of the wanted code."""
        self.on(name, "#try-another-way")
        assert self.ask("has", name, selector=PASSKEY_BUTTON)["found"]
        self.press(name, "#try-another-way")
        self.on(name, "#kc-select-credential-form")
        self.press(name, "[role=button]", text="ecovery")
        return int(re.search(r"#(\d+)", self.on(name, CODE))[1])

    def use_code(self, name, who, word, codes):
        self.password(name, who, word)
        self.press(name, "#kc-recovery-code-login-form [type=submit]", {CODE: codes[self.second_step(name) - 1]})

    def enroll(self, name, who):
        """The first sign-in, with only what the owner hands over."""
        note = identity.state("handover", who + ".txt")
        assert note.stat().st_mode & 0o777 == 0o600
        temporary, chosen = note.read_text().split("Temporary password: ")[1].strip(), secrets.token_urlsafe(24)
        note.unlink()
        self.ask("open", name, device=True)
        self.visit(name)
        self.password(name, who, temporary)
        self.on(name, NEW_PASSWORD)
        self.press(name, NEW_PASSWORD + " [type=submit]", {"[name=password-new]": chosen, "[name=password-confirm]": chosen})
        self.on(name, NEW_PASSKEY)
        self.press(name, NEW_PASSKEY)
        codes = ONE_CODE.findall(self.on(name, NEW_CODES))
        self.press(name, "#kcRecoveryCodesConfirmationCheck")
        self.press(name, "#saveRecoveryAuthnCodesBtn")
        assert "You are signed in" in self.on(name, SIGNED_IN)
        assert self.ask("passkeys", name) == {"count": 1, "sites": [HOST]}
        return chosen, codes

    def passkey_works(self, name, like):
        self.ask("open", name, like=like)
        self.visit(name)
        self.on(name, SIGNED_IN)

    def comes_back(self, name, like, limit=60):
        """After a database crash, the engine may first answer with an error from a lost connection."""
        began, attempt = time.monotonic(), 0
        while True:
            attempt += 1
            self.ask("open", f"{name} {attempt}", like=like)
            self.visit(f"{name} {attempt}")
            seen = self.ask("wait", f"{name} {attempt}", selector=SIGNED_IN, seconds=5)
            if "timeout" not in seen:
                return print(f"     {name}: signed in at attempt {attempt}, {time.monotonic() - began:.0f}s after it was ready again", flush=True)
            assert time.monotonic() - began < limit, seen


def check_entrance(web):
    for path in ("/", "/ready?code=x", "/resources/", AT + "/.well-known/openid-configuration", "/admin/realms"):
        assert web.ask(path, address=web.others)[::2] == (404, ""), path
    passed("someone outside the family network learns nothing")

    # Only the web port and the health port. In particular, no port for a cluster.
    table = docker("exec", f"{identity.PROJECT}-identity-1", "cat", "/proc/net/tcp", "/proc/net/tcp6")
    open_at = {line.split()[1] for line in table.splitlines() if line.split()[3] == "0A"}
    # An address that ends in 7F, in this notation, is the container's own loopback.
    ports = {int(at.split(":")[1], 16) for at in open_at if not at.split(":")[0].endswith("7F")}
    assert ports == {8080, 9000}, open_at

    status, _, body = web.ask(AT + "/.well-known/openid-configuration")
    found = json.loads(body)
    assert status == 200 and found["issuer"] == f"https://{HOST}{AT}"
    assert all(found[n].startswith(f"https://{HOST}{AT}/protocol/openid-connect/") for n in ("authorization_endpoint", "token_endpoint", "introspection_endpoint", "jwks_uri"))
    asset = AT + "/protocol/openid-connect/"
    for path in ("/admin/", "/admin/realms", "/admin/master/console/", "/realms/master", "/realms/master/.well-known/openid-configuration", "/realms/master/protocol/openid-connect/token",
                 AT, AT + "/account", AT + "/account/credentials", AT + "/clients-registrations/default", AT + "/broker/x/endpoint", "/health/ready", "/metrics", "/js/keycloak.js",
                 "/resources/../admin/realms", "/resources/%2e%2e/admin/realms", "/resources/..%2fadmin/realms", "/resources/..;/admin/realms", "/resources;/../admin/realms", "//admin/realms",
                 "/resources//../admin/realms", asset + "..%2f..%2f..%2f..%2fadmin/realms", asset + "%2e%2e/%2e%2e/%2e%2e/%2e%2e/admin/realms", asset + "../../account", AT + "/protocol/openid-connect/..;/..;/account"):
        for method in ("GET", "POST"):
            status, _, body = web.ask(path, method)
            # The administration interface answers 401 when it is reached at all.
            assert status in (400, 404, 405) and "realm" not in body.lower(), (method, path, status, body[:200])
    passed("administration, the engine's own realm, registration and the account interface are out of reach")

    status, headers, _ = web.ask("/")
    assert status == 302 and headers["Location"].startswith(AT + "/protocol/openid-connect/auth?client_id=" + identity.PAGE)
    for path, text in (("/ready?code=x&session_state=y", "You are signed in"), ("/ready?error=access_denied", "did not finish"), ("/ready", "did not finish"), ("/signed-out", "signed out")):
        status, headers, body = web.ask(path)
        assert status == 200 and text in body and identity.STYLE in body and "@" not in body.replace("@media", ""), (path, status, body[:300])
        assert headers["Content-Type"].startswith("text/html") and "default-src 'none'" in headers["Content-Security-Policy"] and headers["Referrer-Policy"] == "no-referrer"
    assert web.ask(asset + "token", "POST", "x" * 200_000, {"Content-Type": "application/x-www-form-urlencoded"})[0] in (400, 413)

    # A visitor cannot choose the address that Identity records.
    lies = {"X-Forwarded-For": "203.0.113.9", "Forwarded": "for=203.0.113.9", "X-Real-IP": "203.0.113.9", "Content-Type": "application/x-www-form-urlencoded"}
    web.ask(asset + "token", "POST", "grant_type=client_credentials&client_id=" + identity.OPERATOR, lies)
    events = [e for e in identity.operator().get("/events?type=CLIENT_LOGIN_ERROR")]
    assert events and {e["ipAddress"] for e in events} == {"10.213.77.1"}, events
    passed("the web server's own pages work, and nobody can fake the address in the sign-in records")


def check_rights():
    """The key on this machine looks after people. It cannot loosen the rules or give itself more."""
    admin, space = identity.operator(), "/" + identity.SPACE
    mine, = admin.get("/clients?clientId=" + identity.OPERATOR)
    rights, = admin.get("/clients?clientId=realm-management")
    account, = admin.get("/users?username=service-account-" + identity.OPERATOR)
    more = admin.get(f"/clients/{rights['id']}/roles/manage-realm")
    for call in (dict(path=space, method="PUT", payload={"passwordPolicy": ""}), dict(path=space, method="DELETE"), dict(path="/master"),
                 dict(path="", payload={"realm": "another", "enabled": True}), dict(path=space + "/clients", payload={"clientId": "another"}),
                 dict(path=f"{space}/clients/{mine['id']}", method="PUT", payload={**mine, "publicClient": True}),
                 dict(path=f"{space}/users/{account['id']}/role-mappings/clients/{rights['id']}", payload=[more])):
        admin(expected=(403,), **call)
    passed("the machine's key cannot change the rules, add an app or give itself more rights")


def check_rules():
    """The check must notice a changed rule. Change some on purpose, then put them back."""
    with identity.full_access() as admin:
        space = "/" + identity.SPACE
        assert identity.differences(admin) == []
        live = admin.get("")
        for name, value in (("passwordPolicy", "length(8)"), ("registrationAllowed", True), ("resetPasswordAllowed", True), ("bruteForceProtected", False),
                            ("webAuthnPolicyPasswordlessUserVerificationRequirement", "preferred"), ("webAuthnPolicyPasswordlessRpId", "goreecloud.com"),
                            ("browserFlow", "browser"), ("directGrantFlow", "direct grant"), ("eventsExpiration", 0)):
            admin(space, method="PUT", payload={**live, name: value}, expected=(204,))
            assert name in identity.differences(admin), name
            admin(space, method="PUT", payload=live, expected=(204,))
        flow = space + "/authentication/flows/identity%20sign-in/executions"
        step, = [s for s in json.loads(admin(flow)) if s.get("providerId") == "conditional-credential"]
        admin(flow, method="PUT", payload={**step, "requirement": "DISABLED"}, expected=(202, 204))
        assert "browserFlow steps" in identity.differences(admin)
        admin(flow, method="PUT", payload=step, expected=(202, 204))
        settings = space + "/authentication/config/" + step["authenticationConfig"]
        config = json.loads(admin(settings))
        admin(settings, method="PUT", payload={**config, "config": {**config["config"], "included": "true"}}, expected=(204,))
        assert "browserFlow step settings" in identity.differences(admin)
        admin(settings, method="PUT", payload=config, expected=(204,))
        action = space + "/authentication/required-actions/webauthn-register-passwordless"
        now = json.loads(admin(action))
        admin(action, method="PUT", payload={**now, "defaultAction": False}, expected=(204,))
        assert "webauthn-register-passwordless" in identity.differences(admin)
        admin(action, method="PUT", payload=now, expected=(204,))
        assert identity.differences(admin) == []
    tool("check")
    passed("the check notices 12 kinds of changed rules")


def rehearse(archive, client_key, restart_docker=False):
    before = surroundings()
    assert not identity.HOME.exists() and not identity.BACKUPS.exists()
    options = ["--identity-zip", archive, "--client-key", client_key]
    tool("install", "--host", HOST, "--family-network", "0.0.0.0/0", *options, source=True, refused="not the whole internet")
    tool("install", "--host", "https://" + HOST, "--family-network", SUBNETS[FAMILY], *options, source=True, refused="host only")
    assert not identity.HOME.exists() and surroundings() == before
    install = ["install", "--host", HOST, "--family-network", SUBNETS[FAMILY], *options]
    tool(*install, source=True)
    assert surroundings() == {**before, "networks": sorted([*before["networks"], identity.NETWORK])}, "install started something"
    try:
        with tempfile.TemporaryDirectory() as folder:
            began = time.monotonic()
            tool("start")
            tool("check")
            passed(f"installed and started with every approved rule ({time.monotonic() - began:.0f}s)")
            web = WebServer(Path(folder))
            check_entrance(web)
            check_rights()
            with test_service(["node", str(ROOT / "tools/sign-in-browser.mjs")], {"callback": "https://unused.invalid/", "at": f"{HOST}:443 {web.family}:443"},
                              web.certificate) as service:
                people(web, Browsers(service), install, restart_docker)
    finally:
        WebServer.remove()
    tool("remove", "--confirm", "identity.example.org", refused="deletes every account")
    tool("remove", "--confirm", HOST)
    assert identity.saved() and not identity.HOME.exists() and surroundings() == before, "something was left behind"
    passed("removed with nothing left behind except the backups")


def check_logs(word, codes):
    secret = {"a name": "alex", "an email address": "example.invalid", "a password": word, "the database password": identity.state("database-secrets/password").read_text(),
              "a token": "eyJ", "part of a sign-in": "session_code", "a code": "code=", **{f"recovery code {n}": code for n, code in enumerate(codes)}}
    for name in (WEB, *(f"{identity.PROJECT}-{part}-1" for part in ("identity", "database"))):
        done = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
        found = [kind for kind, value in secret.items() if value in done.stdout + done.stderr]
        assert not found, f"the log of {name} holds {found}"


def people(web, on, install, restart_docker):
    tool("add", "alex", "alex@example.invalid", "Alex", "Made-Up")
    tool("add", "alex", "other@example.invalid", "Alex", "Made-Up", refused="taken")
    assert "alex" in tool("check")
    word, codes = on.enroll("home", "alex")
    on.passkey_works("later", "home")
    passed(f"a new person sets a password, passkey and codes at https://{HOST}/ and then needs only the passkey")

    # A second device, without any app.
    on.ask("open", "tablet", device=True)
    on.visit("tablet", "/add-device")
    on.use_code("tablet", "alex", word, codes)
    on.on("tablet", NEW_PASSKEY)
    on.press("tablet", NEW_PASSKEY)
    on.on("tablet", SIGNED_IN)
    on.passkey_works("tablet later", "tablet")
    assert re.search(r"^alex: passkeys: (home, tablet|tablet, home); recovery codes left: 11$", tool("people"), re.M), tool("people")
    tool("remove-device", "alex", "phone", refused="these passkeys")
    tool("remove-device", "alex", "tablet")
    on.ask("open", "tablet lost", like="tablet")
    on.visit("tablet lost")
    on.on("tablet lost", FORM)
    assert on.ask("wait", "tablet lost", selector=SIGNED_IN, seconds=3).get("timeout"), "a removed device still signs in"
    on.passkey_works("home still", "home")
    passed("a second device can be added, and a lost one can be removed")

    # Sign out from the page. A browser without a passkey then sees the form again.
    on.ask("open", "borrowed")
    on.visit("borrowed")
    on.use_code("borrowed", "alex", word, codes)
    on.on("borrowed", SIGNED_IN)
    on.visit("borrowed")
    on.on("borrowed", SIGNED_IN)
    on.press("borrowed", 'a[href="/sign-out"]')
    on.on("borrowed", "#kc-logout")
    on.press("borrowed", "#kc-logout")
    assert "You are signed out" in on.on("borrowed", 'a[href="/"]')
    on.visit("borrowed")
    on.on("borrowed", FORM)

    # Nothing but the passkey is left. Removing it would leave a password alone.
    admin = identity.operator()
    _, alex = identity.find(admin, "alex")
    held = {c["type"]: c["id"] for c in identity.methods(admin, alex)[0]}
    admin(f"{alex}/credentials/{held[identity.CODES]}", method="DELETE", expected=(204,))
    tool("remove-device", "alex", "home", refused="its password alone")
    # Two wrong passwords within a second pause the account.
    on.ask("open", "guesser")
    on.visit("guesser")
    for _ in range(3):
        on.password("guesser", "alex", secrets.token_urlsafe(24))
        on.ask("fresh", "guesser")
    assert "alex: paused; " in tool("people")
    tool("unpause", "alex")
    assert "paused" not in tool("people")
    tool("start-over", "alex")
    assert "alex: still setting up; passkeys: none; recovery codes left: 0" in tool("people")
    on.visit("home")
    on.on("home", FORM)
    assert on.ask("wait", "home", selector=SIGNED_IN, seconds=3).get("timeout"), "the old passkey or session still works"
    word, codes = on.enroll("new phone", "alex")
    passed("signing out, a pause, and starting an account over work, and an account is never left with only a password")

    check_rules()
    old = identity.state("operator.key").read_text()
    tool("new-key")
    identity.private(identity.state("old.key"), old)
    try:
        identity.operator(identity.state("old.key"))("/" + identity.SPACE)
    except RuntimeError as error:
        assert "40" in str(error)
    else:
        raise AssertionError("the old key still works")
    identity.state("old.key").unlink()
    passed("the machine's key can be replaced, and the old one stops working")

    for part in ("database", "identity"):
        pid = int(docker("inspect", "-f", "{{.State.Pid}}", f"{identity.PROJECT}-{part}-1"))
        os.kill(pid, signal.SIGKILL)
        for _ in range(60):
            if int(docker("inspect", "-f", "{{.State.Pid}}", f"{identity.PROJECT}-{part}-1")) not in (0, pid):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(part + " did not start again")
        identity.healthy()
        on.comes_back(f"after a {part} crash", "new phone")
    if restart_docker:
        docker("update", "--restart", "unless-stopped", WEB)
        subprocess.run(["sudo", "systemctl", "restart", "docker.service"], check=True, timeout=300)
        identity.healthy()
        on.comes_back("after Docker restarted", "new phone")
    passed("everything comes back by itself after a crash" + (" and after Docker restarts" if restart_docker else ""))

    # Lose the machine. A signed-in browser must not stay signed in afterwards.
    on.ask("open", "kept")
    on.visit("kept")
    on.use_code("kept", "alex", word, codes)
    on.on("kept", SIGNED_IN)
    tool("backup")
    keys = web.ask(AT + "/protocol/openid-connect/certs")[2]
    tool("add", "blair", "blair@example.invalid", "Blair", "Made-Up")
    saved, = identity.saved()
    assert all(p.stat().st_mode & 0o77 == 0 for p in (saved, *saved.iterdir()))
    tool("restore", saved, refused="fresh installation")
    check_logs(word, codes)  # Removing Identity also removes its log.
    # The web server stays connected, and has nothing to pass on meanwhile.
    assert WEB in tool("remove", "--confirm", HOST)
    status, headers, body = web.ask(AT + "/login-actions/authenticate?session_code=" + word)
    assert status == 502 and "try again in a few minutes" in body and "default-src 'none'" in headers["Content-Security-Policy"], (status, body[:300])
    assert web.ask("/", address=web.others)[::2] == (404, "")
    tool(*install, source=True)
    damaged = saved.with_name("damaged")
    damaged.mkdir()
    for file in saved.iterdir():
        (damaged / file.name).write_bytes(file.read_bytes())
    (damaged / "identity.sql.gz").write_bytes((saved / "identity.sql.gz").read_bytes()[:-20])
    tool("restore", damaged, refused="is damaged")
    for file in damaged.iterdir():
        file.unlink()
    damaged.rmdir()
    tool("restore", saved)
    tool("check")
    assert sorted(json.loads(web.ask(AT + "/protocol/openid-connect/certs")[2])["keys"], key=str) == sorted(json.loads(keys)["keys"], key=str)
    listed = tool("people")
    assert "alex: passkeys: new phone" in listed and "blair" not in listed, listed
    on.visit("kept")
    on.on("kept", FORM)
    on.passkey_works("after restore", "new phone")
    passed("after a total loss, a backup brings back people, passkeys and signing keys, but no old session")

    check_logs(word, codes)
    passed("the logs name nobody and hold no secret")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("The rehearsal runs only on a disposable hosted machine")
    archive, = (ROOT / "engines/keycloak/quarkus/dist/target").glob("*.zip")
    rehearse(archive, os.environ["IDENTITY_CLIENT_KEY"], restart_docker=True)


if __name__ == "__main__":
    main()
