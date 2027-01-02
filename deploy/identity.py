#!/usr/bin/env python3
"""Install and run GoreeCloud Identity on one Linux machine. See README.md."""
import argparse
import base64
import calendar
from contextlib import contextmanager, redirect_stdout
import fcntl
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE = Path(__file__).resolve().parent
HOME = Path.home() / ".local/share/goreecloud/identity"
# Outside HOME, so that remove never deletes them.
BACKUPS = Path.home() / ".local/share/goreecloud/identity-backups"
PROJECT, IMAGE, ENTRANCE_IMAGE = "goreecloud-identity", "goreecloud-identity:local", "goreecloud-identity-entrance:local"
# The web server joins the first network. Identity itself is only on the second.
# The third is for the web server and for services on this machine that check tokens.
NETWORK, INSIDE, SERVICES = "goreecloud-identity-ingress", "goreecloud-identity-inside", "goreecloud-identity-services"
PARTS = ("database", "identity", "entrance")
SPACE, TITLE, PAGE, OPERATOR = "personal", "GoreeCloud Identity", "identity-page", "identity-operator"
# The page "My account". The entrance serves it.
# The admin app: one record to sign in, one to look after people, one key for both.
ADMIN, KEEPER, ADMINISTRATOR = "identity-admin", "identity-admin-keeper", "administrator"
WISHES = ("backup", "check", "contact")
ACCOUNT, ACCOUNT_ROLES, REMOVING = "identity-account", ("manage-account", "view-profile"), "delete_credential"
# My account as an app on a phone.
PHONE, PHONE_PACKAGE = "identity-android", "com.goreecloud.identity"
# The admin app as an app on a phone. It uses the passkeys of Identity itself, so the web site has to name it.
ADMIN_PACKAGE = "com.goreecloud.identity.admin"
# How the engine's sign-in pages look. The files are in theme/.
THEME = "goreecloud"
# Enough to look after people. Not enough to change the account rules or add an app.
OPERATOR_ROLES = ("manage-users", "view-users", "query-users", "view-events", "view-realm", "view-clients")
UNUSED_CLIENTS = ("account-console", "admin-cli", "security-admin-console")
PASSKEY, CODES = "webauthn-passwordless", "recovery-authn-codes"
KEEP_BACKUPS = 14
# A first password that nobody has used by then stops working.
FIRST_PASSWORD_DAYS = 3
DOCUMENTS = ("identity.py", "compose.yaml", "identity.caddy", "admin.caddy", "icon.svg", "admin-icon.svg", "apps.json")
LIBRARY = ("accounts/space_security.py", "oidc/service_access.py", "oidc/client_registration.py")

STYLE = (":root{--ground:#fff;--ink:#0c1222;--soft:#4b5466;--lit:#0c1222;--rest:#c3cad5;--on:#fff}*{box-sizing:border-box}"
         "body{margin:0;background:var(--ground);color:var(--ink);font:1.0625rem/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}"
         "main{display:flex;flex-direction:column;max-width:28rem;min-height:100vh;min-height:100dvh;margin:0 auto;padding:1.75rem 1.5rem 2rem}"
         "header{display:flex;align-items:center;gap:.75rem;font-weight:600}header img{width:2.25rem;border-radius:24%}"
         "svg{width:13.375rem;margin:3rem auto 0}.a{fill:none;stroke:var(--lit);stroke-width:9}.l{fill:var(--lit)}.d{fill:var(--rest)}"
         # Signed out: the lines of the print go to rest, from the outside in. Without movement they simply are at rest.
         ".r{fill:none;stroke:var(--rest);stroke-width:9;stroke-linecap:round}.s{stroke:var(--lit);stroke-dasharray:1 3;stroke-dashoffset:-1.2}"
         "@media(prefers-reduced-motion:no-preference){.s{animation:s 1s .15s cubic-bezier(.45,0,.3,1) backwards}.s+.s{animation-duration:.9s;animation-delay:.7s}.s+.s+.s{animation-duration:.7s;animation-delay:1.3s}}"
         "@keyframes s{from{stroke-dashoffset:0}}"
         "h1{margin:2.5rem 0 .65rem;font-size:2.25rem;line-height:1.14;font-weight:650;letter-spacing:-.02em;text-wrap:balance}"
         "p{margin:0 0 1.5rem;color:var(--soft)}nav{margin-top:auto}"
         "nav a{display:block;margin-top:.75rem;padding:1rem;border:1.5px solid var(--ink);border-radius:1.125rem;color:var(--ink);font-weight:600;text-align:center;text-decoration:none}"
         "nav a:first-child{background:var(--lit);border-color:var(--lit);color:var(--on)}"
         "a:focus-visible{outline:3px solid #0b7a5c;outline-offset:3px}"
         "@media(prefers-color-scheme:dark){:root{--ground:#0c1222;--ink:#f4f7fa;--soft:#aeb8c8;--lit:#5ef2c0;--rest:#3b5964;--on:#0c1222}a:focus-visible{outline-color:#fff}header img{outline:1px solid #3b5964;outline-offset:-1px}}"
         "@media(min-width:60rem){main{min-height:0;padding-top:9vh}nav{margin-top:1rem}}")
ARCH = "M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8"
STEMS = "M20 74h9v10a4.5 4.5 0 0 1-9 0zM35.5 74h9v30a4.5 4.5 0 0 1-9 0zM59.5 74h9v32a4.5 4.5 0 0 1-9 0zM83.5 74h9v24a4.5 4.5 0 0 1-9 0zM99 74h9v18a4.5 4.5 0 0 1-9 0z"

LINES = ("M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92", "M40 104V60A24 24 0 0 1 88 60V98", "M64 60V106")


def fail(message):
    sys.exit("identity: " + message)


def state(*parts):
    return HOME.joinpath("state", *parts)


def run(*args, check=True, **kwargs):
    result = subprocess.run([str(a) for a in args], capture_output=True, timeout=kwargs.pop("timeout", 300), **{"text": True, **kwargs})
    if check and result.returncode:
        # Commands that handle secrets do not print them.
        said = result.stderr or result.stdout
        fail(f"{Path(str(args[0])).name} {args[1] if len(args) > 1 else ''} failed: {(said if isinstance(said, str) else said.decode(errors='replace'))[-600:]}")
    return result.stdout


def addresses(network):
    """Every address that a container on this network, or this machine, can have there."""
    return run("docker", "network", "inspect", network, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}").split()


def parts():
    return PARTS + (("admin",) if settings().get("admin") else ())


def compose(*args, extra=None, **kwargs):
    own = settings().get("admin") or {}
    env = {**os.environ, "COMPOSE_PROFILES": "admin" if own else "", "ADMIN_HOST": own.get("host", ""), "ADMIN_NETWORKS": ",".join(own.get("networks", [])),
           "ADMIN_SETTINGS": json.dumps(admin_settings()) if own else "", "IDENTITY_UID": str(os.getuid()), "IDENTITY_GID": str(os.getgid()), "IDENTITY_STATE": str(state()),
           "IDENTITY_IMAGE": IMAGE, "ENTRANCE_IMAGE": ENTRANCE_IMAGE, "IDENTITY_NETWORK": NETWORK, "IDENTITY_INSIDE": INSIDE,
           "IDENTITY_HOST": settings()["host"], "IDENTITY_SPACE": SPACE,
           "IDENTITY_CONTACT": settings().get("contact", ""), "IDENTITY_APPS": json.dumps(shown_apps()), "IDENTITY_PROXIES": ",".join(addresses(INSIDE)),
           "IDENTITY_RECORD": "http://admin-inside:8092/" if settings().get("admin") else "", **(extra or {})}
    return run("docker", "compose", "-p", PROJECT, "-f", HOME / "compose.yaml", *args, env=env, timeout=900, **kwargs)


def private(path, text):
    """Write a file that only this account can read."""
    path = Path(path)
    # A concurrent writer must never truncate or publish our unfinished file.
    fd, name = tempfile.mkstemp(dir=path.parent, suffix=".part")
    part = Path(name)
    try:
        with open(fd, "w", encoding="utf-8") as file:
            file.write(text)
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)


def settings():
    if not state("settings.json").exists():
        fail("not installed")
    return json.loads(state("settings.json").read_text(encoding="utf-8"))


def remember(**new):
    private(state("settings.json"), json.dumps({**settings(), **new}, indent=2))
    # The admin app reads this file, so a new address needs no restart, which would sign its administrator out.
    private(state("admin/contact"), settings().get("contact", ""))


def shown_apps():
    """What My account may show. Who sees an app depends on the person's own roles and sign-ins."""
    listed, hosts = [], settings().get("apps", {})
    for name, app in approved_apps().items():
        # An app that registers itself can come and go without this program. Only people who use it see it.
        if name in hosts or "registers_itself" in app:
            listed.append({"client": people_client(app), "title": app["title"].removeprefix("GoreeCloud "), "name": app["title"], "about": app["about"], "icon": name,
                           "learns": learns(app), "can": app["can"], "after": app.get("after", ""),
                           # The gate in front of such an app keeps its own sign-in for up to 8 hours. Identity cannot end it.
                           **({"lasts": True} if app["clients"][people_client(app)]["kind"] == "gate" else {}),
                           **({"url": f"https://{hosts[name]}/"} if hosts.get(name) else {"phone": True}), **({"on_phone": phone_parts(app)} if phone_parts(app) else {}),
                           **({"roles": list(app["roles"].values()), "user": app["roles"]["user"]} if "roles" in app else {})})
    return listed


def learns(app):
    """What Identity tells this app about a person, beside which account it is. test_apps.py compares it with the records."""
    told = app["clients"].values()
    everything = any(how["kind"] in ("browser", "phone part") or how.get("name_and_email") for how in told)
    return ["name", "username", "email"] if everything else ["username"] if any(how.get("account_name") for how in told) else []


def admin_settings():
    """What the admin app needs to know about the apps and about a new account."""
    offered, hosts = [], settings().get("apps", {})
    for name, app in approved_apps().items():
        if name in hosts or "registers_itself" in app:
            offered.append({"name": name, "title": app["title"].removeprefix("GoreeCloud "), "about": app["about"], "may": app["may"], "learns": learns(app), "client": people_client(app),
                            "phones": phone_parts(app), **({"host": hosts[name]} if hosts.get(name) else {"phone": True}), **({"roles": app["roles"]} if "roles" in app else {})})
    return {"apps": offered, "steps": first_steps(), "days": FIRST_PASSWORD_DAYS}


def first_steps():
    return [a["alias"] for a in rules()["requiredActions"] if a["defaultAction"]]


def library():
    for folder in (HOME / "lib", SOURCE.parent / "integrations/accounts", SOURCE.parent / "integrations/oidc"):
        if folder.is_dir() and str(folder) not in sys.path:
            sys.path.insert(0, str(folder))


def rules():
    library()
    from space_security import build_space
    record = build_space(SPACE, settings()["host"], TITLE)
    # The engine removes a passkey only while this step is on. The entrance refuses the step
    # itself, so My account is the only way, and that never removes the last way in.
    removing = {"alias": REMOVING, "name": "Remove a sign-in method", "providerId": REMOVING, "enabled": True, "defaultAction": False, "priority": 50, "config": {}}
    return {**record, "loginTheme": THEME, "requiredActions": [*record["requiredActions"], removing],
            # A passkey counts only for Identity's own page, and for the admin app of the phone if it was switched on.
            "webAuthnPolicyExtraOrigins": [], "webAuthnPolicyPasswordlessExtraOrigins": phone_origins()}


def phone_origins():
    """How Android names an app that answers for a passkey: by the key that signed it."""
    finger = settings().get("admin_phone")
    return ["android:apk-key-hash:" + base64.urlsafe_b64encode(bytes.fromhex(finger)).decode().rstrip("=")] if finger else []


def phone_links(finger):
    """The public file that lets this app, and no other, ask Android for Identity's passkeys."""
    pairs = ":".join(re.findall("..", finger.upper()))
    return json.dumps([{"relation": ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
                        "target": {"namespace": "android_app", "package_name": ADMIN_PACKAGE, "sha256_cert_fingerprints": [pairs]}}])


# --- Talking to Identity ------------------------------------------------------

def request(path, *, form=None, payload=None, token=None, method=None, expected=(200,)):
    """Call Identity directly from this machine, the way the entrance does."""
    address = run("docker", "inspect", f"{PROJECT}-identity-1", "--format",
                  '{{(index .NetworkSettings.Networks "' + INSIDE + '").IPAddress}}').strip()
    headers, data = {"Accept": "application/json", "X-Forwarded-Proto": "https", "Host": settings()["host"]}, None
    if token:
        headers["Authorization"] = "Bearer " + token
    if form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
    if payload is not None:
        data, headers["Content-Type"] = json.dumps(payload), "application/json"
    connection = http.client.HTTPConnection(address or "127.0.0.1", 8080, timeout=30)
    try:
        connection.request(method or ("GET" if data is None else "POST"), path, body=data, headers=headers)
        response = connection.getresponse()
        body = response.read()
    finally:
        connection.close()
    if response.status not in expected:
        raise RuntimeError(f"Identity answered {response.status} for {path.split('?')[0]}")
    return body


def token(space, form):
    return json.loads(request(f"/realms/{space}/protocol/openid-connect/token", form={"grant_type": "client_credentials", **form}))["access_token"]


class Admin:
    """Administration calls. Signs in again for each one, because tokens are short-lived."""

    def __init__(self, sign_in):
        self.sign_in = sign_in

    def __call__(self, path="", **kwargs):
        return request("/admin/realms" + path, token=self.sign_in(), **kwargs)

    def get(self, path):
        return json.loads(self("/" + SPACE + path))


def operator(key=None):
    """Signs in with the key on this machine. No administrator password exists."""
    issuer = f"https://{settings()['host']}/realms/{SPACE}"
    return Admin(lambda: token(SPACE, {
        "client_id": OPERATOR, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": run(HOME / "bin/client-key", "proof", "--key", key or state("operator.key"), "--client", OPERATOR, "--issuer", issuer).strip()}))


def healthy(limit=300):
    for part in parts():
        while run("docker", "inspect", "-f", "{{.State.Health.Status}}", f"{PROJECT}-{part}-1", check=False).strip() != "healthy":
            if limit <= 0:
                fail(f"the {part} is not ready. See: docker logs {PROJECT}-{part}-1")
            limit -= 1
            time.sleep(1)


@contextmanager
def full_access():
    """Lets this machine's owner in for a moment, with the engine's own recovery command.

    The access is random, never stored, and deleted again before this returns.
    """
    name, word = "temporary-" + secrets.token_hex(8), secrets.token_urlsafe(48)
    runs_again()
    compose("stop", "identity")
    compose("up", "--detach", "--wait", "database")
    compose("run", "--rm", "--no-deps", "-T", "--env", "TEMPORARY_NAME", "--env", "TEMPORARY_WORD", "identity",
            "--config-file=/run/identity/identity.conf", "bootstrap-admin", "service", "--optimized",
            "--client-id:env=TEMPORARY_NAME", "--client-secret:env=TEMPORARY_WORD", extra={"TEMPORARY_NAME": name, "TEMPORARY_WORD": word})
    compose("up", "--detach", "--no-build")
    healthy()
    admin = Admin(lambda: token("master", {"client_id": name, "client_secret": word}))
    try:
        yield admin
    finally:
        found, = json.loads(admin("/master/clients?clientId=" + name))
        admin("/master/clients/" + found["id"], method="DELETE", expected=(204,))
        try:
            admin.sign_in()
        except RuntimeError:
            pass
        else:
            fail("the temporary access still works. Stop Identity and look into it")


# --- Install, start, stop, remove ---------------------------------------------

def page(title, about, *links, lit=False, rest=False):
    """One page that the web server holds itself. The first link is the main one."""
    if rest:
        both = "".join(f'<path{kind} d="{line}" pathLength="1"/>' for kind in ("", ' class="s"') for line in LINES)
        drawn = f'<clipPath id="g"><path d="M-20-20H148V68H-20zM-20 74H148V148H-20z"/></clipPath><g class="r" clip-path="url(#g)">{both}</g>'
    else:
        drawn = f'<path class="a" d="{ARCH}"/><path class="l" d="M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z"/><path class="{"l" if lit else "d"}" d="{STEMS}"/>'
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<title>{title} - {TITLE}</title><meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0c1222" media="(prefers-color-scheme: dark)">'
            '<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png">'
            f'<style>{STYLE}</style><main><header><img src="/icon.svg" alt="">{TITLE}</header><svg viewBox="16 14 96 100" aria-hidden="true">{drawn}</svg><h1>{title}</h1><p>{about}</p>'
            f'<nav>{"".join(f'<a href="{at}">{name}</a>' for name, at in links)}</nav></main></html>')


def admin_server_part():
    """The web server's part for the admin app. Everybody outside the named networks gets one page that says so."""
    own, text = settings()["admin"], (SOURCE / "admin.caddy").read_text(encoding="utf-8")
    for name, value in {"HOST": own["host"], "NETWORKS": " ".join(own["networks"]), "ICON": " ".join((SOURCE / "admin-icon.svg").read_text(encoding="utf-8").split()),
                        "AWAY": page("Only on your private network", "Connect this device to your private network first. Then open this address again."),
                        "DOWN": page("Identity Admin is not available", "Please try again in a few minutes. Signing in to your apps works without it.", ("Try again", "/")),
                        "STYLE_HASH": base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()}.items():
        text = text.replace(f"@{name}@", value if name == "ICON" else value.replace(TITLE, "Identity Admin"))
    return text


def web_server_part(host, services, finger=""):
    """Fill in the web server's part. Every value was checked first."""
    # Once installed, identity.caddy is the filled-in part. The empty form then lies in lib.
    text = (HOME / "lib/identity.caddy" if SOURCE == HOME.resolve() else SOURCE / "identity.caddy").read_text(encoding="utf-8")
    values = {
        # The official icon, on one line.
        "ICON": " ".join((SOURCE / "icon.svg").read_text(encoding="utf-8").split()),
        "READY": page("You are signed in", "You can close this page and open your app. Keep passkeys on at least two devices, and your recovery codes somewhere safe.",
                      ("My account", "/account/"), ("Add a passkey on this device", "/add-device"), ("Sign out", "/sign-out"), lit=True),
        "NOT_READY": page("Sign-in did not finish", "Nothing has changed. Start again from the beginning.", ("Try again", "/")),
        "BUSY": page("Too many tries", "Someone at your internet address has tried too many passwords. Wait ten minutes, or sign in with a passkey.", ("Try again", "/")),
        "DOWN": page("Identity is not available", "Please try again in a few minutes. Your account is fine.", ("Try again", "/")),
        "SIGNED_OUT": page("You are signed out", "See you soon.", ("Sign in", "/"), rest=True),
        "NOT_FOUND": page("This page is not here", "The address may be old, or a letter is missing. Your account is fine.", ("Go to my account", "/account/"), ("Sign in", "/")),
        "AUTH": f"/realms/{SPACE}/protocol/openid-connect/auth?client_id={PAGE}&response_type=code&scope=openid"
                f"&redirect_uri=https%3A%2F%2F{host}%2Fready&code_challenge={'A' * 43}&code_challenge_method=S256",
        "STYLE_HASH": base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode(),
        "PHONE": "" if not finger else f"""
		# The admin app of the phone may use Identity's passkeys.
		header /.well-known/assetlinks.json {{
			Content-Type application/json
			X-Content-Type-Options nosniff
			Cache-Control max-age=3600
		}}
		respond /.well-known/assetlinks.json <<JSON
			{phone_links(finger)}
			JSON 200""",
        "SPACE": SPACE, "PAGE": PAGE, "HOST": host, "SERVICES": " ".join(services)}
    for name, value in values.items():
        text = text.replace(f"@{name}@", value)
    return text


def install(args):
    library()
    from space_security import build_space
    if HOME.exists():
        fail(f"{HOME} already exists")
    try:
        build_space(SPACE, args.host, TITLE)
    except ValueError as exc:
        fail(str(exc))
    for path in (args.identity_zip, args.client_key, args.entrance):
        if not Path(path).is_file():
            fail(f"{path} does not exist")
    if run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}").strip():
        fail("containers of an earlier installation still exist")
    # remove keeps a network that the web server still uses.
    networks = {name: run("docker", "network", "inspect", name, "--format", '{{.Internal}} {{index .Labels "com.goreecloud.owner"}}', check=False).strip()
                for name in (NETWORK, INSIDE, SERVICES)}
    for name, found in networks.items():
        if found not in ("", f"true {PROJECT}"):
            fail(f"a different network named {name} exists")
    os.umask(0o077)
    for folder in (HOME, HOME / "bin", HOME / "lib", state(), state("database"), state("database-secrets"), state("identity"), state("handover"), state("admin"), state("admin/wishes"), state("admin/by-hand"), state("admin-key"), state("photos")):
        folder.mkdir(parents=True, mode=0o700)
    for name in DOCUMENTS:
        shutil.copyfile(SOURCE / name, HOME / name)
    shutil.copyfile(SOURCE / "identity.caddy", HOME / "lib/identity.caddy")
    for name in LIBRARY:
        shutil.copyfile(SOURCE.parent / "integrations" / name, HOME / "lib" / Path(name).name)
    shutil.copyfile(args.client_key, HOME / "bin/client-key")
    (HOME / "bin/client-key").chmod(0o700)

    build = HOME / "build"
    build.mkdir()
    with open(args.identity_zip, "rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    with zipfile.ZipFile(args.identity_zip) as archive:
        roots = {name.split("/")[0] for name in archive.namelist()}
        if len(roots) != 1 or ".." in roots:
            fail("unexpected layout of the Identity ZIP")
        archive.extractall(build)
    (build / roots.pop()).rename(build / "identity")
    for path in (build / "identity/bin").glob("*.sh"):
        path.chmod(0o755)
    shutil.copytree(SOURCE / "theme", build / "theme")
    with open(build / "theme" / THEME / "login/theme.properties", "a", encoding="utf-8") as file:
        file.write(theme_apps() + f"fresh={fresh(SOURCE / 'theme')}\n")
    shutil.copyfile(SOURCE / "admin-icon.svg", build / "theme" / THEME / "login/resources/img/admin.svg")
    run("docker", "build", "--quiet", "--tag", IMAGE, "--file", SOURCE / "Containerfile", build, timeout=900)
    shutil.rmtree(build / "identity")
    shutil.copyfile(args.entrance, build / "entrance")
    (build / "entrance").chmod(0o755)
    run("docker", "build", "--quiet", "--tag", ENTRANCE_IMAGE, "--file", SOURCE / "entrance/Containerfile", build)
    shutil.rmtree(build)  # Both are now in images.
    for name, found in networks.items():
        if not found:
            run("docker", "network", "create", "--internal", "--label", f"com.goreecloud.owner={PROJECT}", name)

    words = {name: secrets.token_urlsafe(36) for name in ("password", "root-password")}
    for name, word in words.items():
        private(state("database-secrets", name), word)
    private(state("identity/identity.conf"), "\n".join((
        "db-url=jdbc:mariadb://database:3306/identity?sslMode=disable", "db-username=identity", "db-password=" + words["password"],
        "hostname=https://" + args.host, "http-enabled=true", "proxy-headers=xforwarded",
        # One server. Without this line the engine also opens a port for a cluster.
        "cache=local",
        # The event log names people. Identity keeps those records in its database for 30 days instead.
        "log-level=warn,org.keycloak.events:off,org.keycloak.services.resources.account:error")) + "\n")
    private(HOME / "identity.caddy", web_server_part(args.host, addresses(SERVICES)))
    private(state("settings.json"), json.dumps({"host": args.host, "identity_zip": digest}, indent=2))
    print(f"Installed. Nothing is running yet. The web server's part is in {HOME / 'identity.caddy'}")


def register_operator(admin):
    """Make a new key and let it, and only it, look after people."""
    fresh = state("operator.key.new")
    fresh.unlink(missing_ok=True)
    put_operator(admin, OPERATOR, json.loads(run(HOME / "bin/client-key", "new", "--out", fresh)))
    fresh.replace(state("operator.key"))


def put_operator(admin, name, public):
    from service_access import build_operator_client
    at = "/" + SPACE
    for old in json.loads(admin(f"{at}/clients?clientId={name}")):
        admin(f"{at}/clients/{old['id']}", method="DELETE", expected=(204,))
    admin(at + "/clients", payload={**build_operator_client(name, public), "enabled": True}, expected=(201,))
    mine, = json.loads(admin(f"{at}/clients?clientId={name}"))
    rights, = json.loads(admin(f"{at}/clients?clientId=realm-management"))
    account = json.loads(admin(f"{at}/clients/{mine['id']}/service-account-user"))
    roles = [r for r in json.loads(admin(f"{at}/clients/{rights['id']}/roles")) if r["name"] in OPERATOR_ROLES]
    if len(roles) != len(OPERATOR_ROLES):
        fail("Identity does not know every operator role")
    for holder in (f"users/{account['id']}/role-mappings", f"clients/{mine['id']}/scope-mappings"):
        admin(f"{at}/{holder}/clients/{rights['id']}", payload=roles, expected=(204,))


def own_records():
    """My account in the browser, and the same as an app on a phone."""
    library()
    from service_access import build_account_page, build_account_phone
    return {ACCOUNT: {**build_account_page(ACCOUNT, settings()["host"]), "name": "My account", "enabled": True},
            PHONE: {**build_account_phone(PHONE, PHONE_PACKAGE, "/signed-in"), "name": "Identity on the phone", "enabled": True}}


def account_roles(admin, own):
    """The roles that such a token may carry, by client: looking after oneself, and the person's own roles in apps."""
    clients = {c["clientId"]: c for c in admin.get("/clients")}
    wanted = {"account": set(ACCOUNT_ROLES), **{people_client(app): set(app["roles"].values()) for app in approved_apps().values()
                                                    if "roles" in app and people_client(app) in clients and (not by_choice(app) or is_closed(clients[people_client(app)]))}}
    mine = clients.get(own)
    held = {name: {r["name"] for r in admin.get(f"/clients/{mine['id']}/scope-mappings/clients/{c['id']}")} for name, c in clients.items()} if mine else {}
    return clients, wanted, {name: roles for name, roles in held.items() if roles}


def account_differences(admin):
    problems = []
    for own, record in own_records().items():
        clients, wanted, held = account_roles(admin, own)
        found = unlike(record, clients[own]) + (["roles"] if wanted != held else []) if own in clients else ["missing"]
        problems += [("" if own == ACCOUNT else "on the phone: ") + what for what in found]
    return problems


def profile(admin):
    """What an account holds beside the name and the address: until when somebody has an app. Returns the live profile and the right one."""
    live = admin.get("/users/profile")
    # The person may see it, for My account. Only an administrator may change it. See PersonAccess in the engine.
    ends = {"name": ENDS, "displayName": "Until when this person has an app", "permissions": {"view": ["admin", "user"], "edit": ["admin"]}, "multivalued": True,
            "validations": {"length": {"min": "0", "max": "200"}}, "annotations": {}}
    return live, {**live, "attributes": [*(one for one in live["attributes"] if one["name"] != ENDS), ends]}


def profile_differences(admin):
    live, right = profile(admin)
    def plain(one):
        return {"permissions": {who: sorted(names) for who, names in one.get("permissions", {}).items()}, "multivalued": one.get("multivalued", False), "length": {n: str(v) for n, v in one.get("validations", {}).get("length", {}).items()}}
    found = [one for one in live["attributes"] if one["name"] == ENDS]
    return [] if len(found) == 1 and plain(found[0]) == plain(right["attributes"][-1]) else [ENDS]


def put_profile(admin):
    if profile_differences(admin):
        admin(f"/{SPACE}/users/profile", method="PUT", payload=profile(admin)[1])
        if profile_differences(admin):
            fail("PROBLEM: the engine did not keep what an account may hold")


def ends_of(person):
    """Until when somebody has an app, by client, in seconds."""
    found = {}
    for entry in (person.get("attributes") or {}).get(ENDS, ()):
        client, _, rest = entry.partition(" ")
        end = rest.split(" ")[0]
        found[client] = min(found.get(client, 1 << 62), int(end) if end.isdigit() else 0)
    return found


def set_end(admin, at, app, days):
    """Write or take away the end of somebody's time with an app."""
    clients, now = (people_client(app), *phone_parts(app)), int(time.time())
    person = json.loads(admin(at))
    attributes = person.get("attributes") or {}
    old = attributes.get(ENDS, [])
    new = [entry for entry in old if entry.partition(" ")[0] not in clients] + ([f"{client} {now + days * 86400} {now}" for client in clients] if days else [])
    if new == old:
        return False
    admin(at, method="PUT", payload={**person, "attributes": {**attributes, ENDS: new}}, expected=(204,))
    if ends_of(json.loads(admin(at))) != ends_of({"attributes": {ENDS: new}}):
        fail("PROBLEM: the end was not kept. Run update-rules first")
    return True


def put_account(admin):
    """Create the records of My account, or bring them up to date."""
    for own, record in own_records().items():
        put_own(admin, own, record)


def put_own(admin, own, record):
    at = "/" + SPACE
    clients = {c["clientId"]: c for c in admin.get("/clients")}
    if own in clients and unlike(record, clients[own]):
        admin(f"{at}/clients/{clients[own]['id']}", method="DELETE", expected=(204,))
        del clients[own]
    if own not in clients:
        admin(at + "/clients", payload=record, expected=(201,))
    clients, wanted, held = account_roles(admin, own)
    for name in {*wanted, *held}:
        where = f"/clients/{clients[own]['id']}/scope-mappings/clients/{clients[name]['id']}"
        roles = {r["name"]: r for r in admin.get(f"/clients/{clients[name]['id']}/roles")}
        if surplus := held.get(name, set()) - wanted.get(name, set()):
            admin(at + where, method="DELETE", payload=[roles[r] for r in sorted(surplus)], expected=(204,))
        if missing := (wanted.get(name, set()) - held.get(name, set())) & set(roles):
            admin(at + where, payload=[roles[r] for r in sorted(missing)], expected=(204,))


def create_space(admin):
    from client_registration import build_client
    host, at = settings()["host"], "/" + SPACE
    # A first start that was interrupted leaves a closed Space, which nobody can have used.
    if any(space["realm"] == SPACE and not space["enabled"] for space in json.loads(admin())):
        admin(at, method="DELETE", expected=(204,))
    admin(payload=rules(), expected=(201,))
    for client in json.loads(admin(at + "/clients")):
        if client["clientId"] in UNUSED_CLIENTS:
            admin(f"{at}/clients/{client['id']}", method="PUT", payload={**client, "enabled": False}, expected=(204,))
    admin(at + "/clients", expected=(201,), payload={
        **build_client(PAGE, "native", f"https://{host}/ready", f"https://{host}/signed-out"), "name": TITLE, "enabled": True})
    register_operator(admin)
    put_profile(admin)
    put_account(admin)
    admin(at, method="PUT", payload={"enabled": True}, expected=(204,))
    private(state("ready"), "")


def start(_=None):
    settings()
    runs_again()
    library()
    if not state("ready").exists():
        with full_access() as admin:
            create_space(admin)
    else:
        compose("up", "--detach", "--no-build")
        healthy()
    end_first_passwords(operator())  # Some may be overdue after a long stop or from an old backup.
    print("Running." + ("" if schedule() else f" This machine cannot do it by itself: run expire every hour, so that unused first passwords end after {FIRST_PASSWORD_DAYS} days."))


def stop(_=None):
    settings()
    compose("stop")
    print("Stopped. Everything is kept.")


def remove(args):
    if args.confirm != settings()["host"]:
        fail("this deletes every account. Repeat the host name with --confirm")
    unschedule()
    compose("down", "--volumes", "--remove-orphans", "--timeout", "30")
    run("docker", "image", "rm", IMAGE, ENTRANCE_IMAGE, check=False)
    run("docker", "network", "rm", INSIDE)
    kept = ""
    for name in (NETWORK, SERVICES):
        in_use = run("docker", "network", "inspect", name, "--format", "{{range .Containers}}{{.Name}} {{end}}").strip()
        if in_use:
            kept += f". The network {name} stays, because {in_use} uses it"
        else:
            run("docker", "network", "rm", name)
    shutil.rmtree(HOME)
    print(f"Removed. Backups are still in {BACKUPS}{kept}")


def new_key(_=None):
    if not state("ready").exists():
        fail("not started yet")
    library()
    with full_access() as admin:
        register_operator(admin)
    operator().get("/users/count")
    print("The new key works. The old one does not.")


# --- The admin app -------------------------------------------------------------

def admin_records():
    """The two records of the admin app, from its key and its address."""
    library()
    from service_access import build_gate_client, build_operator_client
    host = settings()["admin"]["host"]
    public = json.loads(run(HOME / "bin/client-key", "public", "--key", state("admin-key/admin.key")))
    return ({**build_gate_client(ADMIN, f"https://{host}/signed-in", f"https://{host}/signed-out", public), "name": "Identity Admin", "enabled": True},
            {**build_operator_client(KEEPER, public), "enabled": True})


def admin_differences(admin):
    """What differs from the approved records of the admin app. Also when it should not be here at all."""
    live = {c["clientId"]: c for c in admin.get("/clients") if c["clientId"] in (ADMIN, KEEPER)}
    if not settings().get("admin"):
        return [name + " is left over" for name in sorted(live)]
    found = []
    for record in admin_records():
        name = record["clientId"]
        if name not in live:
            found.append(name + " is missing")
        elif wrong := unlike(record, without_own_scope(live[name])):
            found.append(f"{name}: {', '.join(wrong)}")
    if KEEPER in live:
        account, at = admin.get(f"/clients/{live[KEEPER]['id']}/service-account-user"), f"/clients/{live[KEEPER]['id']}"
        for where in (f"/users/{account['id']}/role-mappings", at + "/scope-mappings"):
            held = sorted((app, r["name"]) for app, part in (admin.get(where).get("clientMappings") or {}).items() for r in part["mappings"])
            if held != sorted(("realm-management", role) for role in OPERATOR_ROLES):
                found.append(f"{KEEPER}: other rights than approved")
    if ADMIN in live and [r["name"] for r in admin.get(f"/clients/{live[ADMIN]['id']}/roles")] != [ADMINISTRATOR]:
        found.append(f"{ADMIN}: other roles than approved")
    return found


def admin_app(args):
    """Switch the admin app on at one address, or off."""
    at, now = "/" + SPACE, settings()
    if not state("ready").exists():
        fail("not started yet")
    if args.host == "none":
        if now.get("admin_phone"):
            fail("switch the app of the phone off first: admin-phone none")
        with full_access() as admin:
            for client in admin.get("/clients"):
                if client["clientId"] in (ADMIN, KEEPER):
                    admin(f"{at}/clients/{client['id']}", method="DELETE", expected=(204,))
        if now.get("admin"):
            compose("rm", "--force", "--stop", "admin")
        remember(admin=None)
        compose("up", "--detach", "--no-build")  # The entrance stops asking for the record.
        (HOME / "identity-admin.caddy").unlink(missing_ok=True)
        state("admin-key/admin.key").unlink(missing_ok=True)
        unschedule_wishes()
        print("The admin app is off. Take its part out of the web server. The record of changes stays.")
        return
    if not HOST_NAME.fullmatch(args.host) or args.host == now["host"]:
        fail("name a host name of its own, such as identity-admin.example.org")
    networks = []
    for one in args.network or ():
        try:
            network = ipaddress.ip_network(one)
        except ValueError as exc:
            fail(str(exc))
        if not (network.is_private or network.subnet_of(ipaddress.ip_network("100.64.0.0/10")) if network.version == 4 else network.is_private):
            fail(f"{one} is not a private network. The admin app never opens to the internet")
        networks.append(str(network))
    if not networks:
        fail("name the private network that may open it, such as --network 100.64.0.0/10")
    key = state("admin-key/admin.key")
    if not key.exists():
        run(HOME / "bin/client-key", "new", "--out", key)
    remember(admin={"host": args.host, "networks": networks})
    library()
    with full_access() as admin:
        put_admin(admin)
    private(HOME / "identity-admin.caddy", admin_server_part())
    if wrong := admin_differences(operator()):
        fail("PROBLEM: it is not as approved: " + "; ".join(wrong))
    save_health()
    print(f"The admin app runs. The web server's part is in {HOME / 'identity-admin.caddy'}\nNobody can open it until you say who may: administrator NAME" +
          ("" if schedule() else "\nThis machine cannot run its wishes by itself: run wishes now and then."))


def admin_phone(args):
    """Let the admin app of the phone sign in with a passkey, or end that."""
    value = args.fingerprint
    if value != "none" and not re.fullmatch(r"(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})", value):
        fail("name the SHA-256 fingerprint of the key that signed the app, 64 characters from 0 to f, or none")
    finger = "" if value == "none" else value.replace(":", "").lower()
    now = settings()
    if finger and not now.get("admin"):
        fail("switch the admin app on first")
    if not state("ready").exists():
        fail("not started yet")
    remember(admin_phone=finger)
    with full_access() as admin:
        admin("/" + SPACE, method="PUT", payload={**admin.get(""), "webAuthnPolicyPasswordlessExtraOrigins": phone_origins()}, expected=(204,))
        if wrong := differences(admin):
            fail("PROBLEM: it is not as approved: " + ", ".join(wrong))
    if not finger:
        with watcher_lock():
            private(state("admin/watchers.json"), "[]")
    private(HOME / "identity.caddy", web_server_part(now["host"], addresses(SERVICES), finger))
    print(f"{'The admin app of the phone may use passkeys' if finger else 'The admin app of the phone cannot sign in any more'}. "
          f"Now replace Identity's part in the web server with {HOME / 'identity.caddy'}")


@contextmanager
def watcher_lock():
    """Share the admin service's lock, whose inode is never replaced with the watcher data."""
    path = state("admin/watchers.lock")
    with open(path, "a", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW, 0o600)) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def forget_phones(person):
    """A lost phone gets no more news."""
    with watcher_lock():
        path = state("admin/watchers.json")
        if path.exists():
            private(path, json.dumps([one for one in json.loads(path.read_text(encoding="utf-8")) if one["person"] != person["id"]]))


def put_admin(admin):
    at, (mine, keeper) = "/" + SPACE, admin_records()
    found = admin.get("/clients?clientId=" + ADMIN)
    if found:  # Keep the client, because the administrators' roles belong to it.
        admin(f"{at}/clients/{found[0]['id']}", method="PUT", payload={**found[0], **mine, "attributes": {**found[0]["attributes"], **mine["attributes"]}}, expected=(204,))
    else:
        admin(at + "/clients", payload=mine, expected=(201,))
        found = admin.get("/clients?clientId=" + ADMIN)
    if not any(r["name"] == ADMINISTRATOR for r in admin.get(f"/clients/{found[0]['id']}/roles")):
        admin(f"{at}/clients/{found[0]['id']}/roles", payload={"name": ADMINISTRATOR}, expected=(201,))
    put_operator(admin, KEEPER, json.loads(keeper["attributes"]["jwks.string"]))


def administrator(args):
    """Only this command decides who may open the admin app. The app itself cannot."""
    admin = operator()
    _, at = find(admin, args.name)
    client = admin.get("/clients?clientId=" + ADMIN)
    if not client:
        fail("the admin app is off")
    mine, role = f"{at}/role-mappings/clients/{client[0]['id']}", admin.get(f"/clients/{client[0]['id']}/roles/{ADMINISTRATOR}")
    admin(mine, method="DELETE" if args.remove else "POST", payload=[role], expected=(204,))
    if any(r["name"] == ADMINISTRATOR for r in json.loads(admin(mine))) == args.remove:
        fail("PROBLEM: the change was not kept")
    print(f"{args.name} {'cannot open the admin app any more' if args.remove else 'may open the admin app, with a passkey'}.")


def by_hand(person, kind):
    """Tell the admin app that a command here changes this account, so that it does not look like a break-in."""
    if settings().get("admin"):
        private(state("admin/by-hand", f"{person['id']}.{kind}.{secrets.token_hex(4)}"), "")


def wishes(_=None):
    """Do what the admin app may only ask for. It can name these three things and nothing else."""
    if not settings().get("admin"):
        return
    folder = state("admin/wishes")
    for path in sorted(folder.iterdir()):
        text = ""
        if path.name in WISHES and path.is_file() and not path.is_symlink() and path.stat().st_size <= 320:
            text = path.read_text(encoding="utf-8", errors="replace")
        else:
            print("Something that is no wish was thrown away.")
        path.unlink()
        if path.name == "backup":
            backup(argparse.Namespace(for_update=False))
        elif path.name == "contact":
            contact(argparse.Namespace(email=text))
    save_health()


def save_health():
    """What the admin app shows about this machine. It cannot look by itself."""
    if not settings().get("admin"):
        return
    areas, _ = findings()
    last = calendar.timegm(time.strptime(saved()[-1].name, "%Y%m%dT%H%M%SZ")) if saved() else None
    if not last or time.time() - last > 36 * 3600:
        areas["backup"].append("the last backup is older than 36 hours" if last else "there is no backup yet")
    since = run("docker", "inspect", f"{PROJECT}-identity-1", "--format", "{{.State.StartedAt}}").strip()[:19]
    private(state("admin/health.json"), json.dumps({"checked": int(time.time() * 1000), "areas": areas, "backup": last and last * 1000,
                                                    "since": calendar.timegm(time.strptime(since, "%Y-%m-%dT%H:%M:%S")) * 1000}))


# --- Apps ---------------------------------------------------------------------

HOST_NAME = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
PORT = re.compile(r":([1-9][0-9]{3,4})\Z")  # An app on another port of its server, never one that belongs to the system.
# What the engine notes about a client by itself. The second one only matters
# together with a sign-out address, which would be noticed.
NOTED = ("client.secret.creation.time", "backchannel.logout.session.required")
# Identity itself turns away everyone without the role, for an app that cannot do it. See PersonAccess in the engine.
MAY_USE = "identityUse"
ONLY_CHOSEN = {"goreecloud.person-access": "explicit-v1"}
# The attribute of an account that says until when somebody has an app.
ENDS = "access-ends"


def approved_apps():
    """The reviewed list. No other app can be connected."""
    return json.loads((SOURCE / "apps.json").read_text(encoding="utf-8"))


def app_records(app, host, keys):
    """The exact records for an approved app at this address. Raises ValueError."""
    if only_programs(app):
        return program_records(app, host, keys)
    library()
    from service_access import build_api, build_assistant_client, build_browser_app, build_gate_client, build_permission, build_person_client, build_phone_app, build_phone_part, build_program_part, build_scope
    if on_phone(app) or outside(app):
        if host:
            raise ValueError("this app runs on a phone. Leave --host out" if on_phone(app) else "this app runs somewhere else. Leave --host out")
    elif not host or not HOST_NAME.fullmatch(PORT.sub("", host)) or (port := PORT.search(host)) and not 1024 <= int(port[1]) <= 65535:
        raise ValueError("--host is a full host name in small letters, such as app.example.org or app.example.org:8443")
    if None in keys.values():  # Never fall back to a shared secret.
        raise ValueError("Name one or two public keys")
    clients = {}
    for client, how in app["clients"].items():
        if how["kind"] == "api":
            record = build_api(how["service"], public_keys=keys[client])
        elif how["kind"] == "browser":
            record = build_browser_app(client, f"https://{host}{how['callback']}", list(app["roles"].values()))
        elif how["kind"] == "gate":
            record = build_gate_client(client, f"https://{host}{how['callback']}", f"https://{host}{how['left']}", keys[client])
        elif how["kind"] == "assistant":
            record = build_assistant_client(client, how["callback"], app["scopes"], how["days"], app["title"].removeprefix("GoreeCloud "), how["stays"])
        elif how["kind"] == "phone part":
            record = build_phone_part(client, how["package"], how["callback"], how["of"])
        elif how["kind"] == "program part":
            record = build_program_part(client, how["of"], how["name"], keys[client])
        elif how["kind"] == "phone":
            record = build_phone_app(client, how["package"], how["callback"], how["scopes"], account_name=how["account_name"],
                                     name_and_email=how.get("name_and_email", False), stays=how.get("stays", True))
        else:
            record = build_person_client(client, "web", f"https://{host}{how['callback']}", how["scopes"], account_name=how["account_name"],
                                         public_keys=keys[client], name_and_email=how.get("name_and_email", False))
        if record["clientId"] != client:
            raise ValueError(f"{client} has another name in the list")
        if by_choice(app) and client == people_client(app):
            record["attributes"] = {**record["attributes"], **ONLY_CHOSEN}
        clients[client] = {**record, "name": how.get("name", app["title"]), "enabled": True}
    named = app.get("permissions", {})
    # An outside assistant takes only its own explicitly described permissions, never another app's API audience.
    if outside(app) and (len(clients) != 1 or set(named) != set(app["scopes"])):
        raise ValueError("An outside assistant needs one client and a description of each of its permissions")
    if named and not outside(app):
        raise ValueError("Only an outside assistant has named permissions")
    return {scope: build_permission(scope, *named[scope], list(named).index(scope) + 1) if scope in named else build_scope(scope) for scope in app["scopes"]}, clients


def by_choice(app):
    """Whether Identity itself turns away everybody whom the owner did not choose. Drive does that on its own."""
    return app.get("roles") == {"user": MAY_USE}


def is_closed(client):
    """Whether this live client is only for chosen people already."""
    return all((client.get("attributes") or {}).get(name) == value for name, value in ONLY_CHOSEN.items())


def engine_turns_away():
    """Whether the running engine knows this rule. An older one ignores it and lets everybody in."""
    return run("docker", "exec", f"{PROJECT}-identity-1", "sh", "-c", "grep -qF org/keycloak/protocol/oidc/PersonAccess.class "
               "/opt/identity/lib/lib/main/org.keycloak.keycloak-services-*.jar && echo yes", check=False).strip() == "yes"


def may_use_role(admin, client, make=False):
    """What a person needs for this app. None when it is not there."""
    mine = f"/clients/{client}/roles"
    if not (found := [r for r in admin.get(mine) if r["name"] == MAY_USE]) and make:
        admin("/" + SPACE + mine, payload={"name": MAY_USE}, expected=(201,))
        found = [r for r in admin.get(mine) if r["name"] == MAY_USE]
    return found[0] if found else None


def keep_people(admin, client):
    """Everybody who has an account now keeps an app that was open until now. Returns how many that are."""
    at, role = "/" + SPACE, may_use_role(admin, client, make=True)
    here = list(everyone(admin))
    for person in here:
        admin(f"{at}/users/{person['id']}/role-mappings/clients/{client}", payload=[role], expected=(204,))
    return len(here)


def only_programs(app):
    """An app that no person signs in to: an API, and the programs that may call it."""
    return all(how["kind"] in ("api", "program") for how in app["clients"].values())


def program_records(app, host, keys):
    library()
    from service_access import build_api, build_scope, build_service_client
    if host:
        raise ValueError("nobody opens this app in a browser. Leave --host out")
    if None in keys.values():  # Never fall back to a shared secret.
        raise ValueError("Name one or two public keys")
    clients = {}
    for client, how in app["clients"].items():
        if how["kind"] == "api":
            record = build_api(how["service"], public_keys=keys[client])
        else:
            record = build_service_client(client, how["scopes"], public_keys=keys[client])
        if record["clientId"] != client:
            raise ValueError(f"{client} has another name in the list")
        clients[client] = {**record, "name": app["title"], "enabled": True}
    return {scope: build_scope(scope) for scope in app["scopes"]}, clients


def with_keys(app):
    """Clients that run on a server and sign in with a key. A phone or a page in a browser cannot keep one, and an outside assistant offers none."""
    return [client for client, how in app["clients"].items() if how["kind"] not in ("browser", "phone", "phone part", "assistant")]


def other_services(app):
    """Services of another app that this app may call. DAV Admin calls the server of DAV."""
    local = set(app.get("permissions", {})) if outside(app) else set()
    return sorted({scope.split(".")[0] + "-api" for scope in app["scopes"] if scope not in local} - {how["service"] + "-api" for how in app["clients"].values() if how["kind"] == "api"})


def borrowed(name):
    """Permissions that this app uses and another app brings. They stay when this app goes. Contacts borrows one from DAV Connect."""
    apps = approved_apps()
    brought = {scope for other, app in apps.items() if other != name and not outside(app) for scope in app["scopes"]
               if any(how["kind"] == "api" and how["service"] == scope.split(".")[0] for how in app["clients"].values())}
    return brought & set(apps[name]["scopes"])


def people_client(app):
    """The one client that people sign in to."""
    client, = [client for client, how in app["clients"].items() if how["kind"] in ("web", "browser", "phone", "gate", "assistant")]
    return client


def phone_parts(app):
    """Phone apps of an app that people also open in a browser."""
    return [client for client, how in app["clients"].items() if how["kind"] == "phone part"]


def fresh(theme):
    """Browsers keep the files of the sign-in pages for 30 days. Their address changes with their content."""
    digest = hashlib.sha256()
    for path in sorted(p for p in theme.rglob("*") if p.is_file()):
        digest.update(path.relative_to(theme).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:12]


def theme_apps():
    """What the sign-in page may call an app that opens, and its icon. My account greets people itself."""
    return "\n" + "".join(f"app.{client}=/account/icons/{name}.svg {app['title'].removeprefix('GoreeCloud ')}\n" for name, app in approved_apps().items()
                          for client, how in app["clients"].items() if how["kind"] in ("web", "browser", "phone", "gate", "phone part")) + f"app.{ADMIN}=admin.svg Identity Admin\n" + "".join(
                              # What is left when somebody's time with an app is over.
                              f"after.{client}={app['after']}\n" for app in approved_apps().values() if app.get("after") for client in (people_client(app), *phone_parts(app)))


def program_parts(app):
    """Programs of the owner that use an app of people. Each has an account of its own, with one role."""
    return [client for client, how in app["clients"].items() if how["kind"] == "program part"]


def without_programs(app, but=()):
    """Programs are optional: an app is complete without them."""
    return {**app, "clients": {client: how for client, how in app["clients"].items() if how["kind"] != "program part" or client in but}}


def on_phone(app):
    return app["clients"][people_client(app)].get("package")


def outside(app):
    """The address of an assistant that runs on somebody else's servers."""
    if only_programs(app):
        return None
    how = app["clients"][people_client(app)]
    return how["callback"] if how["kind"] == "assistant" else None


def place(app, host):
    if only_programs(app):
        return "for programs"
    if outside(app):
        return f"in {app['clients'][people_client(app)]['name']}, at {outside(app)}"
    return f"on the phone, as {on_phone(app)}" if on_phone(app) else f"at https://{host}"


def unlike(record, live):
    """Which parts of a live client or scope are not as in its record."""
    def plain(value):
        return sorted(value) if isinstance(value, list) else value

    def set_only(values):
        return {n: v for n, v in (values or {}).items() if v not in (None, "", "false") and n not in NOTED}

    def mappers(entry):
        return sorted((m["name"], m["protocolMapper"], sorted(set_only(m["config"]).items())) for m in entry.get("protocolMappers") or [])

    # A missing title changes nothing about what a client may do.
    found = [n for n, v in record.items() if n not in ("attributes", "protocolMappers") and plain(live.get(n)) != plain(v) and (n != "name" or live.get(n))]
    if set_only(record["attributes"]) != set_only(live.get("attributes")):
        found.append("attributes")
    if mappers(record) != mappers(live):
        found.append("protocolMappers")
    # Not in our records, but each could open another way in.
    return found + [n for n in ("authenticationFlowBindingOverrides", "authorizationServicesEnabled", "rootUrl", "adminUrl") if live.get(n)]


def app_state(admin, name):
    """Where an approved app is connected, and what differs from its records. None when it is not connected."""
    app = approved_apps()[name]
    live = {c["clientId"]: c for c in admin.get("/clients") if c["clientId"] in app["clients"]}
    if not live:
        return None
    app = without_programs(app, but=live)
    if missing := set(app["clients"]) - set(live):
        return None, [f"{client} is missing" for client in sorted(missing)]
    if only_programs(app):
        return None, program_differences(admin, app, live)
    web = people_client(app)
    host = None if on_phone(app) or outside(app) else urllib.parse.urlsplit((live[web]["redirectUris"] or [""])[0]).netloc
    try:
        scopes, clients = app_records(app, host, {client: json.loads(live[client]["attributes"].get("jwks.string", "null")) or {} for client in with_keys(app)})
    except ValueError as exc:
        return host, [str(exc)]
    found = [f"{client}: {', '.join(wrong)}" for client in clients if (wrong := unlike(clients[client], without_own_scope(live[client]) if client in program_parts(app) else live[client]))]
    if "roles" in app and (names := sorted(r["name"] for r in admin.get(f"/clients/{live[web]['id']}/roles"))) != sorted(app["roles"].values()):
        found.append(f"{web}: roles {', '.join(names) or 'none'}")
    for client in program_parts(app):
        if (held := roles_of_program(admin, live[client]["id"])) != {web: [app["roles"][app["clients"][client]["role"]]]}:
            found.append(f"{client}: may do something else in {', '.join(held) or 'no app'}")
        if tells_where(admin):
            found.append(f"{client}: its token tells the address of this machine")
    for client in phone_parts(app) + program_parts(app):
        shown = {n: sorted(r["name"] for r in part["mappings"]) for n, part in (admin.get(f"/clients/{live[client]['id']}/scope-mappings").get("clientMappings") or {}).items()}
        if shown != {web: sorted(app["roles"].values())}:
            found.append(f"{client}: shows other roles")
    held = {s["name"]: s for s in admin.get("/client-scopes")}
    return host, found + [f"{scope}: {', '.join(wrong)}" for scope in scopes if (wrong := unlike(scopes[scope], held.get(scope, {})))]


def tells_where(admin):
    """The parts of the engine's own scope that write the address of a program into each of its tokens."""
    library()
    from service_access import CALLER_NETWORK_CLAIMS
    own = next((s for s in admin.get("/client-scopes") if s["name"] == "service_account"), {})
    return [f"/client-scopes/{own['id']}/protocol-mappers/models/{m['id']}" for m in own.get("protocolMappers") or [] if m["config"].get("claim.name") in CALLER_NETWORK_CLAIMS]


def roles_of_program(admin, client):
    """The roles that a program's own account holds, by client."""
    account = admin.get(f"/clients/{client}/service-account-user")["id"]
    return {n: sorted(r["name"] for r in part["mappings"]) for n, part in (admin.get(f"/users/{account}/role-mappings").get("clientMappings") or {}).items()}


def program_differences(admin, app, live):
    try:
        scopes, clients = app_records(app, None, {client: json.loads(live[client]["attributes"].get("jwks.string", "null")) or {} for client in with_keys(app)})
    except ValueError as exc:
        return [str(exc)]
    held = {s["name"]: s for s in admin.get("/client-scopes")}
    return [f"{client}: {', '.join(wrong)}" for client in clients if (wrong := unlike(clients[client], without_own_scope(live[client])))] + \
           [f"{scope}: {', '.join(wrong)}" for scope in scopes if (wrong := unlike(scopes[scope], held.get(scope, {})))]


def without_own_scope(live):
    # The engine adds its own scope for a program that signs in as itself.
    return {**live, "defaultClientScopes": [s for s in live.get("defaultClientScopes") or [] if s != "service_account"]}


def is_sender(app, live):
    """Whether this client is a program that may only send to the app. The app's own installer adds and disables these."""
    library()
    from service_access import build_service_client
    live = without_own_scope(live)
    try:
        keys = json.loads(live["attributes"].get("jwks.string") or "null")
        return not unlike({**build_service_client(live["clientId"], [app["senders"]], public_keys=keys), "enabled": live["enabled"]}, live)
    except ValueError:
        return False


def connected_apps(admin):
    """The apps for people that this program connected, with their addresses."""
    return {name: found[0] for name, app in approved_apps().items() if "registers_itself" not in app and not only_programs(app) and (found := app_state(admin, name)) and (found[0] or on_phone(app))}


def show_apps():
    """My account shows the apps that are connected now."""
    hosts = connected_apps(operator())
    if hosts != settings().get("apps", {}):
        remember(apps=hosts)
        compose("up", "--detach", "--no-build")
        healthy()


def contact(args):
    """Who gets a report from My account. Only people with an account see the address."""
    if args.email != "none" and not re.fullmatch(r"[A-Za-z0-9._+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}", args.email):
        fail("name one email address, or none")
    remember(contact="" if args.email == "none" else args.email)
    compose("up", "--detach", "--no-build")
    healthy()
    print("Changed.")


def chosen_app(name):
    apps = approved_apps()
    if name not in apps:
        fail("this app is not in the reviewed list. Approved apps: " + ", ".join(sorted(apps)))
    return apps[name]


def connect(args):
    app, at = chosen_app(args.app), "/" + SPACE
    if not state("ready").exists():
        fail("not started yet")
    if how := app.get("registers_itself"):
        fail(f"{app['title']} registers itself with {how}")
    programs = []
    if program_parts(app):
        if args.keys:
            programs = [client for client in program_parts(app) if (Path(args.keys) / (client + ".json")).exists()]
            if not programs:
                fail("--keys is the folder with the public key of a program: " + ", ".join(client + ".json" for client in program_parts(app)))
        app = without_programs(app, but=programs)
    try:
        if bool(args.keys) != bool(with_keys(app)):
            fail("--keys is needed" if with_keys(app) else "this app has no keys. Leave --keys out")
        keys = {client: json.loads((Path(args.keys) / (client + ".json")).read_text(encoding="utf-8")) for client in with_keys(app)}
        scopes, clients = app_records(app, args.host, keys)
    except OSError:
        fail(f"--keys is the folder with the app's public keys: {', '.join(client + '.json' for client in with_keys(app))}")
    except ValueError as exc:
        fail("the public keys are not JSON" if isinstance(exc, json.JSONDecodeError) else str(exc))
    print(f"{app['title']} {place(app, args.host)} may:")
    print("".join(f"- {what}\n" for what in [*app["may"], *(app["clients"][client]["may"] for client in programs)]) + "".join(f"Key of {client}: {', '.join(k['kid'] for k in keys[client]['keys'])}\n" for client in keys), end="")
    if not args.yes:
        print("Nothing has changed. Repeat this with --yes to connect it. Identity restarts then, and nobody can sign in for about a minute.")
        return
    if by_choice(app) and not engine_turns_away():
        fail("this Identity is too old: it would let everybody in. Install the current one first")
    with full_access() as admin:
        # Before the record says so. Otherwise people would lose the app for a moment, and with it their sign-in.
        was_open = by_choice(app) and any(not is_closed(c) and keep_people(admin, c["id"]) for c in admin.get("/clients?clientId=" + people_client(app)))
        for service in other_services(app):
            if not admin.get("/clients?clientId=" + service):
                fail(f"{service} is not here yet. Connect the app that brings it first")
        held = {s["name"]: s for s in admin.get("/client-scopes")}
        for scope, record in scopes.items():
            if scope not in held:
                admin(at + "/client-scopes", payload=record, expected=(201,))
            elif unlike(record, held[scope]):
                fail(f"look into this by hand: {scope} exists and is different")
        for client, record in clients.items():
            found = admin.get("/clients?clientId=" + client)
            if found:
                # Keep the client, so that nobody has to sign in again only for a new key.
                mine = f"{at}/clients/{found[0]['id']}"
                admin(mine, method="PUT", payload={**found[0], **record, "attributes": {**found[0]["attributes"], **record["attributes"]}}, expected=(204,))
                if not unlike(record, without_own_scope(json.loads(admin(mine)))):
                    continue
                admin(mine, method="DELETE", expected=(204,))
            admin(at + "/clients", payload=record, expected=(201,))
        if "roles" in app:
            mine = f"/clients/{admin.get('/clients?clientId=' + people_client(app))[0]['id']}/roles"
            present = {role["name"] for role in admin.get(mine)}
            for role in app["roles"].values():
                if role not in present:
                    admin(at + mine, payload={"name": role}, expected=(201,))
            roles = [role for role in admin.get(mine) if role["name"] in app["roles"].values()]
            for client in phone_parts(app) + programs:
                part, main = (admin.get("/clients?clientId=" + name)[0]["id"] for name in (client, people_client(app)))
                admin(f"{at}/clients/{part}/scope-mappings/clients/{main}", payload=roles, expected=(204,))
            for part in tells_where(admin) if programs else ():
                admin(at + part, method="DELETE", expected=(204,))
            for client in programs:
                part, main = (admin.get("/clients?clientId=" + name)[0]["id"] for name in (client, people_client(app)))
                account = admin.get(f"/clients/{part}/service-account-user")["id"]
                role = app["roles"][app["clients"][client]["role"]]
                admin(f"{at}/users/{account}/role-mappings/clients/{main}", payload=[r for r in roles if r["name"] == role], expected=(204,))
            if was_open:  # Again, in case the record had to be made anew.
                keep_people(admin, admin.get("/clients?clientId=" + people_client(app))[0]["id"])
            put_account(admin)
        if outside(app):  # The key of this machine may not see it, so take it now.
            mine, = admin.get("/clients?clientId=" + people_client(app))
            secret = admin.get(f"/clients/{mine['id']}/client-secret")["value"]
    host, wrong = app_state(operator(), args.app)
    if wrong or host != args.host:
        fail("PROBLEM: it is not as approved: " + "; ".join(wrong))
    show_apps()
    if outside(app):
        kept = state("handover", people_client(app) + ".secret")
        private(kept, secret)
        print(f"Its secret is in {kept}. Give it to the app and to the service, then delete this file.")
    print("Connected." + (" Everybody who has an account now can still use it. A new person needs: allow NAME " + args.app if was_open else
                          f" Nobody can use it until you allow it: allow NAME {args.app}" if "roles" in app else ""))


def restrict(args):
    """From now on an app that was open to everybody is only for the people whom the owner chooses."""
    app, admin = chosen_app(args.app), operator()
    if not by_choice(app):
        fail(f"{app['title']} decides itself who may use it")
    web = people_client(app)
    if not (found := admin.get("/clients?clientId=" + web)):
        fail(f"{app['title']} is not connected")
    closed = is_closed(found[0])
    if not closed if args.undo else closed and may_use_role(admin, found[0]["id"]):
        print("Nothing to change.")
        return
    count = len(list(everyone(admin)))
    if args.undo:
        print(f"Everybody with an account could use {app['title']} again, also people who may not now. Who was chosen is forgotten.")
    else:
        if not engine_turns_away():
            fail("this Identity is too old: it would let everybody in. Install the current one first")
        print(f"Nobody gets into {app['title']}, because its record is not finished. Afterwards you can choose who may use it." if closed else
              f"{app['title']} would be only for people whom you choose. {count} {'person has' if count == 1 else 'people have'} an account now and would keep it. A new person would not have it.")
    if not args.yes:
        print("Nothing has changed. Repeat this with --yes. Identity restarts then, and nobody can sign in for about a minute.")
        return
    with full_access() as admin:
        live, = admin.get("/clients?clientId=" + web)
        at = f"/{SPACE}/clients/{live['id']}"
        if closed and not args.undo:
            may_use_role(admin, live["id"], make=True)
        elif not args.undo:
            keep_people(admin, live["id"])
        # The engine removes what is empty.
        admin(at, method="PUT", payload={**live, "attributes": {**live["attributes"], **(dict.fromkeys(ONLY_CHOSEN, "") if args.undo else ONLY_CHOSEN)}}, expected=(204,))
        if not args.undo:
            put_account(admin)
        elif may_use_role(admin, live["id"]):
            admin(f"{at}/roles/{MAY_USE}", method="DELETE", expected=(204,))
    live, = operator().get("/clients?clientId=" + web)
    if is_closed(live) == args.undo:
        fail("PROBLEM: the change was not kept")
    print(f"{app['title']} is open to everybody with an account." if args.undo else
          f"Done. {app['title']} is only for people whom you choose: allow NAME {args.app}, disallow NAME {args.app}, or in the admin app.")


def roles_of(admin, app, at):
    """Where this person's roles in this app are kept, and the roles that the app has. None when it is not connected."""
    if not (found := admin.get("/clients?clientId=" + people_client(app))):
        return None
    return f"{at}/role-mappings/clients/{found[0]['id']}", {r["name"]: r for r in admin.get(f"/clients/{found[0]['id']}/roles")}


def allow(args, wanted=None):
    """Say who may use an app, and as what. The person signs in again afterwards."""
    app, admin = chosen_app(args.app), operator()
    if only_programs(app):
        fail(f"nobody signs in to {app['title']}. Only programs use it")
    if "roles" not in app:
        fail(f"{app['title']} keeps its own list of people")
    if getattr(args, "admin", False) and "admin" not in app["roles"]:
        fail(f"{app['title']} has nothing to administer")
    _, at = find(admin, args.name)
    if not (found := roles_of(admin, app, at)):
        fail(f"{app['title']} is not connected")
    mine, roles = found
    if by_choice(app) and not is_closed(admin.get("/clients?clientId=" + people_client(app))[0]):
        fail(f"{app['title']} is still open to everybody with an account. Change that first: restrict {args.app}")
    if by_choice(app) and MAY_USE not in roles:
        fail(f"the record of {app['title']} is not finished, and nobody gets in. Finish it first: restrict {args.app}")
    wanted = {app["roles"]["admin" if args.admin else "user"]} if wanted is None else wanted
    days = getattr(args, "days", None)
    if days is not None and (args.admin or not 1 <= days <= 730):
        fail("--days is a number from 1 to 730, and somebody who administers an app has it without an end")
    # The end first, so that nobody has it longer than intended if this stops halfway.
    moved = set_end(admin, at, app, days)
    held = {r["name"] for r in json.loads(admin(mine))}
    if held == wanted:
        print(f"{args.name} may use {app['title']} for {days} {'day' if days == 1 else 'days'} from now." if days else "The end is gone." if moved else "Nothing to change.")
        return
    # Take away first, so that nobody holds more than intended if this stops halfway.
    if old := held - wanted:
        admin(mine, method="DELETE", payload=[roles[name] for name in sorted(old)], expected=(204,))
        admin(at + "/logout", method="POST", expected=(204,))
    if new := wanted - held:
        admin(mine, payload=[roles[name] for name in sorted(new)], expected=(204,))
    if {r["name"] for r in json.loads(admin(mine))} != wanted:
        fail("PROBLEM: the change was not kept")
    print(f"{args.name} may use {app['title']}{' and administer it' if args.admin and wanted else ''}{f' for {days} days from now' if days and wanted else ''}." if wanted else
          f"{args.name} may not use {app['title']} any more. The person is signed out everywhere. An open page stops within 5 minutes.")


def disallow(args):
    args.admin = False
    allow(args, set())


def disconnect(args):
    app, at = chosen_app(args.app), "/" + SPACE
    if how := app.get("registers_itself"):
        fail(f"{app['title']} removes itself with its own installer")
    if args.program:
        if args.program not in program_parts(app):
            fail("this app has no such program" + "".join(f". Programs: {', '.join(names)}" for names in [program_parts(app)] if names))
        # Its account in Identity goes with it. The app itself, and everyone who uses it, stay.
        app = {**app, "title": f"{app['title']} for the program {args.program}", "scopes": [], "clients": {args.program: app["clients"][args.program]}}
    app = {**app, "scopes": [scope for scope in app["scopes"] if scope not in borrowed(args.app)]}
    clients = operator().get("/clients")
    if not any(c["clientId"] in app["clients"] for c in clients):
        fail(f"{app['title']} is not connected")
    if others := sorted(c["clientId"] for c in clients if c["clientId"] not in app["clients"] and set(app["scopes"]) & {*c.get("defaultClientScopes", ()), *c.get("optionalClientScopes", ())}):
        fail(f"{', '.join(others)} uses {app['title']}. Disconnect that first")
    if not args.yes:
        print(f"{'The program' if args.program else 'Nobody'} could {'not ' if args.program else ''}sign in to {app['title'].split(' for the program ')[0]} any more. It keeps its own data. Nothing has changed. Repeat this with --yes. Identity restarts then, and nobody can sign in anywhere for about a minute.")
        return
    with full_access() as admin:
        for client in admin.get("/clients"):
            if client["clientId"] in app["clients"]:
                admin(f"{at}/clients/{client['id']}", method="DELETE", expected=(204,))
        for scope in admin.get("/client-scopes"):
            if scope["name"] in app["scopes"]:
                admin(f"{at}/client-scopes/{scope['id']}", method="DELETE", expected=(204,))
    show_apps()
    print("Disconnected.")


# --- People -------------------------------------------------------------------

def named(admin, name):
    return admin.get("/users?" + urllib.parse.urlencode({"username": name, "exact": "true"}))


def find(admin, name):
    found = named(admin, name)
    if len(found) != 1:
        fail(f"there is no account named {name}")
    return found[0], f"/{SPACE}/users/{found[0]['id']}"


def pause_of(person):
    return f"/{SPACE}/attack-detection/brute-force/users/{person['id']}"


def hand_over(name, act):
    """Make a temporary password, use it, and leave it in a private file. Never print it."""
    letters = "abcdefghjkmnpqrstuvwxyz23456789"
    word = "-".join("".join(secrets.choice(letters) for _ in range(4)) for _ in range(5))
    path = state("handover", name + ".txt")
    private(path, f"Open https://{settings()['host']}/\nUsername: {name}\nTemporary password: {word}\nUse it within {FIRST_PASSWORD_DAYS} days.\n")
    try:
        act({"type": "password", "value": word, "temporary": True})
    except BaseException:
        path.unlink()
        raise
    print(f"The temporary password is in {path}\nGive it to the person directly, not by email. Then delete the file.\n"
          f"It ends after {FIRST_PASSWORD_DAYS} days if nobody uses it. After that, start-over {name} makes a new one.")


def add(args):
    admin = operator()
    library()
    from client_registration import CLIENT_ID
    if not CLIENT_ID.fullmatch(args.name):
        fail("a username has 3 to 64 lowercase letters, digits or hyphens, and starts with a letter")
    if named(admin, args.name):
        fail("that username is taken")
    hand_over(args.name, lambda credential: admin(f"/{SPACE}/users", expected=(201,), payload={
        "username": args.name, "enabled": True, "email": args.email, "emailVerified": True,
        "firstName": args.first, "lastName": args.last, "credentials": [credential]}))
    by_hand(find(admin, args.name)[0], "created")
    tip("browser", "The admin app does this in the browser too: identity.py admin HOST --network NETWORK")


def methods(admin, at):
    """Everything that can sign this person in, the passkeys by name, and the number of unused codes."""
    held = json.loads(admin(at + "/credentials"))
    passkeys = {c["id"]: c.get("userLabel") or "unnamed" for c in held if c["type"] == PASSKEY}
    codes = sum(json.loads(c["credentialData"]).get("remainingCodes", 0) for c in held if c["type"] == CODES)
    return held, passkeys, codes


def everyone(admin):
    first = 0
    while batch := admin.get(f"/users?first={first}&max=100"):
        first += len(batch)
        yield from batch


def first_password(admin, person):
    """The unused first password of a person: its record, None if it has ended, or False if there is no such thing."""
    if "UPDATE_PASSWORD" not in person["requiredActions"]:
        return False
    return next((c for c in methods(admin, f"/{SPACE}/users/{person['id']}")[0] if c["type"] == "password"), None)


def overdue(item, days=FIRST_PASSWORD_DAYS, now=None):
    # A record without a time counts as old.
    return bool(item) and (now or time.time()) - (item.get("createdDate") or 0) / 1000 >= days * 86400


def end_first_passwords(admin, days=FIRST_PASSWORD_DAYS):
    ended = 0
    for person in everyone(admin):
        if overdue(item := first_password(admin, person), days):
            at = f"/{SPACE}/users/{person['id']}"
            admin(f"{at}/credentials/{urllib.parse.quote(item['id'], safe='')}", method="DELETE", expected=(204,))
            admin(at + "/logout", method="POST", expected=(204,))
            state("handover", person["username"] + ".txt").unlink(missing_ok=True)
            ended += 1
    return ended


def forget_photos(admin):
    """A photo goes with its account, whoever deleted that and however."""
    here = {person["id"] for person in everyone(admin)}
    for photo in state("photos").glob("*.jpg"):
        if photo.stem not in here:
            photo.unlink()


def save_photos(target):
    with tarfile.open(target, "w") as tar:
        for photo in sorted(state("photos").glob("*.jpg")):
            tar.add(photo, photo.name)


def put_photos(source):
    """Only what save_photos could have written. The time stays, because people see it."""
    with tarfile.open(source) as tar:
        for entry in tar:
            if not entry.isreg() or not PHOTO.fullmatch(entry.name) or entry.size > 1 << 20:
                fail("the photos in this backup are not as they should be")
            path = state("photos", entry.name)
            path.write_bytes(tar.extractfile(entry).read())
            os.utime(path, (entry.mtime, entry.mtime))


def expire(args):
    """Runs every hour, so it says nothing about anybody, and a stopped Identity is no error."""
    if not state("ready").exists() or run("docker", "inspect", f"{PROJECT}-identity-1", "--format", "{{.State.Health.Status}}", check=False).strip() != "healthy":
        print("Identity is not running. Nothing has changed.")
        return
    admin = operator()
    print("Unused first passwords ended:", end_first_passwords(admin, args.days))
    forget_photos(admin)
    save_health()


def units():
    """This package's two files for the machine's own scheduler."""
    folder, name = Path.home() / ".config/systemd/user", PROJECT + "-expire"
    return name, {folder / (name + ".service"): f"""[Unit]
Description=GoreeCloud Identity: end first passwords that nobody used

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B "{str(HOME).replace('%', '%%')}/identity.py" expire
TimeoutStartSec=10min
UMask=0077
NoNewPrivileges=yes
""", folder / (name + ".timer"): f"""[Unit]
Description=Every hour: {name}

[Timer]
OnCalendar=hourly
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
"""}


def wish_units():
    """Two more files, only with the admin app: its wishes are done within a moment."""
    folder, name = Path.home() / ".config/systemd/user", PROJECT + "-wishes"
    return name, {folder / (name + ".service"): f"""[Unit]
Description=GoreeCloud Identity: do what the admin app asked for

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B "{str(HOME).replace('%', '%%')}/identity.py" wishes
TimeoutStartSec=20min
UMask=0077
NoNewPrivileges=yes
""", folder / (name + ".path"): f"""[Unit]
Description=When the admin app asks: {name}

[Path]
DirectoryNotEmpty={str(state("admin/wishes")).replace('%', '%%')}

[Install]
WantedBy=paths.target
"""}


def scheduler(*args):
    """Whether the machine's own scheduler did this. Some machines have none for a normal account."""
    try:
        return subprocess.run(["systemctl", "--user", *args], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def scheduled():
    # Without lingering, it would only run while this account is signed in to the machine.
    return scheduler("is-active", "--quiet", units()[0] + ".timer") and run("loginctl", "show-user", str(os.getuid()), "--property=Linger", "--value", check=False).strip() == "yes"


def schedule():
    name, files = units()
    wanted, more = wish_units() if settings().get("admin") else (None, {})
    if not scheduler("show-environment"):
        return False
    for path, text in {**files, **more}.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8")
    return scheduler("daemon-reload") and scheduler("enable", "--now", name + ".timer") and (not wanted or scheduler("enable", "--now", wanted + ".path")) and scheduled()


def unschedule_wishes():
    name, files = wish_units()
    if any(path.exists() for path in files):
        scheduler("disable", "--now", name + ".path")
        for path in files:
            path.unlink(missing_ok=True)
        scheduler("daemon-reload")


def unschedule():
    unschedule_wishes()
    name, files = units()
    if any(path.exists() for path in files):
        scheduler("disable", "--now", name + ".timer")
        for path in files:
            path.unlink(missing_ok=True)
        scheduler("daemon-reload")


def people(args=None):
    admin = operator()
    limited = {app["title"]: (app, live[0]) for app in approved_apps().values() if "roles" in app and (live := admin.get("/clients?clientId=" + people_client(app)))}
    for person in everyone(admin):
        _, passkeys, codes = methods(admin, f"/{SPACE}/users/{person['id']}")
        notes = ["paused"] * json.loads(admin(pause_of(person)))["disabled"] + ["still setting up"] * bool(person["requiredActions"])
        notes += ["first password has ended, start-over makes a new one"] * (first_password(admin, person) is None)
        print(f"{person['username']}: {''.join(n + '; ' for n in notes)}passkeys: {', '.join(passkeys.values()) or 'none'}; recovery codes left: {codes}", end="")
        for title, (app, client) in limited.items():
            held = {r["name"] for r in json.loads(admin(f"/{SPACE}/users/{person['id']}/role-mappings/clients/{client['id']}"))}
            as_what = [what for what, role in app["roles"].items() if role in held]
            if as_what and (end := ends_of(person).get(people_client(app))) is not None:
                as_what.append(f"{'until' if end > time.time() else 'ended'} {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(end))}")
            if by_choice(app) and not is_closed(client):
                as_what = ["like everybody"]
            print(f"; {title}: {', '.join(as_what) or 'no'}", end="")
        print(f"; ID: {person['id']}" if args and args.ids else "")


def remove_device(args):
    admin = operator()
    person, at = find(admin, args.name)
    _, passkeys, codes = methods(admin, at)
    found = [key for key, label in passkeys.items() if label == args.device]
    if len(found) != 1:
        fail(f"{args.name} has these passkeys: {', '.join(passkeys.values()) or 'none'}")
    if len(passkeys) == 1 and not codes:
        fail("nothing else protects this account, so its password alone would be enough. Use start-over")
    by_hand(person, "passkey-removed")
    admin(f"{at}/credentials/{urllib.parse.quote(found[0], safe='')}", method="DELETE", expected=(204,))
    admin(at + "/logout", method="POST", expected=(204,))
    forget_phones(person)
    print("Removed. The person is signed out everywhere.")


def unpause(args):
    admin = operator()
    admin(pause_of(find(admin, args.name)[0]), method="DELETE", expected=(204,))
    print("The account is not paused any more.")


def start_over(args):
    """See docs/ACCOUNT-SECURITY.md. The set-up steps come first, so that the account is never without them."""
    admin = operator()
    person, at = find(admin, args.name)
    steps = ["UPDATE_PASSWORD", *(a["alias"] for a in rules()["requiredActions"] if a["defaultAction"])]
    by_hand(person, "started-over")
    admin(at, method="PUT", payload={**person, "requiredActions": steps}, expected=(204,))
    for item in methods(admin, at)[0]:
        admin(f"{at}/credentials/{urllib.parse.quote(item['id'], safe='')}", method="DELETE", expected=(204,))
    admin(at + "/logout", method="POST", expected=(204,))
    forget_phones(person)
    admin(pause_of(person), method="DELETE", expected=(204,))
    hand_over(args.name, lambda credential: admin(at + "/reset-password", method="PUT", payload=credential, expected=(204,)))
    if set(find(admin, args.name)[0]["requiredActions"]) != set(steps):
        fail("the set-up steps are missing. Do not hand over the password. Run start-over again")


# --- Backup and restore -------------------------------------------------------

# The admin app's key and its record of changes, by their names in a backup.
ADMIN_FILES = {"admin.key": "admin-key/admin.key", "changes.jsonl": "admin/changes.jsonl", "known.json": "admin/known.json", "guides.json": "admin/guides.json",
               "watchers.json": "admin/watchers.json"}
PHOTO = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.jpg")


def database(command, **kwargs):
    return compose("exec", "-T", "database", "sh", "-c", 'export MYSQL_PWD="$(cat /run/identity/password)"; exec ' + command, text=False, **kwargs)


def saved():
    return sorted(p for p in BACKUPS.glob("*Z") if p.is_dir())


def untouched():
    """Names the backup after which Identity has not run again. Only that one still holds every sign-in as it is."""
    return BACKUPS / "nothing-ran-since"


def runs_again():
    """Call this before Identity starts, by whatever way."""
    untouched().unlink(missing_ok=True)


def backup(args):
    if not state("ready").exists():
        fail("nothing to back up yet")
    os.umask(0o077)
    if args.for_update:
        # Nobody can sign in, sign out or renew a sign-in from here on.
        compose("stop", "entrance", "identity")
        compose("up", "--detach", "--wait", "database")
    # Otherwise a backup is made while Identity runs, and sessions can end right after it.
    runs_again()
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    BACKUPS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BACKUPS, suffix=".part") as work:
        part = Path(work) / name
        part.mkdir()
        dump = database("mariadb-dump --user=identity --single-transaction --quick --skip-lock-tables identity")
        if not dump.rstrip().rpartition(b"\n")[2].startswith(b"-- Dump completed"):
            fail("the database copy is incomplete")
        (part / "identity.sql.gz").write_bytes(gzip.compress(dump))
        shutil.copyfile(state("operator.key"), part / "operator.key")
        for name_there, path in ADMIN_FILES.items():
            if state(path).exists():
                shutil.copyfile(state(path), part / name_there)
        save_photos(part / "photos.tar")
        sums = {n: hashlib.sha256((part / n).read_bytes()).hexdigest() for n in ("identity.sql.gz", "operator.key", "photos.tar", *ADMIN_FILES) if (part / n).exists()}
        private(part / "manifest.json", json.dumps({**settings(), "space": SPACE, "made": name, "sha256": sums}, indent=2))
        part.rename(BACKUPS / name)
    for old in saved()[:-KEEP_BACKUPS]:
        shutil.rmtree(old)
    print(f"Backup saved in {BACKUPS / name}")
    if args.for_update:
        private(untouched(), name)
        print("Identity is stopped now. Go on with remove, install and restore. To give up the update, use start.")


def restore(args):
    """Only into a fresh installation, so that it can never overwrite accounts."""
    here = settings()["host"]
    if state("ready").exists() or any(state("database").iterdir()):
        fail("restore needs a fresh installation that has never been started")
    folder = Path(args.folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if (manifest["host"], manifest["space"]) != (here, SPACE):
        fail(f"this backup belongs to {manifest['host']}, and its passkeys work only there")
    for name in ("identity.sql.gz", "operator.key", *(n for n in ("photos.tar", *ADMIN_FILES) if n in manifest["sha256"] or (folder / n).exists())):
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != manifest["sha256"].get(name):
            fail(f"{name} is damaged")
    nothing_ended = untouched().exists() and untouched().read_text(encoding="utf-8") == folder.resolve().name and folder.resolve().parent == BACKUPS.resolve()
    compose("up", "--detach", "--wait", "database")
    database("mariadb --user=identity identity", input=gzip.decompress((folder / "identity.sql.gz").read_bytes()))
    private(state("operator.key"), (folder / "operator.key").read_text(encoding="utf-8"))
    for name, path in ADMIN_FILES.items():
        if name in manifest["sha256"]:
            # Like sessions, a revoked phone news key must not return from an older backup.
            text = "[]" if name == "watchers.json" and not nothing_ended else (folder / name).read_text(encoding="utf-8")
            private(state(path), text)
    if "photos.tar" in manifest["sha256"]:
        put_photos(folder / "photos.tar")
    private(state("ready"), "")
    remember(**{name: manifest[name] for name in ("contact", "apps", "admin", "admin_phone") if name in manifest})
    private(HOME / "identity.caddy", web_server_part(here, addresses(SERVICES), settings().get("admin_phone", "")))
    if settings().get("admin"):
        private(HOME / "identity-admin.caddy", admin_server_part())
    start()
    if nothing_ended:
        print("Everybody is still signed in, because Identity has not run since this backup.")
        return
    # Sessions that ended after the backup must not come back.
    operator()(f"/{SPACE}/logout-all", method="POST", expected=(200, 204))
    print(f"Accounts are as they were at {manifest['made']}. Repeat every remove-device and start-over made since then.")


# --- Check --------------------------------------------------------------------

def flow_steps(record, alias, level=0):
    flow, = [f for f in record["authenticationFlows"] if f["alias"] == alias]
    for step in flow["authenticationExecutions"]:
        yield level, step.get("flowAlias") or step["authenticator"], step["requirement"]
        if step["authenticatorFlow"]:
            yield from flow_steps(record, step["flowAlias"], level + 1)


def differences(admin):
    """Settings that no longer match the approved rules."""
    record, live = rules(), admin.get("")

    def plain(value):
        return sorted(value) if isinstance(value, list) else value

    found = [name for name, value in record.items() if name not in ("enabled", "requiredActions", "authenticationFlows", "authenticatorConfig")
             and plain(live.get(name)) != plain(value)]
    for flow in ("browserFlow", "directGrantFlow"):
        steps = admin.get(f"/authentication/flows/{urllib.parse.quote(record[flow])}/executions")
        if [(s["level"], s["displayName"] if s.get("authenticationFlow") else s["providerId"], s["requirement"]) for s in steps] != list(flow_steps(record, record[flow])):
            found.append(flow + " steps")
        used = [admin.get("/authentication/config/" + s["authenticationConfig"]) for s in steps if s.get("authenticationConfig")]
        if flow == "browserFlow" and [{"alias": c["alias"], "config": c["config"]} for c in used] != record["authenticatorConfig"]:
            found.append(flow + " step settings")
    actions = {a["alias"]: a for a in admin.get("/authentication/required-actions")}
    return found + [a["alias"] for a in record["requiredActions"] if any(actions.get(a["alias"], {}).get(n) != a[n] for n in ("enabled", "defaultAction"))]


def note_second_factor(admin, record):
    """Give an installation from before it the step that notes a second factor. True when it was added.

    It is off until it is complete, so a stop in the middle changes no sign-in.
    """
    from space_security import FORMS, PROOF, SIGN_IN
    at, quote = f"/{SPACE}/authentication", urllib.parse.quote
    wanted, new = list(flow_steps(record, SIGN_IN)), next(f for f in record["authenticationFlows"] if f["alias"] == PROOF)
    later = next(i for i, step in enumerate(wanted) if step[1] == PROOF)

    def steps():
        return admin.get(f"/authentication/flows/{quote(SIGN_IN)}/executions")

    def require(step, requirement):
        admin(f"{at}/flows/{quote(SIGN_IN)}/executions", method="PUT", payload={**step, "requirement": requirement}, expected=(202, 204))

    live = [(s["level"], s["displayName"] if s.get("authenticationFlow") else s["providerId"], s["requirement"]) for s in steps()]
    if live != wanted[:later]:
        return False  # Already there, or different in another way, which is for a person to look at.
    admin(f"{at}/flows/{quote(FORMS)}/executions/flow", payload={"alias": PROOF, "description": new["description"], "type": "basic-flow", "provider": "basic-flow"}, expected=(201,))
    added = next(s for s in steps() if s["displayName"] == PROOF)
    require(added, "DISABLED")
    settings_of = {c["alias"]: c for c in record["authenticatorConfig"]}
    for step in new["authenticationExecutions"]:
        admin(f"{at}/flows/{quote(PROOF)}/executions/execution", payload={"provider": step["authenticator"]}, expected=(201,))
        mine = [s for s in steps() if s.get("providerId") == step["authenticator"]][-1]
        require(mine, step["requirement"])
        admin(f"{at}/executions/{mine['id']}/config", payload=settings_of[step["authenticatorConfig"]], expected=(201,))
    require(next(s for s in steps() if s["displayName"] == PROOF), "CONDITIONAL")
    return True


def correct_names(admin):
    """Give connected apps the names of the reviewed list, where nothing else of them differs. Returns whom it renamed.

    A name is only for people to read. A later version can choose another one, and then it is no sign of trouble.
    """
    renamed = []
    for name, app in approved_apps().items():
        wrong = (app_state(admin, name) or (None, []))[1]
        for client, how in app["clients"].items():
            if client + ": name" in wrong:
                live, = [c for c in admin.get("/clients") if c["clientId"] == client]
                admin(f"/{SPACE}/clients/{live['id']}", method="PUT", payload={**live, "name": how.get("name", app["title"])}, expected=(204,))
                renamed.append(client)
    return renamed


def update_rules(_=None):
    """Bring the simple settings of a running installation up to the approved rules."""
    record = rules()
    with full_access() as admin:
        wrong = differences(admin)
        if REMOVING in wrong:  # An installation from before My account does not have this step.
            at, step = f"/{SPACE}/authentication", next(a for a in record["requiredActions"] if a["alias"] == REMOVING)
            if any(a["providerId"] == REMOVING for a in admin.get("/authentication/unregistered-required-actions")):
                admin(at + "/register-required-action", payload={"providerId": REMOVING, "name": step["name"]}, expected=(204,))
            admin(f"{at}/required-actions/{REMOVING}", method="PUT", payload=step, expected=(204,))
            wrong = differences(admin)
        if added := note_second_factor(admin, record):
            wrong = differences(admin)
        if odd := [name for name in wrong if name not in record or name in ("browserFlow", "directGrantFlow")]:
            fail("look into this by hand: " + ", ".join(odd))
        if wrong:
            admin("/" + SPACE, method="PUT", payload={**admin.get(""), **{name: record[name] for name in wrong}}, expected=(204,))
        if left := differences(admin):
            fail("still different: " + ", ".join(left))
        if added:
            wrong.append("the note about a second factor")
        if profile_differences(admin):
            put_profile(admin)
            wrong.append("what an account may hold")
        if account_differences(admin):
            put_account(admin)
            wrong.append("My account")
        if renamed := correct_names(admin):
            wrong.append("the names of " + ", ".join(renamed))
        if settings().get("admin") and admin_differences(admin):
            library()
            put_admin(admin)
            wrong.append("the admin app")
    show_apps()
    print("Updated: " + (", ".join(wrong) or "nothing was different"))


def findings():
    """Every problem, by what it is about, and the connected apps in words."""
    admin = operator()
    areas = {name: [] for name in ("rules", "apps", "backup", "first", "closed")}
    problems = areas["rules"]
    problems += ["changed rule: " + name for name in differences(admin)] + ["My account is not as approved: " + what for what in account_differences(admin)]
    problems += ["what an account may hold is not as approved: " + what for what in profile_differences(admin)]
    problems += ["the admin app is not as approved: " + what for what in admin_differences(admin)]
    if not admin.get("")["enabled"]:
        problems.append("the Space is closed")
    records = admin.get("/clients")
    clients = {c["clientId"]: c["enabled"] for c in records}
    problems += [f"{name} is open" for name in UNUSED_CLIENTS if clients.get(name)]
    problems = areas["closed"]
    joined = {part: set(run("docker", "inspect", f"{PROJECT}-{part}-1", "--format", "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}").split()) for part in parts()}
    for part in parts():
        if run("docker", "port", f"{PROJECT}-{part}-1").strip():
            problems.append(f"the {part} has a published port")
        if part not in ("entrance", "admin") and NETWORK in joined[part]:
            problems.append(f"the web server can reach the {part} without the entrance")
        if SERVICES in joined[part]:
            problems.append(f"services can reach the {part} without the web server")
    for name in sorted({SERVICES}.union(*joined.values())):
        if run("docker", "network", "inspect", name, "--format", "{{.Internal}}").strip() != "true":
            problems.append(f"the network {name} reaches the internet")
    problems = areas["apps"]
    if settings().get("apps", {}) != connected_apps(admin):
        problems.append("My account shows other apps than are connected: update-rules corrects that")
    apps, known = [], {PAGE, ACCOUNT, PHONE, OPERATOR, ADMIN, KEEPER, "account", "broker", "realm-management", *UNUSED_CLIENTS}
    for name, app in approved_apps().items():
        if found := app_state(admin, name):
            senders = [c for c in records if c["clientId"] not in app["clients"] and "senders" in app and is_sender(app, c)]
            apps.append(f"{app['title']} {place(app, found[0])}" + (f" (senders: {', '.join(sorted((c.get('name') or c['clientId']) + ('' if c['enabled'] else ', off') for c in senders))})" if senders else ""))
            known |= {c["clientId"] for c in senders}
            problems += [f"{app['title']} is not as approved: {wrong}" for wrong in found[1]]
            if by_choice(app) and any(c["clientId"] == people_client(app) and not is_closed(c) for c in records):
                problems.append(f"{app['title']} is open to everybody with an account: restrict {name} changes that")
            known |= set(app["clients"])
    if any(is_closed(c) for c in records) and not engine_turns_away():
        problems.append("this Identity is too old and lets everybody into the apps that are only for chosen people")
    if others := sorted(set(clients) - known):
        problems.append("not in the reviewed list: " + ", ".join(others))
    # A few hours late is no problem yet: the machine may just have started.
    if any(overdue(first_password(admin, person), FIRST_PASSWORD_DAYS + 0.25) for person in everyone(admin)):
        areas["first"].append(f"an unused first password is older than {FIRST_PASSWORD_DAYS} days: expire ends it")
    return areas, apps


def check(_=None):
    healthy(5)
    areas, apps = findings()
    problems = [problem for area in areas.values() for problem in area]
    if left := sorted(p.stem for p in state("handover").iterdir()):
        print("Passwords and secrets still to hand over and delete:", ", ".join(left))
    print(f"Unused first passwords: end after {FIRST_PASSWORD_DAYS} days" + ("" if scheduled() else ", but only when somebody runs expire"))
    print("Apps:", ", ".join(apps) or "none")
    print("Last backup:", saved()[-1].name if saved() else "never")
    if own := settings().get("admin"):
        print(f"Admin app: https://{own['host']}, only from {', '.join(own['networks'])}")
    if finger := settings().get("admin_phone"):
        print(f"Admin app of the phone: signed by {finger[:16]}")
    if problems:
        fail("PROBLEM: " + "; ".join(problems))
    print("OK. The account rules and the apps are as approved.")
    tip("backup", f"Copy {BACKUPS} to a second, encrypted place. Without that, a lost machine takes every account with it.")


# --- Setup in the terminal ----------------------------------------------------

STEPS = ("Programs", "Address", "Your account", "Web server")
LOGO = (" \u2584\u2584\u2584\u2584\u2584 ", "\u2588 \u2584\u2584\u2584 \u2588", "\u2588 \u2588 \u2588 \u2588", "\u2580 \u2588 \u2588 \u2580")
MINT, SOFT, STRONG = "38;2;94;242;192", "2", "1"


def colored(text, code):
    plain = not sys.stdout.isatty() or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb"
    return text if plain else f"\x1b[{code}m{text}\x1b[0m"


def tips_seen():
    try:
        return json.loads(state("tips.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def tip(name, text):
    """One hint after a command, once, and only for a person at a terminal."""
    if not sys.stdout.isatty() or not state().exists() or {name, "off"} & set(tips_seen()):
        return
    print(f"\n{colored('Tip', MINT)}  {text}\n     {colored('No more tips: setup --no-tips', SOFT)}")
    private(state("tips.json"), json.dumps([*tips_seen(), name]))


def asks(question, wanted=None, wrong="", suggestion=""):
    """Ask until the answer is usable. Ctrl+C leaves everything as it is."""
    while True:
        given = input(f"  {question:<13}{colored(f'[{suggestion}] ', SOFT) if suggestion else ''}").strip() or suggestion
        if given and (wanted is None or wanted(given)):
            return given
        print(colored(f"  {wrong or 'Please type something here.'}", SOFT))


def yes(question):
    return input(f"\n{question} {colored('[Y/n]', STRONG)} ").strip().lower() in ("", "y", "yes")


def missing_programs():
    """What this machine still needs, in words. It changes nothing."""
    found = []
    if sys.version_info < (3, 11):
        found.append("Python 3.11 or newer")
    for command, name in ((("docker", "info"), "Docker, and this account's right to use it"), (("docker", "compose", "version"), "Docker Compose")):
        try:
            if subprocess.run(command, capture_output=True, timeout=60).returncode:
                found.append(name)
        except (OSError, subprocess.TimeoutExpired):
            found.append(name)
    at = next(folder for folder in (HOME, *HOME.parents) if folder.exists())
    if shutil.disk_usage(at).free < 6 * 1024 ** 3:
        found.append(f"6 GB of free space at {at}")
    try:
        clock = subprocess.run(["timedatectl", "show", "--property=NTPSynchronized", "--value"], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        clock = ""
    if clock == "no":
        found.append("a clock that sets itself. Sign-ins fail when it is wrong")
    return found


def progress(done, now, notes):
    for n, name in enumerate(STEPS, 1):
        mark = colored("\u25cf", MINT) if n <= done else colored("\u25b8", MINT) if n == now else colored("\u25cb", SOFT)
        line = f"{n}  {name:<16}"
        print(mark, colored(line, STRONG) if n <= max(done, now) else colored(line, SOFT), notes.get(n, ""))


def answers(host):
    """Whether this address leads to this very Identity, as anybody on the internet would see it.

    An older server may still answer there. Only this one has these signing keys.
    """
    at = f"/realms/{SPACE}/protocol/openid-connect/certs"
    names = lambda text: {key["kid"] for key in json.loads(text)["keys"]}  # noqa: E731
    try:
        with urllib.request.urlopen(f"https://{host}{at}", timeout=10) as page:
            return names(page.read(1 << 20)) == names(request(at))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException):
        return False


def setup_state():
    """How far this machine is. It looks at the machine itself, so that a stop in the middle does no harm."""
    if not state("settings.json").exists():
        return 0, {}
    notes = {1: "Fine", 2: settings()["host"]}
    if not state("ready").exists():
        return 1, notes
    names = [p["username"] for p in everyone(operator())]
    if not names:
        return 2, notes
    return (4 if settings().get("guided") else 3), {**notes, 3: names[0] if len(names) == 1 else f"{len(names)} accounts"}


def setup(args):
    """Everything from an empty machine to the first sign-in. Every step can be stopped and goes on later."""
    if args.no_tips or args.again:
        if not state().exists():
            fail("not installed yet: run setup")
        private(state("tips.json"), json.dumps(["off"] if args.no_tips else []))
        if args.no_tips:
            return print("No more tips. setup --again brings them back.")
    if not sys.stdin.isatty():
        fail("setup asks questions, so it needs a terminal. install, start and add do the same without questions")
    try:
        guided(args)
    except (KeyboardInterrupt, EOFError):
        print("\nStopped. Run setup again to go on where you were.")
        sys.exit(130)


def guided(args):
    print()
    for n, line in enumerate(LOGO):
        print("  " + colored(line, MINT if n < 3 else SOFT), {1: "  " + colored(TITLE, STRONG), 2: "  One you. Every app."}.get(n, ""))
    print("\nThis sets up Identity on this server in 4 steps. You can stop at any time\nwith Ctrl+C and go on later. Nothing is open to the internet before step 4.\n")
    done, notes = setup_state()
    progress(done, done + 1, notes)
    if done == 4 and not args.again:
        print(f"\nEverything is set up: https://{settings()['host']}/\n" + colored("Look at it once more: setup --again", SOFT))
        return

    if done < 1:
        print("\n" + colored("Step 1 of 4: programs", STRONG))
        if wrong := missing_programs():
            print("This machine still needs:\n" + "".join(f"  - {what}\n" for what in wrong) + "Add that, then run setup again.")
            sys.exit(1)
        print("Docker, disk space and clock are fine. Now the three files of this version.")
        is_file = lambda name: Path(name).expanduser().is_file()  # noqa: E731
        for option, question in (("identity_zip", "Server ZIP"), ("client_key", "client-key"), ("entrance", "entrance")):
            if not getattr(args, option):
                setattr(args, option, asks(question, is_file, "There is no such file."))
            setattr(args, option, Path(getattr(args, option)).expanduser())

        print("\n" + colored("Step 2 of 4: address", STRONG))
        print("People open this address to sign in. Choose it for good: every passkey belongs\nto it, and stops working when it changes.\n")
        args.host = args.host or asks("Address", lambda host: re.fullmatch(r"(?=.{4,253}$)[a-z0-9-]+(\.[a-z0-9-]+)+", host), "Only the name, such as identity.example.org.")
        print("\nInstalling. This takes a few minutes.")
        with redirect_stdout(io.StringIO()):
            install(args)
        done = 1
    if done < 2:
        print("Starting Identity for the first time.")
        with redirect_stdout(io.StringIO()):
            start()
    if done < 3:
        print("\n" + colored("Step 3 of 4: your account", STRONG))
        print("You are the administrator. Everybody else is added by you.\n")
        library()
        from client_registration import CLIENT_ID
        args.first, args.last = asks("First name"), asks("Last name")
        args.name = asks("Username", CLIENT_ID.fullmatch, "3 or more lowercase letters, digits or hyphens. It begins with a letter.")
        args.email = asks("Email", lambda given: re.fullmatch(r"[A-Za-z0-9._+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}", given), "One email address, please.")
        with redirect_stdout(io.StringIO()):
            add(args)
            contact(argparse.Namespace(email=args.email))
        print(f"\nYour first password is in a private file, not on this screen:\n  {colored(str(state('handover', args.name + '.txt')), STRONG)}\n"
              + colored(f"It ends after {FIRST_PASSWORD_DAYS} days. You choose your own when you sign in.", SOFT))
        print(f"\n{colored('Tip', MINT)}  To see later whether everything is in order: {colored('identity.py check', STRONG)}\n     "
              + colored("Hide tips: setup --no-tips     Show this guide again: setup --again", SOFT))
        if not yes("Go on with step 4?"):
            return print("Run setup again to go on.")

    host = settings()["host"]
    print("\n" + colored("Step 4 of 4: web server", STRONG))
    print("From here on, the sign-in page is open to the internet. Accounts exist only if\nyou create them, and administration stays closed.\n")
    print(f"  1. Make {host} lead to this server's public address.\n  2. Connect your web server's container, here called WEB-SERVER:\n"
          f"     docker network connect {NETWORK} WEB-SERVER\n     docker network connect --alias {host} {SERVICES} WEB-SERVER\n"
          f"  3. Add this file to its Caddyfile, check it, and reload:\n     {HOME / 'identity.caddy'}")
    while yes("Is that done? Then this looks whether it works."):
        if answers(host):
            remember(guided=True)
            print(f"\n{colored(chr(0x25cf), MINT)} {colored('It works.', STRONG)} Open https://{host}/ and sign in with your first password.")
            tip("browser", "The admin app looks after people in the browser: identity.py admin HOST --network NETWORK")
            return
        print(f"https://{host}/ does not lead to this server's Identity yet. A new address can take a while to be known everywhere.")
    print("Run setup again to go on.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    installing = commands.add_parser("install", help="prepare everything, start nothing")
    installing.add_argument("--host", required=True, help="permanent host name; changing it ends every passkey")
    installing.add_argument("--identity-zip", required=True, help="the built server")
    installing.add_argument("--client-key", required=True, help="the built client-key program")
    installing.add_argument("--entrance", required=True, help="the built entrance program")
    guiding = commands.add_parser("setup", help="set everything up, step by step, with questions")
    for name, about in (("--host", "address, instead of a question"), ("--identity-zip", "the built server"), ("--client-key", "the built client-key program"), ("--entrance", "the built entrance program")):
        guiding.add_argument(name, help=about)
    guiding.add_argument("--again", action="store_true", help="show the guide and the tips once more; changes nothing by itself")
    guiding.add_argument("--no-tips", action="store_true", help="no more tips after a command")
    commands.add_parser("start", help="start; the first time, also create the Space")
    commands.add_parser("check", help="compare the running settings with the approved rules")
    commands.add_parser("update-rules", help="after an upgrade: take over changed rules. Restarts Identity")
    commands.add_parser("stop", help="stop and keep everything")
    connecting = commands.add_parser("connect", help="let an approved app sign people in, or give it new keys. Restarts Identity")
    connecting.add_argument("app")
    connecting.add_argument("--host", help="host name of an app that has a page")
    connecting.add_argument("--keys", metavar="FOLDER", help="folder with the public keys of an app that has any")
    leaving = commands.add_parser("disconnect", help="end an app's access. Restarts Identity")
    leaving.add_argument("app")
    leaving.add_argument("--program", metavar="NAME", help="end only the access of this program")
    for item in (connecting, leaving):
        item.add_argument("--yes", action="store_true", help="really do it; without this, only show what would happen")
    closing = commands.add_parser("restrict", help="make an app that was open to everybody one for the people you choose. Restarts Identity")
    closing.add_argument("app")
    closing.add_argument("--undo", action="store_true", help="open it to everybody with an account again")
    closing.add_argument("--yes", action="store_true", help="really do it; without this, only show what would happen")
    allowing = commands.add_parser("allow", help="let a person use an app that is not for everyone")
    refusing = commands.add_parser("disallow", help="end that, and sign the person out")
    for item in (allowing, refusing):
        item.add_argument("name")
        item.add_argument("app")
    allowing.add_argument("--admin", action="store_true", help="also let the person administer the app")
    allowing.add_argument("--days", type=int, help="only for so many days from now. Without it, until you change it")
    adding = commands.add_parser("add", help="create a person's account")
    for name in ("name", "email", "first", "last"):
        adding.add_argument(name)
    commands.add_parser("contact", help="who gets a report from My account; none for nobody").add_argument("email")
    opening = commands.add_parser("admin", help="switch the admin app on at an address of its own, or off with none. Restarts Identity")
    opening.add_argument("host")
    opening.add_argument("--network", action="append", metavar="NETWORK", help="private network that may open it; repeat for more")
    trusting = commands.add_parser("administrator", help="say who may open the admin app")
    trusting.add_argument("name")
    trusting.add_argument("--remove", action="store_true", help="end that")
    commands.add_parser("admin-phone", help="let the admin app of the phone use passkeys, or none to end that. Restarts Identity").add_argument("fingerprint", help="SHA-256 fingerprint of the key that signed the app")
    commands.add_parser("wishes", help="do what the admin app asked for. Runs by itself")
    commands.add_parser("people", help="list accounts and their sign-in methods").add_argument("--ids", action="store_true", help="also show the fixed ID that apps know an account by")
    device = commands.add_parser("remove-device", help="remove a lost device's passkey and end all sessions")
    device.add_argument("name")
    device.add_argument("device")
    commands.add_parser("unpause", help="end the pause after wrong passwords").add_argument("name")
    commands.add_parser("start-over", help="for someone who lost everything").add_argument("name")
    saving = commands.add_parser("backup", help="save the accounts and this machine's key")
    saving.add_argument("--for-update", action="store_true", help="stop Identity first, so that a restore of this backup keeps everybody signed in")
    commands.add_parser("restore", help="only into a fresh installation").add_argument("folder")
    ending = commands.add_parser("expire", help=f"end first passwords that nobody used for {FIRST_PASSWORD_DAYS} days. Runs every hour by itself")
    ending.add_argument("--days", type=int, choices=range(FIRST_PASSWORD_DAYS + 1), default=FIRST_PASSWORD_DAYS, help="0 ends every unused one now")
    commands.add_parser("new-key", help="replace this machine's key")
    commands.add_parser("remove", help="delete everything except backups").add_argument("--confirm", required=True, metavar="HOST")
    args = parser.parse_args()
    {"install": install, "setup": setup, "start": start, "check": check, "update-rules": update_rules, "stop": stop, "connect": connect, "disconnect": disconnect, "restrict": restrict, "allow": allow, "disallow": disallow, "contact": contact, "add": add, "people": people, "remove-device": remove_device,
     "unpause": unpause, "start-over": start_over, "backup": backup, "restore": restore, "expire": expire, "admin": admin_app, "admin-phone": admin_phone, "administrator": administrator, "wishes": wishes, "new-key": new_key, "remove": remove}[args.command](args)


if __name__ == "__main__":
    main()
