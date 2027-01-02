#!/usr/bin/env python3
"""Rehearse the installation on a disposable GitHub-hosted machine, with the real host name.

Made-up people only. The name leads to this machine for the test's own browser,
so no visitor, public address or public certificate is involved.
"""
import base64
import hashlib
import html
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import pty
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
import identity  # noqa: E402
from access_token_fixture import test_service  # noqa: E402
from account_security_fixture import CODE, FORM, NEW_CODES, NEW_PASSKEY, NEW_PASSWORD, ONE_CODE, PASSKEY_BUTTON  # noqa: E402

HOST = "identity.goreecloud.com"
# A real app, installed with its own package.
APP_HOST = "shield.goreecloud.com"
ADMIN_HOST = "identity-admin.goreecloud.com"
# The web server of this rehearsal, in the version that GoreeCloud runs.
CADDY = "docker.io/library/caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b"
WEB, FAMILY, OTHERS = "identity-rehearsal-web", "identity-rehearsal-family", "identity-rehearsal-others"
SUBNETS = {FAMILY: "10.213.77.0/24", OTHERS: "10.213.78.0/24"}
AT = f"/realms/{identity.SPACE}"
SIGNED_IN = 'a[href="/add-device"]'
# Browsers, home screens and password managers look for these, without a sign-in.
ICONS = {"/favicon.ico", "/icon.svg", "/apple-touch-icon.png", "/manifest.webmanifest"}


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

    GLOBAL = "{\n\tlocal_certs\n\tskip_install_trust\n}\n"

    def __init__(self, folder):
        self.folder = folder
        self.own = (identity.HOME / "identity.caddy").read_text()
        (folder / "Caddyfile").write_text(self.GLOBAL + self.own)
        for name, subnet in SUBNETS.items():
            docker("network", "create", "--subnet", subnet, name)
        (folder / "Caddyfile").chmod(0o644)
        docker("run", "--detach", "--name", WEB, "--network", FAMILY, "--volume", f"{folder}/Caddyfile:/etc/caddy/Caddyfile:ro", CADDY)
        for name in (OTHERS, identity.NETWORK):
            docker("network", "connect", name, WEB)
        # Services find the web server there under Identity's own name.
        docker("network", "connect", "--alias", HOST, identity.SERVICES, WEB)
        # Two ways in, so that this machine appears as two visitors: the family and a stranger.
        self.family, self.others, self.services = (docker("inspect", WEB, "--format", '{{(index .NetworkSettings.Networks "' + n + '").IPAddress}}') for n in (FAMILY, OTHERS, identity.SERVICES))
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

    def connect(self, address, host=HOST):
        return self.trust.wrap_socket(socket.create_connection((address, 443), 10), server_hostname=host)

    def takes_over(self):
        """Put Identity's newly generated part in the place of the earlier one, as the owner would."""
        now, new = (self.folder / "Caddyfile").read_text(), (identity.HOME / "identity.caddy").read_text()
        assert now.count(self.own) == 1
        (self.folder / "Caddyfile").write_text(now.replace(self.own, new))
        self.own = new
        docker("exec", WEB, "caddy", "reload", "--config", "/etc/caddy/Caddyfile")

    def also_serves(self, part, host):
        """Add another site and reload, as the owner would. Its certificate joins the ones that the browser trusts."""
        now = (self.folder / "Caddyfile").read_text()
        (self.folder / "Caddyfile").write_text(now.split("\n" + host + " {")[0] + "\n" + part)
        docker("exec", WEB, "caddy", "reload", "--config", "/etc/caddy/Caddyfile")
        for _ in range(60):
            try:
                with self.connect(self.family, host) as open_line:
                    return self.certificate.write_text(self.certificate.read_text() + ssl.DER_cert_to_PEM_cert(open_line.getpeercert(True)))
            except OSError:
                time.sleep(0.5)
        raise AssertionError(docker("logs", "--tail", "20", WEB))

    def ask(self, path, method="GET", body=None, headers=None, address=None, host=HOST):
        line = http.client.HTTPConnection(host)
        line.sock = self.connect(address or self.family, host)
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

    def leave(self, name):
        """The simulated device offers a refused passkey again and again. That would use up what one address may ask."""
        self.ask("go", name, url="about:blank")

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

    def enroll(self, name, who, silent=False):
        """The first sign-in, with only what the owner hands over."""
        note = identity.state("handover", who + ".txt")
        assert note.stat().st_mode & 0o777 == 0o600
        temporary, chosen = note.read_text().split("Temporary password: ")[1].split()[0], secrets.token_urlsafe(24)
        note.unlink()
        self.ask("open", name, device=True, silent=silent)
        self.visit(name)
        self.password(name, who, temporary)
        # A beginning, before the first step. It shows once.
        self.on(name, "body.greets #begin")
        assert "Welcome" in self.on(name, "#begin") and "Choose a password" not in self.on(name, "#begin")
        self.press(name, "#begin")
        assert "Step 1 of 3" in self.on(name, "body:not(.greets) " + NEW_PASSWORD)
        self.press(name, NEW_PASSWORD + " [type=submit]", {"[name=password-new]": chosen, "[name=password-confirm]": chosen})
        assert "Step 2 of 3" in self.on(name, "body:not(.greets) " + NEW_PASSKEY)
        self.ask("closed", name)  # The phone closed the browser. The set-up goes on where it was, and says so.
        assert "Two steps are left" in self.on(name, "body.greets #begin")
        self.press(name, "#begin")
        self.on(name, "body:not(.greets) " + NEW_PASSKEY)
        self.press(name, NEW_PASSKEY)
        if silent:  # Nobody answers. The page notices, and the next try works.
            assert "did not answer" not in self.on(name, NEW_PASSKEY)
            assert "did not answer" in self.ask("wait", name, selector="#noAnswer:not([hidden])", seconds=30)["text"]
            self.press(name, "#askAgain")
            self.on(name, NEW_PASSKEY + ":not([data-old] *)")
            self.press(name, NEW_PASSKEY)
        codes = ONE_CODE.findall(self.on(name, NEW_CODES))
        self.press(name, "#kcRecoveryCodesConfirmationCheck")
        self.press(name, "#saveRecoveryAuthnCodesBtn")
        seen = self.on(name, "main.guide h1")
        assert "Your print is complete" in seen and "Look at my account" in seen, seen
        self.visit(name)
        assert "You are signed in" in self.on(name, SIGNED_IN)
        assert self.ask("passkeys", name) == {"count": 1, "sites": [HOST]}
        return chosen, codes

    def passkey_works(self, name, like):
        self.ask("open", name, like=like)
        self.visit(name)
        self.on(name, SIGNED_IN)

    def comes_back(self, name, like, limit=60):
        """The engine itself needs some time until it answers again."""
        began, attempt = time.monotonic(), 0
        while True:
            attempt += 1
            self.ask("open", f"{name} {attempt}", like=like)
            self.visit(f"{name} {attempt}")
            seen = self.ask("wait", f"{name} {attempt}", selector=SIGNED_IN, seconds=5)
            if "timeout" not in seen:
                return print(f"     {name}: signed in at attempt {attempt}, {time.monotonic() - began:.0f}s after it was ready again", flush=True)
            assert time.monotonic() - began < limit, seen


def hold_connections():
    """Many ask at once, so that Identity keeps several connections to its database."""
    admin, wrong = identity.operator(), []

    def ask():
        try:
            for _ in range(5):
                admin.sign_in()
        except Exception as error:
            wrong.append(error)
    many = [threading.Thread(target=ask) for _ in range(12)]
    for one in many:
        one.start()
    for one in many:
        one.join()
    assert not wrong, wrong


def ask_entrance(path, method="GET", address="198.51.100.7", port=8080):
    """Ask the entrance directly, as if the web server had passed on everything."""
    at = docker("inspect", f"{identity.PROJECT}-entrance-1", "--format", '{{(index .NetworkSettings.Networks "' + identity.NETWORK + '").IPAddress}}')
    line = http.client.HTTPConnection(at, port, timeout=10)
    try:
        line.request(method, path, headers={"X-Forwarded-For": address} if address else {})
        return line.getresponse().status
    finally:
        line.close()


def settle(quiet=4, limit=60):
    """Wait until this machine's network stops changing.

    Starting a container adds a network interface, and its address is ready only
    seconds later. Chromium drops the page that it is loading at that moment.
    """
    last, since, end = None, time.monotonic(), time.monotonic() + limit
    while time.monotonic() - since < quiet:
        assert time.monotonic() < end, "the network does not settle"
        now = [identity.run("ip", "-o", *what) for what in (("link",), ("addr",), ("route",))]
        # Lifetimes count down all the time.
        now = [re.sub(r"(valid_lft|preferred_lft|expires) \S+", "", text) for text in now]
        if now != last:
            last, since = now, time.monotonic()
        time.sleep(0.25)


def fresh_allowance():
    """This whole rehearsal comes from two addresses. Forget their password tries."""
    docker("restart", f"{identity.PROJECT}-entrance-1")
    identity.healthy()
    settle()


def guess(web, address, who, word):
    """One sign-in attempt by a program."""
    _, headers, _ = web.ask("/", address=address)
    _, headers, body = web.ask(headers["Location"], address=address)
    cookies = "; ".join(c.split(";")[0] for c in headers.get_all("Set-Cookie"))
    action = html.unescape(re.search(r'<form(?=[^>]*id="kc-form-login")[^>]*action="([^"]+)"', body)[1])
    return web.ask(action.removeprefix("https://" + HOST), "POST", urllib.parse.urlencode({"username": who, "password": word, "credentialId": ""}),
                   {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookies}, address)


DRIVE = "drive.goreecloud.com"


class MyAccount:
    """What a person does on the page My account."""

    def __init__(self, web, on):
        self.web, self.on, self.seen = web, on, lambda name, page: None

    def open(self, name, wants, page=None, path="/account/"):
        """Visit the page and wait for one text on it."""
        self.on.visit(name, path)
        return self.shows(name, wants, page)

    def shows(self, name, wants, page=None):
        end, again = time.monotonic() + 20, False
        while wants not in (text := (found := self.on.ask("wait", name, selector="main:not([aria-busy]) h1")).get("text", "")):
            if "Try again" in text and not again and any("ERR_NETWORK_CHANGED" in what for what in found.get("trouble", [])):
                # This machine's network changed while the page loaded. The page says so, and a person tries again.
                print(f"     {name}: tried again after", found["trouble"], flush=True)
                self.on.press(name, ".slow a")
                end, again = time.monotonic() + 20, True
                continue
            assert time.monotonic() < end, (name, wants, text[:600], found.get("trouble"))
            time.sleep(0.2)
        self.seen(name, page)
        return text

    def press(self, name, text, label=None):
        self.on.press(name, f'button[aria-label="{label}"]' if label else "button", text=text)

    def token(self, like):
        """What the page itself would receive, for direct requests."""
        verifier, back = secrets.token_urlsafe(48), f"https://{HOST}/account/"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        name = like + " by hand"
        self.on.ask("open", name, like=like, catches=back)
        self.on.visit(name, AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": identity.ACCOUNT, "response_type": "code", "scope": "openid", "redirect_uri": back, "code_challenge": challenge, "code_challenge_method": "S256"}))
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(self.on.ask("wait", name)["landed"]).query)["code"][0]
        status, _, body = self.web.ask(AT + "/protocol/openid-connect/token", "POST", urllib.parse.urlencode(
            {"client_id": identity.ACCOUNT, "grant_type": "authorization_code", "redirect_uri": back, "code_verifier": verifier, "code": code}), {"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 200, body
        return json.loads(body)["access_token"]

    def call(self, action, token, given=None):
        headers = {"Authorization": "Bearer " + token, **({"Content-Type": "application/json"} if given is not None else {})}
        status, _, body = self.web.ask("/account/api/" + action, "GET" if given is None else "POST", None if given is None else json.dumps(given), headers)
        return status, json.loads(body) if body else None


def check_opening(web, on, like, who):
    """While an app opens, the sign-in page shows that app. It only watches what the browser sends."""
    client = identity.people_client(identity.approved_apps()["drive"])
    record, = identity.operator().get("/clients?clientId=" + client)
    back = next(at for at in record["redirectUris"] if at.startswith("https://"))
    def leave(name, held=False):
        """The checks after this one count the devices."""
        MyAccount(web, on).open(name, "Sign out")
        on.press(name, "button", text="Sign out")
        on.on(name, "#kc-logout")
        on.press(name, "#kc-logout")
        if held:
            on.ask("release", name)
        assert "You are signed out" in on.on(name, "svg .s")
    def ask_for(client, back):
        return AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": back,
                                                                                "code_challenge": "A" * 43, "code_challenge_method": "S256"})
    body = web.ask(ask_for(client, back))[2]
    assert "Opening Drive" in body and 'src="/account/icons/drive.svg"' in body and 'id="opening" hidden' in body, "the page does not know which app opens"
    for at in re.findall(r'(?:href|src)="([^"]*(?:(?:opening[.](?:css|js)|unanswered[.]js)[?][0-9a-f]{12}|icons/drive[.]svg))"', body):
        assert web.ask(at)[0] == 200, at
    assert 'id="opening"' not in web.ask(ask_for(identity.ACCOUNT, f"https://{HOST}/account/"))[2], "My account greets people itself"

    on.ask("open", "opens an app", like=like, catches=f"https://{DRIVE}/", holds=True, waits=True)
    on.visit("opens an app", ask_for(client, back))
    on.on("opens an app", PASSKEY_BUTTON)
    on.press("opens an app", PASSKEY_BUTTON)
    on.on("opens an app", "body.opening.asking")
    on.press("opens an app", "main")  # Somebody changes their mind: one tap, and the page is as before.
    assert on.ask("has", "opens an app", selector="body:not(.opening, .asking) #opening[hidden]")["found"], "the sign-in page does not come back"
    on.press("opens an app", PASSKEY_BUTTON)  # And another try, on a fresh page.
    on.on("opens an app", "html:not([data-old]) " + PASSKEY_BUTTON)
    on.press("opens an app", PASSKEY_BUTTON)
    on.on("opens an app", "body.opening.asking")
    on.ask("touch", "opens an app")
    on.on("opens an app", "body.opening.known #opening:not([hidden]) .ring")
    on.ask("release", "opens an app")
    landed = on.ask("wait", "opens an app").get("landed", "")
    assert landed.startswith(back) and "code=" in landed, "the movement stopped a sign-in"
    leave("opens an app", held=True)
    # A browser that the device refuses never answers. The page notices, comes back, and still takes a late answer.
    on.ask("open", "refused browser", like=like, catches=f"https://{DRIVE}/", waits=True)
    on.visit("refused browser", ask_for(client, back))
    on.on("refused browser", PASSKEY_BUTTON)
    on.press("refused browser", PASSKEY_BUTTON)
    on.on("refused browser", "body.opening.asking")
    assert "did not answer" in on.ask("wait", "refused browser", selector="body:not(.opening) #noPasskey:not([hidden])", seconds=20)["text"], "the page waits in silence"
    on.ask("touch", "refused browser")
    assert "code=" in on.ask("wait", "refused browser").get("landed", ""), "a late answer is lost"
    leave("refused browser")
    # A password can be wrong. The page does not say that the app opens, and comes back complete.
    on.ask("open", "wrong password", holds=True)
    on.visit("wrong password", ask_for(client, back))
    on.password("wrong password", who, "not-the-password-of-anybody")
    on.on("wrong password", "body.opening:not(.known)")
    on.ask("release", "wrong password")
    on.on("wrong password", "html:not([data-old]) .refused #username")
    assert on.ask("has", "wrong password", selector="body:not(.opening) #opening[hidden]")["found"]
    passed("while an app opens, the sign-in page shows which one; it stops no sign-in, and a wrong password brings the page back")


def check_account(web, on, other, word, codes, signed_in):
    """Casey looks after an account alone. The other person's account stays out of reach."""
    mine = MyAccount(web, on)
    fresh_allowance()
    # Identity's own movement plays once after a sign-in, and never holds the page up.
    on.ask("open", "recognized", like="casey phone")
    on.visit("recognized", "/account/")
    assert "Hello, Casey" in on.on("recognized", ".meet .ring"), "the page waits for the movement"
    on.on("recognized", ".side > svg.print")
    on.visit("recognized", "/account/")
    on.on("recognized", ".side > svg.print")
    assert not on.ask("has", "recognized", selector=".meet")["found"]
    mine.press("recognized", "Sign out")
    on.on("recognized", "#kc-logout")
    on.press("recognized", "#kc-logout")
    assert "You are signed out" in on.on("recognized", "svg .s")
    passed("Identity's own movement plays once after a sign-in and does not hold up the page; signing out has its own")

    text = mine.open("casey phone", "Hello, Casey", "home")
    assert all(part in text for part in ("Your print is complete", "casey phone", "12 of 12 left", "This browser")) and "Your apps" not in text and "alex" not in text, text
    assert re.search(r"casey phone\s+Passkey, added", text), text

    # Three tips, each at the thing that it explains. The browser remembers how far somebody is.
    on.on("casey phone", "li:has([data-tip=codes]) + .tip")
    assert "1 of 3" in text and "Each code works once" in text, text
    mine.press("casey phone", "Next tip")
    text = on.on("casey phone", "li:has([data-tip=session]) + .tip")
    assert "2 of 3" in text and "Each code works once" not in text, text
    text = mine.open("casey phone", "2 of 3")
    mine.press("casey phone", "Next tip")
    assert "3 of 3" in on.on("casey phone", "[data-tip=passkey] + .tip")
    mine.press("casey phone", "Done")
    assert "of 3" not in mine.open("casey phone", "Hello, Casey")
    mine.open("casey phone", "1 of 3", "tips again", "/account/#tips")
    mine.press("casey phone", "No more tips")
    assert "of 3" not in mine.open("casey phone", "Hello, Casey")
    for step, wants in (("", "Welcome, Casey"), ("=1", "Your password"), ("=2", "Your fingerprint, face or PIN"), ("=3", "12 of 12 are left")):
        mine.open("casey phone", wants, "setup" + step, "/account/#setup" + step)
    on.press("casey phone", ".does a.main")
    mine.shows("casey phone", "Your print is complete, Casey")
    passed("three tips show at the right places, stop when somebody wants, and come back on request; setup can be looked at again")

    said = tool("connect", "drive", "--host", DRIVE, "--yes")
    assert "Nobody can use it until you allow it" in said
    tool("contact", "nobody", refused="one email address")
    tool("contact", "owner@example.invalid")
    settle()
    assert "Your files" not in mine.open("casey phone", "Hello, Casey")
    tool("allow", "casey", "drive")
    check_opening(web, on, "casey phone", "casey")
    assert re.search(r"Your apps\s+Drive\s+Your files", mine.open("casey phone", "Your apps")), "the new app is missing"
    text = mine.open("casey phone", "Report a security problem", "settings", "/account/#settings")
    assert "Casey Made-Up" in text and "One you. Every app." in text and "no AI feature" in text and re.search(r"GoreeCloud Labs\s+Try new ideas\s+Nothing to try right now", text), text
    # Labs has nothing to try yet, says so, and remembers the one choice there is.
    mine.open("casey phone", "Nothing to try right now", "labs", "/account/#labs")
    on.on("casey phone", ".switch[aria-checked=true]")
    on.press("casey phone", ".switch")
    mine.open("casey phone", "Hello, Casey")
    mine.open("casey phone", "Nothing to try right now", None, "/account/#labs")
    on.on("casey phone", ".switch[aria-checked=false]")
    text = mine.open("casey phone", "Used to sign in", "profile", "/account/#profile")
    assert "casey@example.invalid" in text and re.search(r"Username\s+casey", text) and "None yet" in text, text
    passed("a person sees the own sign-in methods, devices and only the apps that the owner allows")

    # Its script does not arrive. The page still offers a way out, and that works.
    on.ask("open", "casey in a tunnel", like="casey phone", without=f"https://{HOST}/account/app.js")
    on.visit("casey in a tunnel", "/account/")
    assert "This takes longer than usual" not in on.on("casey in a tunnel", ".slow")
    time.sleep(9)
    assert "This takes longer than usual" in on.on("casey in a tunnel", ".slow")
    on.press("casey in a tunnel", ".slow a")
    mine.shows("casey in a tunnel", "Hello, Casey")
    mine.press("casey in a tunnel", "Sign out")
    on.on("casey in a tunnel", "#kc-logout")
    on.press("casey in a tunnel", "#kc-logout")
    on.on("casey in a tunnel", 'a[href="/"]')
    passed("a page whose script did not arrive offers another try, and that works")

    # A second device, added from the page itself.
    on.ask("open", "casey tablet", device=True)
    on.visit("casey tablet", "/account/")
    on.use_code("casey tablet", "casey", word, codes)
    mine.shows("casey tablet", "Hello, Casey")
    mine.press("casey tablet", "Add a passkey on this device")
    on.on("casey tablet", NEW_PASSKEY)
    on.press("casey tablet", NEW_PASSKEY)
    assert "11 of 12 left" in mine.shows("casey tablet", "Your new passkey works from now on.", "added")
    # Another browser, without a passkey. The phone signs it out.
    on.ask("open", "casey library")
    on.visit("casey library", "/account/")
    on.use_code("casey library", "casey", word, codes)
    mine.shows("casey library", "Hello, Casey")
    before = mine.open("casey phone", "10 of 12 left", "two devices")
    others = before.count("Last used") + before.count("Used just now")
    assert others == 2, before
    mine.press("casey tablet", "Sign out")
    on.on("casey tablet", "#kc-logout")
    on.press("casey tablet", "#kc-logout")
    assert "You are signed out" in on.on("casey tablet", 'a[href="/"]')
    # The page before that also offers to stay.
    on.visit("casey phone", "/sign-out")
    assert "Stay signed in" in on.on("casey phone", "#kc-logout")
    on.press("casey phone", "a.quiet")
    mine.shows("casey phone", "Hello, Casey")
    text = mine.open("casey phone", "10 of 12 left")
    assert text.count("Last used") + text.count("Used just now") == 1, text
    on.press("casey phone", "li button[aria-label^='Sign out ']")
    text = mine.shows("casey phone", "Signed out: ")
    # A screen reader hears it, too.
    on.on("casey phone", ".said:not(:empty)")
    assert "Sign out everywhere else" not in text, text
    on.visit("casey library", "/account/")
    on.on("casey library", FORM)
    passed("a passkey can be added there, and another device can be signed out")

    # Removing a passkey needs a sign-in of the last five minutes.
    mine.open("casey phone", "casey tablet")
    time.sleep(max(0, signed_in + 305 - time.monotonic()))
    mine.press("casey phone", "Remove", "Remove casey tablet")
    assert "10 recovery codes" in mine.shows("casey phone", "Remove “casey tablet”?", "remove")
    since = time.time()
    mine.press("casey phone", "Remove it")
    assert "Show that it is you" in on.on("casey phone", PASSKEY_BUTTON)
    on.press("casey phone", PASSKEY_BUTTON)
    mine.shows("casey phone", "Remove “casey tablet”?")
    # It asks again, with the proof that it is still the same person.
    events = identity.operator().get("/events?type=LOGIN&max=20")
    assert any(e["time"] / 1000 >= since - 2 and e.get("clientId") == identity.ACCOUNT for e in events), events
    mine.press("casey phone", "Remove it")
    text = mine.shows("casey phone", "Removed: casey tablet.")
    assert "Remove casey" not in text and "casey: passkeys: casey phone; recovery codes left: 10" in tool("people"), (text, tool("people"))
    on.visit("casey tablet", "/account/")
    on.on("casey tablet", FORM)
    assert on.ask("wait", "casey tablet", selector="main .side", seconds=3).get("timeout"), "a removed device still signs in"
    on.leave("casey tablet")
    for how in ("kc_action=delete_credential:x", "request=x", "request_uri=x"):
        assert web.ask(f"{AT}/protocol/openid-connect/auth?client_id={identity.PAGE}&{how}", address=web.others)[0] == 404, how
    passed("removing a lost passkey asks for a new sign-in first, and ends every other session")

    # With the person's own valid token, but around the page.
    token, theirs = mine.token("casey phone"), mine.token(other)
    status, me = mine.call("me", token)
    _, them = mine.call("me", theirs)
    assert status == 200 and me["username"] == "casey" and them["username"] == "alex" and me["contact"] == "owner@example.invalid"
    held = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    assert held["aud"] == "account" and held["azp"] == identity.ACCOUNT and held["exp"] - held["iat"] <= 300, held
    # The engine's manage-account includes manage-account-links. Identity knows no other sign-in service to link.
    assert {n: sorted(r["roles"]) for n, r in held["resource_access"].items()} == {"account": ["manage-account", "manage-account-links", "view-profile"], "goreecloud-drive": ["driveUser"]}, held["resource_access"]
    assert not {"name", "email", "preferred_username", "realm_access"} & {*held}, sorted(held)
    key, there = them["ways"]["passkeys"][0]["id"], them["sessions"][0]["id"]
    assert mine.call("remove-passkey", token, {"id": key})[0] == 404
    mine.call("sign-out", token, {"id": there})
    mine.call("sign-out-others", token, {})
    status, now = mine.call("me", theirs)
    assert status == 200 and [k["id"] for k in now["ways"]["passkeys"]] == [k["id"] for k in them["ways"]["passkeys"]] and there in [s["id"] for s in now["sessions"]], now
    for path in ("/account", "/account/credentials", "/account/sessions"):
        assert web.ask(AT + path, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})[0] == 404, path
    for wrong in (token[:-6] + "AAAAAA", token.split(".")[0] + "." + theirs.split(".")[1] + "." + token.split(".")[2]):
        for action, given in (("me", None), ("sign-out-others", {}), ("remove-passkey", {"id": key})):
            assert mine.call(action, wrong, given)[0] == 401, action
    passed("nobody can read or change another person's account, even with a valid sign-in of their own")

    # New codes and a new password, on Identity's own pages.
    mine.open("casey phone", "10 of 12 left")
    mine.press("casey phone", "Make new codes")
    fresh = ONE_CODE.findall(on.on("casey phone", NEW_CODES))
    on.press("casey phone", "#kcRecoveryCodesConfirmationCheck")
    on.press("casey phone", "#saveRecoveryAuthnCodesBtn")
    assert "12 of 12 left" in mine.shows("casey phone", "Your new codes are ready.") and len(fresh) == 12
    mine.press("casey phone", "Change", "Change password")
    on.on("casey phone", NEW_PASSWORD)
    chosen = secrets.token_urlsafe(24)
    on.press("casey phone", NEW_PASSWORD + " [type=submit]", {"[name=password-new]": chosen, "[name=password-confirm]": chosen})
    mine.shows("casey phone", "Your password is changed.")
    on.ask("open", "casey desk")
    on.visit("casey desk", "/account/")
    on.use_code("casey desk", "casey", chosen, fresh)
    mine.shows("casey desk", "Hello, Casey")
    passed("new codes and a new password can be made there, and both work")

    # With no codes, the only passkey must stay.
    admin = identity.operator()
    _, casey = identity.find(admin, "casey")
    admin(f"{casey}/credentials/{next(c['id'] for c in identity.methods(admin, casey)[0] if c['type'] == identity.CODES)}", method="DELETE", expected=(204,))
    mine.open("casey phone", "Almost there, Casey", "no codes")
    mine.press("casey phone", "Remove", "Remove casey phone")
    assert "Remove it" not in mine.shows("casey phone", "“casey phone” is your last way in", "last way in")
    token = mine.token("casey phone")
    assert mine.call("remove-passkey", token, {"id": mine.call("me", token)[1]["ways"]["passkeys"][0]["id"]}) == (409, {"error": "last-way-in"})
    passed("the last way in cannot be removed")

    # A changed record must be noticed and corrected.
    with identity.full_access() as full:
        full(f"/{identity.SPACE}/authentication/required-actions/{identity.REMOVING}", method="DELETE", expected=(204,))
        record, = full.get("/clients?clientId=" + identity.ACCOUNT)
        full(f"/{identity.SPACE}/clients/{record['id']}", method="PUT", payload={**record, "redirectUris": ["https://other.example.org/"]}, expected=(204,))
    tool("check", refused="My account is not as approved: redirectUris")
    assert "My account" in tool("update-rules")
    tool("check")
    tool("disconnect", "drive", "--yes")
    settle()
    assert "Your files" not in mine.open("casey phone", "Almost there, Casey")
    mine.press("casey phone", "Sign out")
    on.on("casey phone", "#kc-logout")
    on.press("casey phone", "#kc-logout")
    assert "You are signed out" in on.on("casey phone", 'a[href="/"]')
    passed("the check notices a changed record of My account, and update-rules corrects it")


PHONE_KEY = "5a" * 32


def check_admin_phone(web, on, like):
    """The admin app of the phone answers for a passkey instead of the page. Only that one app may."""
    mark = lambda key: "android:apk-key-hash:" + base64.urlsafe_b64encode(bytes.fromhex(key)).decode().rstrip("=")
    count = iter(range(100))

    def comes_in(at=None, how="verified"):
        fresh_allowance()
        name = f"{like} app {next(count)}"
        on.ask("open", name, like=like, altered=how, **({"origin": at} if at else {}))
        on.visit(name)
        on.on(name, PASSKEY_BUTTON)
        on.press(name, PASSKEY_BUTTON)
        seen = on.ask("wait", name, selector=SIGNED_IN, seconds=12)
        on.leave(name)
        return "timeout" not in seen

    def part():
        web.takes_over()
        settle()
        return web.ask("/.well-known/assetlinks.json")

    tool("admin-phone", "5a5a", refused="64 characters")
    assert web.ask("/.well-known/assetlinks.json")[0] == 404 and not comes_in(mark(PHONE_KEY)) and comes_in()
    tool("admin-phone", ":".join(["5A"] * 32))
    assert f"signed by {PHONE_KEY[:16]}" in tool("check")
    status, headers, body = part()
    assert status == 200, (status, body[:300])
    named, = json.loads(body)
    assert headers["Content-Type"] == "application/json" and named["target"] == {"namespace": "android_app", "package_name": "com.goreecloud.identity.admin", "sha256_cert_fingerprints": [":".join(["5A"] * 32)]}, (status, body)
    assert comes_in(mark(PHONE_KEY)) and comes_in()
    for at, how in ((mark("5b" * 32), "verified"), ("https://other.example", "verified"), (f"https://{HOST}.other.example", "verified"), (mark(PHONE_KEY), "present")):
        assert not comes_in(at, how), (at, how)
    with identity.full_access() as admin:
        live = admin.get("")
        for name in ("webAuthnPolicyPasswordlessExtraOrigins", "webAuthnPolicyExtraOrigins"):
            admin("/" + identity.SPACE, method="PUT", payload={**live, name: [*live[name], "https://other.example"]}, expected=(204,))
            assert name in identity.differences(admin), name
        admin("/" + identity.SPACE, method="PUT", payload=live, expected=(204,))
    settle()
    tool("admin", "none", refused="admin-phone none")
    tool("admin-phone", "none")
    assert part()[0] == 404 and not comes_in(mark(PHONE_KEY))
    tool("admin-phone", PHONE_KEY)
    part()
    settle()
    fresh_allowance()
    passed("only the admin app of the phone that the server names may answer for a passkey, and the check notices any other")


def check_admin(web, on, owner, name):
    """The admin app: who gets in, what it can do, and what it notices."""
    admin, page = f"https://{ADMIN_HOST}", "main:not([aria-busy]) h1"

    def go(who, path=""):
        on.ask("go", who, url="about:blank")
        # CDP navigation can return before the previous document is gone.
        # A passkey button from the previous login is not a new request.
        end = time.monotonic() + 10
        while on.ask("wait", who, selector="html", seconds=2).get("url") != "about:blank":
            assert time.monotonic() < end, "the previous browser page did not close"
            time.sleep(0.1)
        on.ask("go", who, url=f"{admin}/{path}")

    def sees(who, wants):
        end = time.monotonic() + 20
        while wants not in (text := (found := on.ask("wait", who, selector=page)).get("text", "")):
            assert time.monotonic() < end, (who, wants, text[:700], found.get("trouble"))
            time.sleep(0.2)
        return text

    def passkey(who):
        go(who, "sign-in?again=1")
        # The real page can offer a passkey automatically. Let that request
        # finish before making a competing click on the same challenge.
        if "timeout" in on.ask("wait", who, selector=PASSKEY_BUTTON, seconds=4):
            return
        until = time.monotonic() + 3
        idle = "body:not(.opening) " + PASSKEY_BUTTON
        while time.monotonic() < until:
            if not on.ask("has", who, selector=idle)["found"]:
                return
            time.sleep(0.15)
        pressed = on.service.ask({"do": "press", "name": who, "selector": idle, "fields": {}})
        if "error" in pressed:
            # A navigation racing this last check may remove the button.
            # The caller still requires the precise denial or welcome page.
            assert not on.ask("has", who, selector=idle)["found"], pressed

    tool("admin", ADMIN_HOST, refused="name the private network")
    tool("admin", ADMIN_HOST, "--network", "0.0.0.0/0", refused="never opens to the internet")
    tool("admin", HOST, "--network", SUBNETS[FAMILY], refused="of its own")
    tool("administrator", name, refused="is off")
    tool("admin", ADMIN_HOST, "--network", SUBNETS[FAMILY])
    assert f"Admin app: https://{ADMIN_HOST}, only from {SUBNETS[FAMILY]}" in tool("check")
    web.also_serves((identity.HOME / "identity-admin.caddy").read_text(), ADMIN_HOST)
    settle()
    fresh_allowance()
    status, headers, body = web.ask("/", address=web.others, host=ADMIN_HOST)
    assert status == 403 and "Only on your private network" in body and "admin.js" not in body and "default-src 'none'" in headers["Content-Security-Policy"], (status, body[:300])
    status, _, body = web.ask("/api/everything", address=web.others, host=ADMIN_HOST, headers={"X-Forwarded-For": SUBNETS[FAMILY].replace(".0/24", ".9")})
    assert status == 403, (status, body[:300])
    assert web.ask("/api/everything", host=ADMIN_HOST)[0] == 401
    passed("the admin app opens only on the private network, and only after a sign-in")

    check_admin_phone(web, on, owner)
    passkey(owner)
    sees(owner, "This app is not for you")
    tool("administrator", name)
    passkey(owner)
    sees(owner, "You hold the door, Alex")
    passed("only a chosen administrator gets into the admin app, with a passkey")

    # The first time, it leads through the setup. Adding a person is its last step.
    on.press(owner, ".does a.main")
    assert "Everyone with an account can see it" in sees(owner, "Step 1 of 3")
    contact = "reports@example.invalid"
    on.press(owner, "form [type=submit]", {"[name=email]": contact})
    sees(owner, "Step 2 of 3")
    for _ in range(60):
        if identity.settings().get("contact") == contact:
            break
        if not identity.scheduled():
            tool("wishes")
        time.sleep(1)
    assert identity.settings()["contact"] == contact
    settle()
    on.press(owner, ".does a.main")
    sees(owner, "Step 3 of 3")
    on.press(owner, "form [type=submit]", {"[name=first]": "Robin", "[name=last]": "Made-Up", "[name=username]": "robin", "[name=email]": "robin@example.invalid"})
    word = re.search(r"First password\s+([a-z0-9-]{24})", sees(owner, "Robin's account is ready"))[1]
    assert on.ask("has", owner, selector=".doorway.coming.moves .new")["found"], "somebody new comes in without the movement"
    # Only the page ever shows this word. The note of the command line is missing on purpose.
    assert not identity.state("handover", "robin.txt").exists() and not any(word in p.read_text(errors="replace") for p in identity.state("admin").rglob("*") if p.is_file())
    on.press(owner, "button.main")
    assert "Robin can sign in now" in sees(owner, "Everything is ready, Alex")
    on.press(owner, ".does a.main")
    assert "1 of 3" in sees(owner, "Robin Made-Up")
    # On any other device it does not begin again. The tips go from page to page.
    go(owner)
    sees(owner, "Each person has a print")
    on.press(owner, "button", text="Next tip")
    sees(owner, "Did you expect this?")
    on.press(owner, "button", text="Next tip")
    sees(owner, "The server checks itself")
    on.press(owner, ".tip button")
    go(owner)
    assert "of 3" not in sees(owner, "Robin Made-Up")
    go(owner, "#settings")
    sees(owner, "Try new ideas")
    on.press(owner, 'a[href="#labs"]')
    sees(owner, "New ideas for Identity Admin")
    go(owner)
    passed("the admin app leads a new administrator through the setup once, and then shows three tips")
    identity.private(identity.state("handover", "robin.txt"), f"Temporary password: {word}\n")
    robin, codes = on.enroll("robin phone", "robin")
    passed("a person who was added in the admin app sets up the account alone")

    # Somebody has Robin's password and a code, and makes a passkey of their own.
    fresh_allowance()
    on.ask("open", "robin thief", device=True)
    on.visit("robin thief", "/add-device")
    on.use_code("robin thief", "robin", robin, codes)
    on.on("robin thief", NEW_PASSKEY)
    on.press("robin thief", NEW_PASSKEY)
    on.on("robin thief", SIGNED_IN)
    tool("remove-device", "robin", "robin phone")
    go(owner, "#changes")
    text = sees(owner, "Robin has a new passkey")
    assert ": robin thief" in text and "Robin's passkey was removed" in text and "with a command on the server" in text and "did not record" not in text, text
    lines = [json.loads(line)["add"] for line in identity.state("admin/changes.jsonl").read_text().splitlines() if '"add"' in line]
    found, = [c for c in lines if c.get("about") == "robin thief"]
    assert (found["by"], found["address"], found["device"]) == ("person", SUBNETS[FAMILY].replace(".0/24", ".1"), "Chrome on Linux"), found
    go(owner, "#protect=" + found["id"])
    sees(owner, "Protect Robin's account")
    on.press(owner, "button.main")
    sees(owner, "Robin's account is protected")
    assert on.ask("has", owner, selector=".doorway.closing.moves .lock")["found"], "the doorway closes without the movement"
    assert "robin: still setting up; passkeys: none; recovery codes left: 0" in tool("people")
    on.visit("robin thief", "/account/")
    on.on("robin thief", FORM)
    on.leave("robin thief")
    passed("the admin app shows who made a passkey, from where and with which device, and one press locks that person out")

    before = len(identity.saved())
    go(owner, "#health")
    sees(owner, "Checks")
    on.press(owner, "button", text="Back up now")
    for _ in range(60):
        if len(identity.saved()) > before and not any(identity.state("admin/wishes").iterdir()):
            break
        if not identity.scheduled():
            tool("wishes")  # This machine has no scheduler for a normal account.
        time.sleep(1)
    assert len(identity.saved()) == before + 1 and "changes.jsonl" in json.loads((identity.saved()[-1] / "manifest.json").read_text())["sha256"]
    identity.private(identity.state("admin/wishes/remove"), HOST)
    if not identity.scheduled():
        tool("wishes")
    for _ in range(60):
        if not any(identity.state("admin/wishes").iterdir()):
            break
        time.sleep(1)
    assert identity.HOME.exists() and not any(identity.state("admin/wishes").iterdir())
    passed("the admin app can ask the server for a backup, and for nothing that it does not know")
    on.leave(owner)


def check_without_passkey(web, on, word, codes, shot=lambda name, what: None):
    """An administrator on a device without a passkey: the app stays shut, says why, and leads to a passkey."""
    who, page = "borrowed phone", "main:not([aria-busy]) h1"

    def sees(wants):
        end = time.monotonic() + 20
        while wants not in (text := (found := on.ask("wait", who, selector=page)).get("text", "")):
            assert time.monotonic() < end, (wants, text[:600], found.get("trouble"))
            time.sleep(0.2)
        return text

    def shut(then):
        """What the app's own requests get in this browser. Then back to the page."""
        on.ask("go", who, url=f"https://{ADMIN_HOST}/api/everything")
        answer = on.ask("wait", who, selector="body")["text"]
        on.ask("go", who, url=f"https://{ADMIN_HOST}/{then}")
        return '"sign-in"' in answer and "people" not in answer

    on.ask("open", who, device=True)
    on.ask("go", who, url=f"https://{ADMIN_HOST}/sign-in")
    on.use_code(who, "alex", word, codes)
    text = sees("Use your passkey")
    assert "Sign in with a passkey" in text and "uses up a recovery code" in text and "Add a passkey on this" in text, text
    assert shut("signed-out#passkey"), "a password and a code opened the admin app"
    sees("Use your passkey")
    shot(who, "1-passkey")
    on.press(who, "a[href='#other-phone']")
    assert "square code" in sees("Use your")
    shot(who, "2-other")
    on.press(who, "a[href='#passkey']")
    sees("No passkey on this")
    on.press(who, "a[href='/sign-in?add=1']")
    on.on(who, NEW_PASSKEY)
    on.press(who, NEW_PASSKEY)
    sees("Your passkey is ready")
    assert shut("signed-out#passkey-ready"), "making a passkey opened the admin app"
    sees("Your passkey is ready")
    shot(who, "3-ready")
    on.press(who, "button.passkey")
    if "timeout" not in on.ask("wait", who, selector=PASSKEY_BUTTON, seconds=4):
        on.service.ask({"do": "press", "name": who, "selector": PASSKEY_BUTTON, "fields": {}})
    sees("Alex")
    assert not shut("")
    on.ask("go", who, url=f"https://{ADMIN_HOST}/signed-out#no-passkey")
    assert "one more recovery code" in sees("You need a passkey first")
    shot(who, "4-none")
    passed("without a passkey, the admin app stays shut and leads to one")
    on.leave(who)


class IdentityApp:
    """What the phone app does: it signs in through the browser and then talks to My account's own interface."""
    BACK = f"{identity.PHONE_PACKAGE}:/signed-in"

    def __init__(self, web, on, name, like):
        self.web, self.on, self.name, self.like, self.held = web, on, name, like, {}
        self.sign_in()

    def tokens(self, **form):
        status, _, body = self.web.ask(AT + "/protocol/openid-connect/token", "POST", urllib.parse.urlencode({"client_id": identity.PHONE, **form}), {"Content-Type": "application/x-www-form-urlencoded"})
        if status == 200:
            self.held = json.loads(body)
        return status

    def sign_in(self):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        self.on.ask("open", self.name, like=self.like, catches=self.BACK)
        self.on.visit(self.name, AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": identity.PHONE, "response_type": "code", "scope": "openid offline_access", "redirect_uri": self.BACK, "code_challenge": challenge, "code_challenge_method": "S256"}))
        landed = self.on.ask("wait", self.name).get("landed", "")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(landed).query).get("code")
        assert code, ("the app got no code", landed.split("?")[0])
        assert self.tokens(grant_type="authorization_code", redirect_uri=self.BACK, code_verifier=verifier, code=code[0]) == 200

    def renew(self):
        return self.tokens(grant_type="refresh_token", refresh_token=self.held["refresh_token"])

    def call(self, action, given=None):
        assert self.renew() == 200
        headers = {"Authorization": "Bearer " + self.held["access_token"], **({"Content-Type": "application/json"} if given is not None else {})}
        status, _, body = self.web.ask("/account/api/" + action, "GET" if given is None else "POST", None if given is None else json.dumps(given), headers)
        return status, json.loads(body) if body else None


def check_app_without_record(web, on, like):
    app = IdentityApp(web, on, "identity app", like)
    status, me = app.call("me")
    assert status == 200 and me["username"] == "alex" and [s for s in me["sessions"] if s["here"]], (status, me)
    assert app.call("changes") == (404, {"error": "not-found"}), app.call("changes")
    passed("the phone app signs in, stays signed in and shows the account; without the admin app there is no record of changes")


def check_own_changes(web, on, owner, word, codes):
    """Somebody with a stolen password and code adds a passkey. The phone app asks, and "Not me" ends it."""
    app, other = IdentityApp(web, on, "identity app", owner), IdentityApp(web, on, "a second phone", owner)
    thief = "stolen passkey"
    on.ask("open", thief, device=True)
    on.visit(thief, "/add-device")
    on.use_code(thief, "alex", word, codes)
    on.on(thief, NEW_PASSKEY)
    on.press(thief, NEW_PASSKEY)
    on.on(thief, SIGNED_IN)
    status, answer = app.call("changes")
    assert status == 200, (status, answer)
    newest = answer["changes"][0]
    assert (newest["kind"], newest["about"], newest["by"], newest.get("asks")) == ("passkey-added", thief, "person", True), newest
    text = json.dumps(answer)
    assert "robin" not in text.lower() and "address" not in text and '"key"' not in text, text[:2000]
    assert "stolen passkey" in tool("people")
    status, answer = app.call("not-me", {"id": newest["id"]})
    assert status == 200 and answer["removed"], (status, answer)
    said = {c["id"]: c for c in answer["changes"]}
    assert said[newest["id"]]["mine"] == "no" and not [c for c in answer["changes"] if c["about" if "about" in c else "id"] == thief and c.get("asks")], answer
    assert "stolen passkey" not in tool("people")
    assert app.renew() == 200, "the phone that answered was signed out, too"
    assert other.renew() == 400, "another phone is still signed in"
    on.visit(thief)
    on.on(thief, FORM)
    # The administrator has to look at it.
    on.ask("go", owner, url="about:blank")
    on.ask("go", owner, url=f"https://{ADMIN_HOST}/sign-in?again=1&to=changes")
    end = time.monotonic() + 20
    while "says that this was somebody else" not in (text := on.ask("wait", owner, selector="main:not([aria-busy]) h1", seconds=3).get("text", "")):
        if on.ask("has", owner, selector=PASSKEY_BUTTON)["found"]:
            on.service.ask({"do": "press", "name": owner, "selector": PASSKEY_BUTTON, "fields": {}})
        assert time.monotonic() < end, text[:800]
        time.sleep(0.3)
    on.leave(owner)
    passed("the phone app shows a person's own changes; Not me removes the passkey, signs out every other device and tells the administrator")


class AppSignIn:
    """What an app does: it signs in through the browser, renews, and asks Identity who somebody is."""

    def __init__(self, web, on, client, back, like, scope="openid"):
        self.web, self.on, self.client, self.back, self.like, self.scope, self.held = web, on, client, back, like, scope, {}

    def trade(self, **form):
        status, _, body = self.web.ask(AT + "/protocol/openid-connect/token", "POST", urllib.parse.urlencode({"client_id": self.client, **form}), {"Content-Type": "application/x-www-form-urlencoded"})
        self.held = json.loads(body) if status == 200 else self.held
        return status

    def sign_in(self):
        verifier, name = secrets.token_urlsafe(48), "signs in to " + self.client
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        self.on.ask("open", name, like=self.like, catches=self.back)
        self.on.visit(name, AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": self.client, "response_type": "code", "scope": self.scope, "redirect_uri": self.back,
                                                                                           "code_challenge": challenge, "code_challenge_method": "S256", "nonce": "made-up"}))
        landed = self.on.ask("wait", name).get("landed", "")
        self.on.leave(name)
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(landed).query).get("code")
        assert code, (self.client, "got no code", landed.split("?")[0])
        assert self.trade(grant_type="authorization_code", redirect_uri=self.back, code_verifier=verifier, code=code[0]) == 200
        return self

    def renew(self):
        return self.trade(grant_type="refresh_token", refresh_token=self.held["refresh_token"])

    def known(self):
        return self.web.ask(AT + "/protocol/openid-connect/userinfo", headers={"Authorization": "Bearer " + self.held["access_token"]})[0]


def check_end(web, on, who, mine, page, app):
    """Access that ends by itself: an administrator sets it, the person sees it, and the engine keeps it."""
    def admin_page(to, wants):
        on.ask("go", who, url="about:blank")
        on.ask("go", who, url=f"https://{ADMIN_HOST}/sign-in?" + urllib.parse.urlencode({"again": 1, "to": to}))
        return admin_sees(wants)

    def admin_sees(wants):
        end = time.monotonic() + 25
        while wants not in (text := on.ask("wait", who, selector="main:not([aria-busy]) h1", seconds=3).get("text", "")):
            if on.ask("has", who, selector=PASSKEY_BUTTON)["found"]:
                on.service.ask({"do": "press", "name": who, "selector": PASSKEY_BUTTON, "fields": {}})
            assert time.monotonic() < end, (wants, text[:800])
            time.sleep(0.3)
        return text

    def says():
        return re.search(r"^alex: .*; GoreeCloud Drive: ([^;]+)", tool("people"), re.M)[1].strip()

    admin = identity.operator()
    person, at = identity.find(admin, "alex")
    admin_page(f"until={person['id']}_drive", "How long may Alex use Drive?")
    on.press(who, "input[value=month]")
    on.press(who, "form [type=submit]", text="Give Alex 30 days")
    assert "Until " in admin_sees("Apps Alex may use")
    assert says().startswith("user, until 20") and page.known() == 200 and app.renew() == 200, says()
    text = mine.open(who, "Drive is yours until", "until", "/account/#app=" + page.client)
    assert "30 days are left" in text and "Your files stay there" in text and "Yours until" in mine.open(who, "Your apps", None, "/account/#apps"), text
    passed("an administrator gives an app for 30 days, and the person sees until when")

    # Only the moment changes here, so that nobody has to wait for 30 days.
    record = json.loads(admin(at))
    now = int(time.time())
    admin(at, method="PUT", payload={**record, "attributes": {**record["attributes"], identity.ENDS: [f"{client} {now + 4} {now - 86400}" for client in (page.client, app.client)]}}, expected=(204,))
    assert page.known() == 200 and app.known() == 200, "it ended too early"
    time.sleep(max(0, now + 5 - time.time()))
    assert (page.known(), app.known(), page.renew(), app.renew()) == (401, 401, 400, 400), "the time is over, and Drive is still open"
    on.visit(who, AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": page.client, "response_type": "code", "scope": "openid", "redirect_uri": page.back, "code_challenge": "A" * 43, "code_challenge_method": "S256"}))
    seen = on.on(who, "body[data-page-id=login-no-app] .waiting img")
    assert all(part in seen for part in ("Your time with GoreeCloud Drive is over", "It ended on", "Your files stay there", "Signed in as alex")), seen
    on.visit(who)
    on.on(who, SIGNED_IN)
    end = time.monotonic() + 150
    while says() != "no":
        assert time.monotonic() < end, says()
        time.sleep(3)
    last = [json.loads(line)["add"] for line in identity.state("admin/changes.jsonl").read_text().splitlines() if '"add"' in line][-1]
    assert (last["kind"], last["about"], last["by"], last["how"]) == ("app", "Drive", "server", "time"), last
    passed("when the time is over, the engine closes the app at that second; the page says so, and the role goes a moment later")

    tool("allow", "alex", "drive", "--days", "0", refused="from 1 to 730")
    tool("allow", "alex", "drive", "--admin", "--days", "5", refused="without an end")
    assert "for 2 days from now" in tool("allow", "alex", "drive", "--days", "2") and says().startswith("user, until ")
    assert "The end is gone" in tool("allow", "alex", "drive") and says() == "user"
    page.sign_in()
    app.sign_in()
    assert (page.known(), app.renew()) == (200, 200)
    passed("the owner can give it again on the server, for some days or without an end")


def check_lens(web, on, who):
    """A person sees what an app knows, signs out of that app alone, and gives it up."""
    mine, drive, search = MyAccount(web, on), identity.approved_apps()["drive"], identity.approved_apps()["search"]
    client, phone = identity.people_client(drive), identity.phone_parts(drive)[0]
    tool("connect", "drive", "--host", DRIVE, "--yes")
    tool("allow", "alex", "drive")
    settle()
    page = AppSignIn(web, on, client, f"https://{DRIVE}{drive['clients'][client]['callback']}", who).sign_in()
    app = AppSignIn(web, on, phone, f"{drive['clients'][phone]['package']}:{drive['clients'][phone]['callback']}", who, "openid offline_access").sign_in()
    assert (page.known(), app.known(), app.renew()) == (200, 200, 200)

    assert "Learns your name, username and email address" in mine.open(who, "Each one learns only what it needs", "apps", "/account/#apps")
    text = mine.open(who, "What Drive knows about you", "knows", "/account/#app=" + client)
    assert all(part in text for part in ("Drive learns", "alex@example.invalid", "Drive never learns", "No app ever gets these", "Keep you signed in on your phone", "Open Drive", "Give up Drive", "Given ")), text
    # What the page says is what the app gets.
    told = json.loads(web.ask(AT + "/protocol/openid-connect/userinfo", headers={"Authorization": "Bearer " + page.held["access_token"]})[2])
    assert {*told} - {"sub", "roles"} == {"name", "preferred_username", "email"}, sorted(told)
    passed("a person sees what an app knows, and the app gets exactly that")

    mine.press(who, "Sign out of Drive everywhere")
    mine.shows(who, "You are signed out of Drive everywhere.", "signed out of one")
    assert page.known() == 401 and page.renew() == 400 and app.known() == 401 and app.renew() == 400, "Drive is still signed in"
    mine.open(who, "Where you are signed in")
    on.visit(who)
    on.on(who, SIGNED_IN)
    page.sign_in()
    app.sign_in()
    assert (page.known(), app.renew()) == (200, 200), "Drive does not get back in"
    passed("signing out of one app ends it on every device, and nothing else")

    check_end(web, on, who, mine, page, app)

    # This sign-in is old. First somebody has to show that it is the same person.
    token = mine.token(who)
    assert mine.call("give-up", token, {"id": client}) == (403, {"error": "sign-in-again"})
    for other in (identity.ACCOUNT, identity.PHONE, phone, identity.people_client(search)):
        assert mine.call("give-up", token, {"id": other})[0] == 404, other
    assert mine.call("sign-out-app", token, {"id": identity.ACCOUNT})[0] == 404
    assert "Your files stay there" in mine.open(who, "Give up GoreeCloud Drive?", "give up", "/account/#give-up=" + client)
    mine.press(who, "Give it up")
    on.on(who, PASSKEY_BUTTON)
    on.press(who, PASSKEY_BUTTON)
    mine.shows(who, "Give up GoreeCloud Drive?")
    assert app.renew() == 200, "it was given up too early"
    mine.press(who, "Give it up")
    assert "GoreeCloud Drive" not in mine.shows(who, "You gave up Drive.", "given up")
    assert page.known() == 401 and app.known() == 401 and app.renew() == 400, "Drive is still signed in"
    says = re.search(r"^alex: .*; GoreeCloud Drive: ([\w ]+)", tool("people"), re.M)
    assert says and says[1] == "no", tool("people")
    status, answer = mine.call("changes", mine.token(who))
    newest = answer["changes"][0]
    assert status == 200 and (newest["kind"], newest["by"], newest["about"], newest.get("asks")) == ("app", "person", "Drive", None), newest
    assert mine.call("give-up", mine.token(who), {"id": client})[0] == 404, "it was given up twice"
    passed("a person gives an app up alone, after a fresh sign-in; it closes at once and the record says who did it")

    # Somebody who looks after Drive keeps it, so that it never has nobody.
    tool("allow", "alex", "drive", "--admin")
    token = mine.token(who)
    shown, = [a for a in mine.call("me", token)[1]["apps"] if a["client"] == client]
    assert not shown["yours"] and mine.call("give-up", token, {"id": client})[0] == 404, shown
    assert "Give up Drive" not in mine.open(who, "What Drive knows about you", None, "/account/#app=" + client)
    passed("somebody who looks after an app cannot give it up by accident")
    tool("disconnect", "drive", "--yes")
    settle()


def drawn_picture(path):
    """A made-up picture with a note about where it was taken, as a phone would leave one."""
    def part(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    lines = b"".join(b"\0" + bytes(v for x in range(900) for v in (x * 255 // 900, y * 255 // 700, 120)) for y in range(700))
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", 900, 700, 8, 2, 0, 0, 0)) + part(b"tEXt", b"Comment\0taken at a secret place") + part(b"IDAT", zlib.compress(lines)) + part(b"IEND", b""))
    return path


def check_photo(web, on, like, folder):
    """A person places a photo in My account. The phone app has it, too; nobody else does."""
    file, notes = drawn_picture(Path(folder) / "picture.png"), Path(folder) / "notes.png"
    notes.write_text("This is no picture")
    for one in (file, notes):
        one.chmod(0o644)
    app = IdentityApp(web, on, "photo app", like)
    assert app.call("me")[1]["photo"] == 0 and app.call("me")[1]["photos"] is True
    who = "photo page"
    on.ask("open", who, like=like)
    on.visit(who, "/account/#profile")
    assert "None yet" in on.on(who, ".portrait.none")
    on.ask("choose", who, selector="input[type=file]", file=str(notes))
    on.on(who, ".notice:not(:empty)")
    assert "cannot be opened" in on.ask("wait", who, selector=".notice:not(:empty)")["text"]
    on.ask("choose", who, selector="input[type=file]", file=str(file))
    on.on(who, ".crop canvas")
    on.press(who, ".sizes button", text="Turn")
    on.press(who, "button.main", text="Use this photo")
    assert "Your new photo is saved." in on.on(who, ".portrait:not(.none)")
    me = app.call("me")[1]
    assert abs(me["photo"] / 1000 - time.time()) < 120, me["photo"]
    at = {"Authorization": "Bearer " + app.held["access_token"]}
    status, headers, body = web.ask("/account/api/photo", headers=at)
    assert status == 200 and headers["Content-Type"] == "image/jpeg" and headers["Cache-Control"] == "no-store" and "secret" not in body and len(body) > 3000, (status, len(body))
    assert web.ask("/account/api/photo")[0] == 401
    kept, = identity.state("photos").iterdir()
    assert kept.stat().st_mode & 0o777 == 0o600 and b"secret" not in kept.read_bytes()
    # A photo of an account that is gone goes, too.
    lost = identity.state("photos", "00000000-0000-4000-8000-000000000000.jpg")
    lost.write_bytes(kept.read_bytes())
    tool("expire")
    assert not lost.exists() and kept.exists()
    on.leave(who)
    passed("a person places a photo; hidden details are gone, only that person gets it, and it goes with the account")


def check_photo_after_restore(web, on, like, when):
    app = IdentityApp(web, on, "photo app after restore", like)
    assert abs(app.call("me")[1]["photo"] - when) <= 1, (app.call("me")[1]["photo"], when)
    assert app.call("remove-photo", {}) == (204, None) and app.call("me")[1]["photo"] == 0 and not list(identity.state("photos").iterdir())
    passed("a restore brings the photo back, and removing it leaves nothing")


def check_guessing(web, on):
    """A stranger who knows a username must not lock out the family."""
    fresh_allowance()
    answers = []
    # The first four arrive at the same moment. Two within a second would pause the account.
    together = [threading.Thread(target=lambda: answers.append(guess(web, web.others, "alex", "wrong wrong wrong"))) for _ in range(4)]
    for one in together:
        one.start()
    for one in together:
        one.join()
    answers += [guess(web, web.others, "alex", "wrong wrong wrong") for _ in range(4)]
    assert [a[0] for a in answers] == [200] * 8 and all("Invalid username or password" in a[2] for a in answers), [(a[0], a[2][:80]) for a in answers]
    for _ in range(3):
        status, _, body = guess(web, web.others, "alex", "wrong wrong wrong")
        assert status == 429 and "Too many tries" in body, (status, body[:300])
    assert "paused" not in tool("people")
    on.passkey_works("during the guessing", "home")
    status, _, body = web.ask(AT + "/protocol/openid-connect/token", "POST", "grant_type=password&client_id=admin-cli&username=alex&password=x",
                              {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 400 and not body, "a password sent by an app reached Identity"
    # Guesses from more addresses do pause the account, as the rules say.
    for count in (8, 2):
        fresh_allowance()
        assert [guess(web, web.others, "alex", "wrong wrong wrong")[0] for _ in range(count)] == [200] * count
    assert "alex: paused; " in tool("people")
    tool("unpause", "alex")
    assert "paused" not in tool("people")
    fresh_allowance()
    passed("one stranger gets 8 password tries, which do not pause the account or stop the family")


def check_entrance(web):
    for address in (web.family, web.others):
        status, headers, _ = web.ask("/", address=address)
        assert status == 302 and web.ask(headers["Location"], address=address)[0] == 200
    passed("anyone can open the sign-in page, without a private network")

    # Identity's own look, with nothing from another site and without the engine's style library.
    body = web.ask(web.ask("/")[1]["Location"])[2]
    linked = [html.unescape(at) for at in re.findall(r'<(?:link|script|img)[^>]+?(?:href|src)="([^"]+)"', body)]
    style, = [at for at in linked if urllib.parse.urlsplit(at).path.endswith(".css")]
    parts = urllib.parse.urlsplit(style)
    assert parts.path.endswith(f"/login/{identity.THEME}/css/identity.css") and parts.query == identity.fresh(identity.SOURCE / "theme") and not parts.fragment, style
    assert all(at.startswith("/resources/") or at in ICONS for at in linked) and ICONS <= {*linked}, linked
    for at in (*linked, parts.path.replace("css/identity.css", "img/print.svg")):
        assert web.ask(at, address=web.others)[0] == 200, at
    assert body.index('id="authenticateWebAuthnButton"') < body.index('id="kc-form-login"'), "the passkey must come first"
    passed("the sign-in page has Identity's own look and loads nothing from elsewhere")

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
            status, _, body = web.ask(path, method, address=web.others)
            # The administration interface answers 401 when it is reached at all.
            assert status in (400, 404, 405) and "realm" not in body.lower(), (method, path, status, body[:200])
            assert ask_entrance(path, method) in (400, 404), (method, path)
            assert ask_entrance(path, method, port=8081) in (400, 404), (method, path)
    assert ask_entrance("/resources/", address=None) == 400
    # The web server cannot go around the entrance.
    probe = subprocess.run(["docker", "exec", WEB, "nc", "-z", "-w", "2", docker("inspect", f"{identity.PROJECT}-identity-1", "--format",
                            '{{(index .NetworkSettings.Networks "' + identity.INSIDE + '").IPAddress}}'), "8080"], capture_output=True)
    assert probe.returncode != 0, "the web server reaches Identity directly"
    passed("administration, the engine's own realm, registration and the account interface are out of reach")

    status, headers, _ = web.ask("/")
    assert status == 302 and headers["Location"].startswith(AT + "/protocol/openid-connect/auth?client_id=" + identity.PAGE)
    for path, text in (("/ready?code=x&session_state=y", "You are signed in"), ("/ready?error=access_denied", "did not finish"), ("/ready", "did not finish"), ("/signed-out", "signed out")):
        status, headers, body = web.ask(path)
        assert status == 200 and text in body and identity.STYLE in body and "@" not in body.replace("@media", "").replace("@keyframes", ""), (path, status, body[:300])
        assert headers["Content-Type"].startswith("text/html") and "default-src 'none'" in headers["Content-Security-Policy"] and headers["Referrer-Policy"] == "no-referrer"
    status, headers, body = web.ask("/icon.svg", address=web.others)
    assert status == 200 and headers["Content-Type"] == "image/svg+xml" and body.split() == (HERE / "icon.svg").read_text().split(), (status, body[:200])
    manifest = json.loads(web.ask("/manifest.webmanifest", address=web.others)[2])
    for path in ICONS | {icon["src"] for icon in manifest["icons"]}:
        status, headers, _ = web.ask(path, address=web.others)
        assert status == 200 and headers["X-Content-Type-Options"] == "nosniff" and headers["Content-Type"].startswith(("image/", "application/manifest+json")), (path, status, headers)
    status, headers, body = web.ask("/no-such-page", address=web.others)
    assert status == 404 and "This page is not here" in body and "default-src 'none'" in headers["Content-Security-Policy"], (status, body[:200])
    assert web.ask("/.well-known/change-password")[1]["Location"] == "/account/"
    status, headers, body = web.ask("/account/", address=web.others)
    assert status == 200 and "unsafe" not in headers["Content-Security-Policy"] and "example" not in body, (status, headers)
    for action in ("me", "sign-out", "sign-out-others", "remove-passkey", "anything"):
        assert web.ask("/account/api/" + action, "POST", "{}", {"Content-Type": "application/json"}, web.others)[0] == 401
        assert ask_entrance("/account/api/" + action, port=8081) == 404
    assert web.ask(asset + "token", "POST", "x" * 200_000, {"Content-Type": "application/x-www-form-urlencoded"})[0] in (400, 413)

    # A visitor cannot choose the address that Identity records.
    lies = {"X-Forwarded-For": "203.0.113.9", "Forwarded": "for=203.0.113.9", "X-Real-IP": "203.0.113.9", "Content-Type": "application/x-www-form-urlencoded"}
    web.ask(asset + "token", "POST", "grant_type=client_credentials&client_id=" + identity.OPERATOR, lies)
    events = [e for e in identity.operator().get("/events?type=CLIENT_LOGIN_ERROR")]
    assert events and {e["ipAddress"] for e in events} == {"10.213.77.1"}, events
    passed("the web server's own pages work, and nobody can fake the address in the sign-in records")


def check_services(web, admin):
    """A service on this machine checks tokens often, through its own door and at the normal address."""
    asset, form = AT + "/protocol/openid-connect/", {"Content-Type": "application/x-www-form-urlencoded"}

    def ask(path, method="GET", body=None):
        return web.ask(path, method, body and urllib.parse.urlencode(body), form if body else None, web.services)

    def key(client):
        return identity.state(client + ".key")

    def proof(client):
        return {"client_id": client, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": identity.run(
            identity.HOME / "bin/client-key", "proof", "--key", key(client), "--client", client, "--issuer", f"https://{HOST}{AT}").strip()}

    # A made-up API and a made-up program that calls it.
    from service_access import build_api, build_scope, build_service_client
    api, caller, scope = "rehearsal-api", "rehearsal-caller", "rehearsal.status.read"
    public = {client: json.loads(identity.run(identity.HOME / "bin/client-key", "new", "--out", key(client))) for client in (api, caller)}
    for record in (build_api("rehearsal", (), public[api]), build_service_client(caller, [scope], public[caller])):
        if record["clientId"] == caller:
            admin(f"/{identity.SPACE}/client-scopes", payload=build_scope(scope), expected=(201,))
        admin(f"/{identity.SPACE}/clients", payload={**record, "enabled": True}, expected=(201,))

    status, _, body = ask(asset + "token", "POST", {"grant_type": "client_credentials", "scope": scope, **proof(caller)})
    assert status == 200, (status, body[:300])
    issued = json.loads(body)["access_token"]
    # A container finds Identity by name, although it cannot reach the internet.
    seen = docker("run", "--rm", "--network", identity.SERVICES, "--entrypoint", "wget", CADDY, "-q", "-T", "10", "--no-check-certificate", "-O", "-",
                  f"https://{HOST}{AT}/.well-known/openid-configuration")
    assert json.loads(seen)["issuer"] == f"https://{HOST}{AT}"
    for path in ("/", "/ready", "/add-device", "/admin/realms", AT + "/account", AT + "/login-actions/authenticate", asset + "auth?client_id=" + identity.PAGE, asset + "logout",
                 "/resources/x", "/realms/master/protocol/openid-connect/certs"):
        for method in ("GET", "POST"):
            status, _, body = ask(path, method)
            assert status == 404 and not body, (method, path, status, body[:200])
    # Only a person's own token says who that is, and only when it is read.
    assert (ask(asset + "userinfo")[0], ask(asset + "userinfo", "POST")[0]) == (401, 404)
    status, _, body = ask(asset + "token", "POST", {"grant_type": "password", "client_id": "admin-cli", "username": "alex", "password": "x"})
    assert status == 400 and not body, "a password sent by a service reached Identity"

    def paced(count, rate, act):
        """Send count requests, rate a second, and return the answers."""
        began = time.monotonic()

        def one(number):
            time.sleep(max(0, began + number / rate - time.monotonic()))
            return act(number)
        with ThreadPoolExecutor(32) as pool:
            answers = list(pool.map(one, range(count)))
        return answers, count / (time.monotonic() - began)

    # Real checks of a real token. Each one needs its own proof, which works once.
    with ThreadPoolExecutor(8) as pool:
        proofs = list(pool.map(proof, [api] * 1000))
    answers, rate = paced(1000, 100, lambda n: ask(asset + "token/introspect", "POST", {"token": issued, **proofs[n]}))
    wrong = [(a[0], a[2][:200]) for a in answers if a[0] != 200 or json.loads(a[2]).get("active") is not True]
    assert not wrong and rate > 90, (len(wrong), wrong[:3], rate)
    answers, long_rate = paced(6000, 100, lambda n: ask(asset + "certs"))
    assert {a[0] for a in answers} == {200} and long_rate > 90, ({a[0] for a in answers}, long_rate)
    # Nobody else gets that much, and services do not use up what visitors have.
    answers = paced(600, 200, lambda n: web.ask(asset + "certs", address=web.others)[0])[0]
    assert 250 < answers.count(200) < 400 and answers.count(429) == 600 - answers.count(200), {a: answers.count(a) for a in set(answers)}
    assert web.ask(asset + "certs")[0] == 200
    for client in (api, caller):
        found, = json.loads(admin(f"/{identity.SPACE}/clients?clientId={client}"))
        admin(f"/{identity.SPACE}/clients/{found['id']}", method="DELETE", expected=(204,))
        key(client).unlink()
    found, = [s for s in json.loads(admin(f"/{identity.SPACE}/client-scopes")) if s["name"] == scope]
    admin(f"/{identity.SPACE}/client-scopes/{found['id']}", method="DELETE", expected=(204,))
    fresh_allowance()
    passed(f"a service on this machine checks {rate:.0f} tokens a second at the normal address, and reaches no sign-in page")


class Shield:
    """GoreeShield, installed with its own package from its own pinned source."""
    LOCAL = 'li:has(#purpose-demo-local-metrics) .gc-button'

    def __init__(self, web, folder):
        self.source = Path(os.environ["IDENTITY_SHIELD"])
        self.home = Path.home() / ".local/share/goreecloud/goreeshield"
        root = folder / "root.crt"
        root.write_text(docker("exec", WEB, "cat", "/data/caddy/pki/authorities/local/root.crt") + "\n")
        self.do("install", "--host", APP_HOST, "--issuer", f"https://{HOST}{AT}", "--identity-ca", root,
                "--program", os.environ["IDENTITY_SHIELD_WEB"], "--page", self.source / "web/dist", script=self.source / "deploy/goreeshield.py")
        self.keys = self.home / "for-identity"
        self.connects(folder)
        docker("network", "connect", "goreecloud-goreeshield-ingress", WEB)
        self.do("start")
        assert WEB in self.do("check")
        web.also_serves((self.home / "for-web-server.caddy").read_text(), APP_HOST)

    def do(self, *args, script=None):
        done = subprocess.run([sys.executable, "-I", "-B", str(script or self.home / "goreeshield.py"), *map(str, args)], capture_output=True, text=True, timeout=600)
        assert done.returncode == 0, (args[0], done.stdout[-600:], done.stderr[-1500:])
        return done.stdout

    def connects(self, folder):
        connect = ["connect", "goreeshield", "--host", APP_HOST, "--keys", self.keys]
        tool("connect", "nobody-reviewed-this", "--host", APP_HOST, "--keys", self.keys, refused="not in the reviewed list. Approved apps: ai, aimesh, contacts, database, dav, dav-admin, drive, goreeshield, mesh, notify, search, work")
        tool("connect", "goreeshield", "--host", "https://" + APP_HOST, "--keys", self.keys, refused="--host is a full host name")
        tool("connect", "goreeshield", "--host", APP_HOST, "--keys", folder, refused="public keys: shield-api.json, shield-web.json")
        wrong = folder / "wrong-keys"
        wrong.mkdir()
        for name in ("shield-api.json", "shield-web.json"):
            (wrong / name).write_text("null")
        tool("connect", "goreeshield", "--host", APP_HOST, "--keys", wrong, "--yes", refused="Name one or two public keys")
        tool("disconnect", "goreeshield", "--yes", refused="is not connected")
        began = identity.run("docker", "inspect", "-f", "{{.State.StartedAt}}", f"{identity.PROJECT}-identity-1")
        said = tool(*connect)
        assert "Nothing has changed" in said and "own privacy choices" in said and "Key of shield-web: " in said
        assert "Apps: none" in tool("check") and identity.run("docker", "inspect", "-f", "{{.State.StartedAt}}", f"{identity.PROJECT}-identity-1") == began
        assert "Connected" in tool(*connect, "--yes")
        assert f"Apps: GoreeShield at https://{APP_HOST}\n" in tool("check")
        passed("an approved app is connected with its public keys, after showing what it may do; nothing else can be")

    def new_keys(self):
        """The door stays open while both keys are replaced."""
        yes = ["connect", "goreeshield", "--host", APP_HOST, "--keys", self.keys, "--yes"]
        self.do("new-keys")
        tool(*yes)
        self.do("use-new-keys")
        tool(*yes)
        tool("check")

    def remove(self):
        self.do("remove", "--confirm", APP_HOST)
        for path in sorted(self.home.with_name("goreeshield-backups").rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        self.home.with_name("goreeshield-backups").rmdir()


def check_app(on):
    """Alex uses GoreeShield with nothing but the passkey that she already has."""
    def visit(name):
        on.ask("go", name, url=f"https://{APP_HOST}/")

    def sign_in(name):
        visit(name)
        on.on(name, ".welcome .gc-button:enabled")
        on.press(name, ".welcome .gc-button", text="Sign in with Identity")
        assert "alex" in on.on(name, ".account-name")
        on.on(name, ".count")

    on.ask("open", "app", like="home")
    sign_in("app")
    assert "Everything optional is off" in on.on("app", ".count")
    on.press("app", Shield.LOCAL, text="Review and allow")
    on.on("app", ".gc-dialog [type=checkbox]")
    on.press("app", ".gc-dialog [type=checkbox]")
    on.on("app", ".gc-dialog .answer .gc-button:enabled:not(.gc-button--outline):not(.gc-button--quiet)")
    on.press("app", ".gc-dialog .answer .gc-button", text="Allow")
    on.on("app", "li:has(#purpose-demo-local-metrics) .gc-badge--positive")
    on.press("app", ".account .gc-button", text="Sign out")
    assert "You are signed out of GoreeShield" in on.on("app", ".welcome__status")
    sign_in("app")
    assert "1 of " in on.on("app", ".count")
    passed("a person signs in to a real app with only the passkey, makes a choice, signs out and finds it again")
    return sign_in


def check_programs(web, folder):
    """GoreeCloud Database: an API and one program, with no page and no person."""
    # Docker was restarted since the web server started, which can give it another address there.
    services = docker("inspect", WEB, "--format", '{{(index .NetworkSettings.Networks "' + identity.SERVICES + '").IPAddress}}')
    keys = Path(folder) / "database-keys"
    keys.mkdir()
    public = {}
    for client in ("database-api", "database-check"):
        public[client] = identity.run(identity.HOME / "bin/client-key", "new", "--out", keys / (client + ".key"))
        (keys / (client + ".json")).write_text(public[client])
    tool("connect", "database", "--host", APP_HOST, "--keys", keys, refused="nobody opens this app in a browser")
    tool("connect", "database", refused="--keys is needed")
    assert "never sign a person in" in tool("connect", "database", "--keys", keys)
    tool("connect", "database", "--keys", keys, "--yes")
    assert "GoreeCloud Database for programs" in tool("check")
    tool("allow", "alex", "database", refused="nobody signs in to GoreeCloud Database")

    def ask(client, where, **form):
        proof = identity.run(identity.HOME / "bin/client-key", "proof", "--key", keys / (client + ".key"), "--client", client, "--issuer", f"https://{HOST}{AT}").strip()
        status, _, body = web.ask(f"{AT}/protocol/openid-connect/{where}", "POST", urllib.parse.urlencode({
            **form, "client_id": client, "client_assertion": proof, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}),
            {"Content-Type": "application/x-www-form-urlencoded"}, services)
        return status, json.loads(body)

    status, given = ask("database-check", "token", grant_type="client_credentials", scope="database.rows.read database.rows.write")
    assert status == 200 and set(given["scope"].split()) == {"database.rows.read", "database.rows.write"}, (status, sorted(given))
    status, seen = ask("database-api", "token/introspect", token=given["access_token"])
    assert status == 200 and seen["active"] and seen["aud"] == "database-api" and seen["client_id"] == "database-check", (status, sorted(seen))
    for client, scope in (("database-check", "shield.choices.read"), ("database-check", "databaseadmin.projects.read"), ("database-api", "database.rows.read")):
        status, refused = ask(client, "token", grant_type="client_credentials", scope=scope)
        assert status in (400, 401) and "access_token" not in refused, (client, scope, status)
    # New keys replace the old ones, and connecting again keeps the record.
    tool("connect", "database", "--keys", keys, "--yes")
    tool("check")
    tool("disconnect", "database", "--yes")
    status, seen = ask("database-api", "token/introspect", token=given["access_token"])
    assert status == 401, (status, "a disconnected API still gets answers")
    assert "Database" not in tool("check")
    passed("an app that only programs use is connected without a page, gets only its own permissions, and can be disconnected")


def check_phone_app(keys):
    """Notify registers itself and its senders. Here the rehearsal does it, with the same records."""
    tool("connect", "notify", "--yes", refused="registers itself")
    tool("disconnect", "notify", "--yes", refused="its own installer")
    from service_access import build_service_client
    public = json.loads((Path(keys) / "shield-api.json").read_text())
    scopes, clients = identity.app_records(identity.approved_apps()["notify"], None, {"notify-api": public})
    del clients["notify-api"]["name"]
    # Its own installer does not know who may use it.
    clients["notify-android"]["attributes"] = {n: v for n, v in clients["notify-android"]["attributes"].items() if n not in identity.ONLY_CHOSEN}
    sender = {**build_service_client("a-server", ["notify.events.publish"]), "name": "A server", "enabled": True}
    space = "/" + identity.SPACE
    with identity.full_access() as admin:
        for record in scopes.values():
            admin(space + "/client-scopes", payload=record, expected=(201,))
        for record in (*clients.values(), sender):
            admin(space + "/clients", payload=record, expected=(201,))
    tool("check", refused="restrict notify")
    tool("restrict", "notify", "--yes")
    with identity.full_access() as admin:
        assert "Apps: GoreeCloud Notify on the phone, as com.goreecloud.notify (senders: A server)" in tool("check")
        # A sender that could also read is not a sender any more.
        own, = admin.get("/clients?clientId=a-server")
        reading, = [s["id"] for s in admin.get("/client-scopes") if s["name"] == "notify.inbox.read"]
        admin(f"{space}/clients/{own['id']}/optional-client-scopes/{reading}", method="PUT", expected=(204,))
        tool("check", refused="not in the reviewed list: a-server")
        for client in admin.get("/clients"):
            if client["clientId"] in ("a-server", *clients):
                admin(f"{space}/clients/{client['id']}", method="DELETE", expected=(204,))
        for scope in admin.get("/client-scopes"):
            if scope["name"] in scopes:
                admin(f"{space}/client-scopes/{scope['id']}", method="DELETE", expected=(204,))
    assert "Apps: none" in tool("check")
    passed("an app that registers itself is checked, with its senders, and a sender that may do more is reported")


def check_update(web, on, install, device, who, word, codes):
    """An update keeps phones and browsers signed in. An ordinary restore signs everybody out."""
    from service_access import build_person_client, build_scope
    back, verifier, space = "https://unused.invalid/phone", secrets.token_urlsafe(48), "/" + identity.SPACE
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    phone = build_person_client("a-phone", "native", back, ["phone.inbox.read"])
    phone.update({"enabled": True, "optionalClientScopes": ["phone.inbox.read", "offline_access"]})
    with identity.full_access() as admin:
        admin(space + "/client-scopes", payload={**build_scope("phone.inbox.read"), "protocolMappers": []}, expected=(201,))
        admin(space + "/clients", payload=phone, expected=(201,))
    fresh_allowance()

    def tokens(**form):
        status, _, body = web.ask(AT + "/protocol/openid-connect/token", "POST", urllib.parse.urlencode({"client_id": "a-phone", **form}), {"Content-Type": "application/x-www-form-urlencoded"})
        return status, json.loads(body)

    on.ask("open", "app on a phone", like=device)
    on.visit("app on a phone", AT + "/protocol/openid-connect/auth?" + urllib.parse.urlencode({
        "client_id": "a-phone", "response_type": "code", "scope": "openid offline_access", "redirect_uri": back, "code_challenge": challenge, "code_challenge_method": "S256"}))
    landed = on.ask("wait", "app on a phone")["landed"]
    returned = urllib.parse.parse_qs(urllib.parse.urlsplit(landed).query)
    assert "code" in returned, ("the phone got no code", urllib.parse.urlsplit(landed).path, {n: returned[n] for n in ("error", "error_description") if n in returned})
    status, held = tokens(grant_type="authorization_code", redirect_uri=back, code_verifier=verifier, code=returned["code"][0])
    assert status == 200 and "refresh_token" in held, (status, list(held))
    # No passkey device here, so only the session itself can keep it signed in.
    on.ask("open", "browser in between")
    on.visit("browser in between")
    on.use_code("browser in between", who, word, codes)
    on.on("browser in between", SIGNED_IN)

    def renew():
        nonlocal held
        status, answer = tokens(grant_type="refresh_token", refresh_token=held["refresh_token"])
        held = answer if status == 200 else held
        return status

    def again(*options):
        tool("backup", *options)
        saved = identity.saved()[-1]
        if options:
            assert web.ask("/realms/" + identity.SPACE + "/.well-known/openid-configuration")[0] == 502, "Identity still answers"
        tool("remove", "--confirm", HOST)
        tool(*install, source=True)
        said = tool("restore", saved)
        settle()
        return saved, "still signed in" in said

    assert renew() == 200
    saved, kept = again("--for-update")
    assert kept and renew() == 200 and renew() == 200, "the update signed the phone out"
    on.visit("browser in between")
    on.on("browser in between", SIGNED_IN)
    # Identity has run since, so the same backup is an ordinary one now.
    tool("remove", "--confirm", HOST)
    tool(*install, source=True)
    assert "still signed in" not in tool("restore", saved) and renew() == 400, "a session that could have ended came back"
    on.visit("browser in between")
    on.on("browser in between", FORM)
    # A stopped update that is given up counts as running again, too.
    tool("backup", "--for-update")
    given_up = identity.saved()[-1]
    tool("start")
    tool("remove", "--confirm", HOST)
    tool(*install, source=True)
    assert "still signed in" not in tool("restore", given_up)
    with identity.full_access() as admin:
        for kind, name, key in (("clients", "a-phone", "clientId"), ("client-scopes", "phone.inbox.read", "name")):
            found, = [e["id"] for e in admin.get("/" + kind) if e[key] == name]
            admin(f"{space}/{kind}/{found}", method="DELETE", expected=(204,))
    settle()
    tool("check")
    passed("an update keeps a phone and a browser signed in; every other restore signs everybody out")


def check_chosen_people(web, on, device):
    """An app that was open to everybody becomes one for chosen people. The engine turns away everybody else."""
    back, asset, space, who = "https://unused.invalid/phone", AT + "/protocol/openid-connect/", "/" + identity.SPACE, "notify phone"
    api, app = "notify-api", "notify-android"
    key = identity.state(api + ".key")
    public = json.loads(identity.run(identity.HOME / "bin/client-key", "new", "--out", key))
    scopes, clients = identity.app_records(identity.approved_apps()["notify"], None, {api: public})
    # As it was before this rule. The test's browser catches web addresses only.
    clients[app] = {**clients[app], "redirectUris": [back], "attributes": {n: v for n, v in clients[app]["attributes"].items() if n not in identity.ONLY_CHOSEN}}
    with identity.full_access() as admin:
        for record in scopes.values():
            admin(space + "/client-scopes", payload=record, expected=(201,))
        for record in clients.values():
            admin(space + "/clients", payload=record, expected=(201,))
    settle()
    tool("check", refused="GoreeCloud Notify is open to everybody with an account: restrict notify")
    tool("disallow", "casey", "notify", refused="still open to everybody")
    tool("update-rules")  # Every upgrade runs this first, while such apps are still open.
    settle()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    def token(**form):
        status, _, body = web.ask(asset + "token", "POST", urllib.parse.urlencode({"client_id": app, **form}), {"Content-Type": "application/x-www-form-urlencoded"})
        return status, json.loads(body)

    def begin(**more):
        on.visit(who, asset + "auth?" + urllib.parse.urlencode({"client_id": app, "response_type": "code", "scope": "openid offline_access notify.inbox.read", "redirect_uri": back,
                                                                "state": "mine", "code_challenge": challenge, "code_challenge_method": "S256", **more}))

    def answered():
        landed = urllib.parse.urlsplit(on.ask("wait", who)["landed"])
        answer = {n: v[0] for n, v in urllib.parse.parse_qs(landed.query).items()}
        assert f"{landed.scheme}://{landed.netloc}{landed.path}" == back and answer["state"] == "mine", (landed.path, sorted(answer))
        return answer

    def sign_in(**more):
        begin(**more)
        return answered()

    def told():
        """What somebody without the app sees, before the app hears anything."""
        begin()
        seen = on.on(who, "body[data-page-id=login-no-app] .waiting img")
        assert all(part in seen for part in ("You do not have GoreeCloud Notify yet", "Ask the person who runs this server", "Signed in as alex")), seen

    def trade(answer):
        return token(grant_type="authorization_code", redirect_uri=back, code_verifier=verifier, code=answer["code"])

    def turned_away(silent=False):
        if silent:
            answer = sign_in(prompt="none")
        else:
            told()
            on.press(who, "#backToApplication")
            answer = answered()
        assert answer.get("error") == "access_denied" and "code" not in answer, {n: answer[n] for n in answer if n.startswith("error")} or sorted(answer)

    def renew():
        nonlocal held
        status, answer = token(grant_type="refresh_token", refresh_token=held["refresh_token"])
        held = answer if status == 200 else held
        return status if status == 200 else (status, answer["error"], answer.get("error_description"))

    # Docker restarted since the web server began, and may have given it another address there.
    services = docker("inspect", WEB, "--format", '{{(index .NetworkSettings.Networks "' + identity.SERVICES + '").IPAddress}}')

    def active():
        proof = identity.run(identity.HOME / "bin/client-key", "proof", "--key", key, "--client", api, "--issuer", f"https://{HOST}{AT}").strip()
        status, _, body = web.ask(asset + "token/introspect", "POST", urllib.parse.urlencode({
            "token": held["access_token"], "client_id": api, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": proof}),
            {"Content-Type": "application/x-www-form-urlencoded"}, services)
        assert status == 200, (status, body[:300])
        return json.loads(body)["active"]

    def says(name):
        return re.search(rf"^{name}: .*; GoreeCloud Notify: ([\w ]+)", tool("people"), re.M)[1]

    on.ask("open", who, like=device)
    status, held = trade(sign_in())
    assert status == 200 and renew() == 200 and active(), (status, sorted(held))
    began = docker("inspect", "-f", "{{.State.StartedAt}}", f"{identity.PROJECT}-identity-1")
    said = tool("restrict", "notify")
    count = len(list(identity.everyone(identity.operator())))
    assert count > 1 and f"{count} people have an account now and would keep it" in said and "Nothing has changed" in said, said
    assert says("alex") == says("casey") == "like everybody" and docker("inspect", "-f", "{{.State.StartedAt}}", f"{identity.PROJECT}-identity-1") == began

    # The phone notices nothing.
    assert "Done." in tool("restrict", "notify", "--yes")
    settle()
    assert renew() == 200 and active() and (says("alex"), says("casey")) == ("user", "user")
    tool("add", "jamie", "jamie@example.invalid", "Jamie", "Made-Up")
    assert says("jamie") == "no" and "Nothing to change" in tool("restrict", "notify", "--yes") and says("jamie") == "no"
    passed("an app that was open to everybody becomes one for chosen people: who had it keeps it and stays signed in, somebody new does not have it")

    # Only the permission goes. The person, the session and the tokens stay, so that nothing but this rule can refuse.
    admin = identity.operator()
    _, alex = identity.find(admin, "alex")
    mine, roles = identity.roles_of(admin, identity.approved_apps()["notify"], alex)
    late = sign_in()
    admin(mine, method="DELETE", payload=[roles[identity.MAY_USE]], expected=(204,))
    assert not active() and renew() == (400, "invalid_grant", "Application access denied"), "the phone still gets in"
    status, answer = trade(late)
    assert (status, answer.get("error"), answer.get("error_description")) == (400, "invalid_grant", "Application access denied"), (status, sorted(answer))
    turned_away()
    turned_away(silent=True)
    on.visit(who)
    on.on(who, SIGNED_IN)  # Everything else stays open to her.
    admin(mine, payload=[roles[identity.MAY_USE]], expected=(204,))
    assert active() and renew() == 200 and trade(sign_in())[0] == 200, "she does not get it back"
    passed("somebody without the app sees why, and a button takes the refusal to the app; a silent check gets it at once")
    passed("without the permission, Identity refuses the sign-in, a code from before, the renewal and the check of a token, and nothing else")

    assert "open to everybody" in tool("restrict", "notify", "--undo", "--yes")
    settle()
    assert renew() == 200 and active()
    tool("check", refused="restrict notify")
    tool("restrict", "notify", "--yes")
    settle()
    assert renew() == 200 and says("jamie") == "user"
    tool("disallow", "jamie", "notify")
    assert (says("jamie"), says("alex")) == ("no", "user") and active()
    tool("disallow", "alex", "notify")
    assert not active() and renew()[0] == 400
    turned_away()
    tool("allow", "alex", "notify")
    assert trade(sign_in())[0] == 200
    passed("the owner can undo it, take the app from one person without touching another, and give it back")
    tool("disallow", "alex", "notify")
    told()
    on.press(who, "#myAccount")
    on.on(who, ".side > svg.print")
    told()
    on.press(who, "#notYou")
    on.on(who, "#kc-logout")
    on.press(who, "#kc-logout")
    assert "You are signed out" in on.on(who, "#kc-info-message")
    # Nobody is signed in any more. The form itself would not stay: the simulated device offers its passkey at once.
    assert sign_in(prompt="none")["error"] == "login_required"
    passed("from that page, somebody can look at the account, or sign out so that another person can sign in")

    _, jamie = identity.find(admin, "jamie")
    admin(jamie, method="DELETE", expected=(204,))
    identity.state("handover", "jamie.txt").unlink()
    key.unlink()
    on.leave(who)
    with identity.full_access() as admin:
        live, = admin.get("/clients?clientId=" + app)
        admin(f"{space}/clients/{live['id']}", method="PUT", payload={**live, "redirectUris": ["com.goreecloud.notify:/signed-in"]}, expected=(204,))
        assert "GoreeCloud Notify on the phone" in tool("check")
        for client in admin.get("/clients"):
            if client["clientId"] in clients:
                admin(f"{space}/clients/{client['id']}", method="DELETE", expected=(204,))
        for scope in admin.get("/client-scopes"):
            if scope["name"] in scopes:
                admin(f"{space}/client-scopes/{scope['id']}", method="DELETE", expected=(204,))
    tool("check")


def check_program_part(web, folder):
    """A program of the owner that uses an app of people: a key, an account of its own, one role, and nothing else."""
    # As above: a restart of Docker can give the web server another address there.
    services = docker("inspect", WEB, "--format", '{{(index .NetworkSettings.Networks "' + identity.SERVICES + '").IPAddress}}')
    keys = Path(folder) / "drive-keys"
    keys.mkdir(mode=0o700)
    tool("connect", "drive", "--host", APP_HOST, "--keys", keys, refused="drive-programs.json")
    (keys / "drive-programs.json").write_text(identity.run(identity.HOME / "bin/client-key", "new", "--out", keys / "drive-programs.key"))
    said = tool("connect", "drive", "--host", APP_HOST, "--keys", keys)
    assert "let your own programs sign in" in said and "Nothing has changed" in said
    assert "let your own programs sign in" not in tool("connect", "drive", "--host", APP_HOST)
    tool("connect", "drive", "--host", APP_HOST, "--keys", keys, "--yes")
    assert "as approved" in tool("check") and "drive-programs" not in tool("people"), "a program is not a person"
    # An older installation still has the name of the app there.
    with identity.full_access() as admin:
        old, = admin.get("/clients?clientId=drive-programs")
        admin(f"/{identity.SPACE}/clients/{old['id']}", method="PUT", payload={**old, "name": "GoreeCloud Drive"}, expected=(204,))
    tool("check", refused="drive-programs: name")
    assert "the names of drive-programs" in tool("update-rules") and "as approved" in tool("check")

    def claims(token):
        return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))

    def ask(where, method="POST", token=None, program="drive-programs", **form):
        proof = identity.run(identity.HOME / "bin/client-key", "proof", "--key", keys / (program + ".key"), "--client", program, "--issuer", f"https://{HOST}{AT}").strip()
        body = None if token else urllib.parse.urlencode({**form, "client_id": program, "client_assertion": proof, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"})
        status, _, answer = web.ask(f"{AT}/protocol/openid-connect/{where}", method, body, {"Authorization": "Bearer " + token} if token else {"Content-Type": "application/x-www-form-urlencoded"}, services)
        return status, json.loads(answer or b"{}")

    status, given = ask("token", grant_type="client_credentials", scope="openid")
    assert status == 200 and "refresh_token" not in given and given["expires_in"] <= 300, (status, sorted(given))
    held = claims(given["access_token"])
    assert held["aud"] == "goreecloud-drive" and held["roles"] == ["driveUser"] and held["client_id"] == held["azp"] == "drive-programs", sorted(held)
    assert not {"name", "email", "preferred_username", "clientHost", "clientAddress", "realm_access", "resource_access"} & set(held), sorted(held)
    status, seen = ask("userinfo", "GET", token=given["access_token"])
    assert status == 200 and seen["name"] == "Drive Programs" and seen["sub"] == held["sub"] and "email" not in seen, (status, sorted(seen))
    for scope in ("openid offline_access", "openid shield.choices.read", "openid kc-admin-api"):
        status, refused = ask("token", grant_type="client_credentials", scope=scope)
        assert status in (400, 401) or not set(scope.split()[1:]) & set(refused["scope"].split()) and "refresh_token" not in refused, (scope, status)
    with identity.full_access() as admin:
        part, main = (admin.get("/clients?clientId=" + name)[0]["id"] for name in ("drive-programs", "goreecloud-drive"))
        mine = f"/{identity.SPACE}/users/{held['sub']}/role-mappings/clients/{main}"
        more = [r for r in admin.get(f"/clients/{main}/roles") if r["name"] == "driveAdmin"]
        admin(mine, payload=more, expected=(204,))
    tool("check", refused="drive-programs: may do something else")
    with identity.full_access() as admin:
        admin(mine, method="DELETE", payload=more, expected=(204,))
    # Connecting again, with or without the key, keeps the account: what was opened for it in Drive stays.
    for again in (("--keys", keys), ()):
        tool("connect", "drive", "--host", APP_HOST, *again, "--yes")
        assert claims(ask("token", grant_type="client_credentials", scope="openid")[1]["access_token"])["sub"] == held["sub"]
    # A second program, connected with nothing but its own key: another account, and the first one goes on. Ended alone, too.
    second = Path(folder) / "drive-keys-2"
    second.mkdir(mode=0o700)
    (second / "drive-home-server.json").write_text(identity.run(identity.HOME / "bin/client-key", "new", "--out", keys / "drive-home-server.key"))
    tool("connect", "drive", "--host", APP_HOST, "--keys", second, "--yes")
    assert "as approved" in tool("check")
    other = ask("token", program="drive-home-server", grant_type="client_credentials", scope="openid")[1]["access_token"]
    assert claims(other)["client_id"] == "drive-home-server" and claims(other)["roles"] == ["driveUser"] and claims(other)["sub"] != held["sub"]
    assert ask("userinfo", "GET", token=other)[1]["name"] == "Home Server"
    assert claims(ask("token", grant_type="client_credentials", scope="openid")[1]["access_token"])["sub"] == held["sub"]
    tool("disconnect", "drive", "--program", "drive-home-server", "--yes")
    assert ask("token", program="drive-home-server", grant_type="client_credentials", scope="openid")[0] == 401
    assert ask("token", grant_type="client_credentials", scope="openid")[0] == 200 and "as approved" in tool("check")
    tool("disconnect", "drive", "--program", "drive-android", refused="no such program")
    assert "Nothing has changed" in tool("disconnect", "drive", "--program", "drive-programs")
    tool("disconnect", "drive", "--program", "drive-programs", "--yes")
    assert ask("token", grant_type="client_credentials", scope="openid")[0] == 401
    assert ask("userinfo", "GET", token=given["access_token"])[0] == 401, "its last token still gets answers"
    assert f"Apps: GoreeCloud Drive at https://{APP_HOST}" in tool("check")
    tool("disconnect", "drive", "--yes")
    passed("a program of the owner gets into an app of people with its key, as an account of its own with one role, and can be ended alone")


def check_phone_part():
    """Drive's page and its phone app are two records of one app. The engine must keep what the phone's token shows."""
    tool("connect", "drive", "--host", APP_HOST, "--yes")
    assert f"Apps: GoreeCloud Drive at https://{APP_HOST}" in tool("check")
    with identity.full_access() as admin:
        part, main = (admin.get("/clients?clientId=" + name)[0]["id"] for name in ("drive-android", "goreecloud-drive"))
        shown = admin.get(f"/clients/{part}/scope-mappings/clients/{main}")
        assert sorted(role["name"] for role in shown) == ["driveAdmin", "driveUser"]
        admin(f"/{identity.SPACE}/clients/{part}/scope-mappings/clients/{main}", method="DELETE", payload=shown[:1], expected=(204,))
    tool("check", refused="drive-android: shows other roles")
    tool("connect", "drive", "--host", APP_HOST, "--yes")
    assert "as approved" in tool("check")
    tool("disconnect", "drive", "--yes")
    assert "Apps: none" in tool("check")
    passed("an app with a page and a phone part can be connected, a change to the phone part is reported, and connecting again repairs it")


def check_assistant():
    """An outside assistant has a shared secret, which only a private file shows."""
    tool("connect", "mesh", "--host", APP_HOST, "--yes", refused="runs somewhere else")
    said, kept = tool("connect", "mesh", "--yes"), identity.state("handover", "mesh-claude.secret")
    secret = kept.read_text(encoding="utf-8")
    assert len(secret) >= 32 and secret not in said and kept.stat().st_mode & 0o077 == 0, "the secret is not private"
    assert "GoreeCloud Mesh in Claude" in tool("check")
    tool("connect", "mesh", "--yes")
    assert kept.read_text(encoding="utf-8") == secret, "connecting again changed the secret"
    with identity.full_access() as admin:
        live, = admin.get("/clients?clientId=mesh-claude")
        admin(f"/{identity.SPACE}/clients/{live['id']}", method="PUT", payload={**live, "consentRequired": False}, expected=(204,))
    tool("check", refused="mesh-claude: consentRequired")
    tool("disconnect", "mesh", "--yes")
    kept.unlink()
    assert "Apps: none" in tool("check")
    passed("an outside assistant gets a secret in a private file, and must ask for approval")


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
                            ("browserFlow", "browser"), ("directGrantFlow", "direct grant"), ("eventsExpiration", 0), ("loginTheme", "keycloak.v2")):
            admin(space, method="PUT", payload={**live, name: value}, expected=(204,))
            assert name in identity.differences(admin), name
            admin(space, method="PUT", payload=live, expected=(204,))
        flow = space + "/authentication/flows/identity%20sign-in/executions"
        # The first of the two asks for a second step, the other notes that there was one.
        step, _ = [s for s in json.loads(admin(flow)) if s.get("providerId") == "conditional-credential"]
        admin(flow, method="PUT", payload={**step, "requirement": "DISABLED"}, expected=(202, 204))
        assert "browserFlow steps" in identity.differences(admin)
        admin(flow, method="PUT", payload=step, expected=(202, 204))
        settings = space + "/authentication/config/" + step["authenticationConfig"]
        config = json.loads(admin(settings))
        admin(settings, method="PUT", payload={**config, "config": {**config["config"], "included": "true"}}, expected=(204,))
        assert "browserFlow step settings" in identity.differences(admin)
        admin(settings, method="PUT", payload=config, expected=(204,))
        web, = admin.get("/clients?clientId=shield-web")
        changed = {**web, "redirectUris": [*web["redirectUris"], "https://other.example.org/callback"]}
        admin(f"{space}/clients/{web['id']}", method="PUT", payload=changed, expected=(204,))
        # The engine lists the two addresses in any order, so either one can count as the app's own.
        found = identity.app_state(admin, "goreeshield")
        assert "shield-web: redirectUris" in found[1], found
        admin(f"{space}/clients/{web['id']}", method="PUT", payload=web, expected=(204,))
        assert identity.app_state(admin, "goreeshield") == (APP_HOST, [])
        action = space + "/authentication/required-actions/webauthn-register-passwordless"
        now = json.loads(admin(action))
        admin(action, method="PUT", payload={**now, "defaultAction": False}, expected=(204,))
        assert "webauthn-register-passwordless" in identity.differences(admin)
        admin(action, method="PUT", payload=now, expected=(204,))
        assert identity.differences(admin) == []
    tool("check")
    passed("the check notices 13 kinds of changed rules, and a changed app")

    # As after an upgrade from a version with older rules.
    with identity.full_access() as admin:
        space = "/" + identity.SPACE
        admin(space, method="PUT", payload={**admin.get(""), "accessCodeLifespanUserAction": 300, "loginTheme": ""}, expected=(204,))
    tool("check", refused="accessCodeLifespanUserAction")
    assert sorted(re.findall(r"\w+", tool("update-rules"))) == ["Updated", "accessCodeLifespanUserAction", "loginTheme"]
    tool("check")
    assert "nothing was different" in tool("update-rules")
    passed("an upgraded installation takes over changed rules")


def rehearse(archive, client_key, entrance, restart_docker=False):
    before = surroundings()
    assert not identity.HOME.exists() and not identity.BACKUPS.exists()
    options = ["--identity-zip", archive, "--client-key", client_key, "--entrance", entrance]
    tool("install", "--host", "https://" + HOST, *options, source=True, refused="host only")
    assert not identity.HOME.exists() and surroundings() == before
    install = ["install", "--host", HOST, *options]
    tool(*install, source=True)
    assert surroundings() == {**before, "networks": sorted([*before["networks"], identity.NETWORK, identity.INSIDE, identity.SERVICES])}, "install started something"
    try:
        with tempfile.TemporaryDirectory() as folder:
            began = time.monotonic()
            tool("start")
            tool("check")
            passed(f"installed and started with every approved rule ({time.monotonic() - began:.0f}s)")
            web = WebServer(Path(folder))
            check_entrance(web)
            check_rights()
            with identity.full_access() as admin:
                check_services(web, admin)
            shield = Shield(web, Path(folder))
            # The test's browser learns every certificate when it starts. The admin app itself comes later.
            web.also_serves(f"{ADMIN_HOST} {{\n\trespond 404\n}}\n", ADMIN_HOST)
            settle()
            with test_service(["node", str(ROOT / "tools/sign-in-browser.mjs")], {"callback": "https://unused.invalid/", "at": f"{HOST}:443 {web.family}:443,MAP {APP_HOST}:443 {web.family}:443,MAP {ADMIN_HOST}:443 {web.family}:443"},
                              web.certificate) as service:
                people(web, Browsers(service), install, restart_docker, shield)
            tool("disconnect", "goreeshield", "--yes")
            assert "Apps: none" in tool("check")
            passed("an app can be disconnected")
            check_phone_app(shield.keys)
            check_phone_part()
            check_programs(web, folder)
            check_program_part(web, folder)
            check_assistant()
    finally:
        WebServer.remove()
    shield.remove()
    tool("remove", "--confirm", "identity.example.org", refused="deletes every account")
    tool("remove", "--confirm", HOST)
    after = surroundings()
    changed = {kind: sorted(set(before[kind]) ^ set(after[kind])) for kind in before if before[kind] != after[kind]}
    assert identity.saved() and not identity.HOME.exists() and not changed, ("something was left behind", changed)
    passed("removed with nothing left behind except the backups")
    check_setup(options)
    after = surroundings()
    assert {kind: sorted(set(before[kind]) ^ set(after[kind])) for kind in before} == {kind: [] for kind in before}, after


def check_logs(word, codes):
    secret = {"a name": "alex", "another name": "casey", "an email address": "example.invalid", "a password": word, "the database password": identity.state("database-secrets/password").read_text(),
              "a token": "eyJ", "part of a sign-in": "session_code", "a code": "code=", **{f"recovery code {n}": code for n, code in enumerate(codes)}}
    for name in (WEB, "goreecloud-goreeshield-web-1", *(f"{identity.PROJECT}-{part}-1" for part in identity.parts())):
        done = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
        found = [kind for kind, value in secret.items() if value in done.stdout + done.stderr]
        assert not found, f"the log of {name} holds {found}"


def check_first_password(web):
    """Alex has an account, and has not used it yet."""
    # A first password that nobody used ends. Until then it opens nothing but the step that replaces it.
    assert "ended: 0" in tool("expire")
    note = identity.state("handover", "alex.txt").read_text()
    assert "Use it within 3 days." in note
    first = note.split("Temporary password: ")[1].split()[0]
    assert "ended: 1" in tool("expire", "--days", "0") and not identity.state("handover", "alex.txt").exists()
    assert "alex: still setting up; first password has ended" in tool("people")
    status, _, body = guess(web, web.family, "alex", first)
    assert status == 200 and "Invalid username or password" in body, (status, body[:200])
    assert "It ends after 3 days" in tool("start-over", "alex")
    assert "ended: 0" in tool("expire") and "has ended" not in tool("people")
    passed("an unused first password can end, does not work any more, and starting over makes a new one")


def people(web, on, install, restart_docker, shield):
    tool("add", "alex", "alex@example.invalid", "Alex", "Made-Up")
    tool("add", "alex", "other@example.invalid", "Alex", "Made-Up", refused="taken")
    assert "alex" in tool("check")
    check_first_password(web)
    word, codes = on.enroll("home", "alex")
    assert "ended: 0" in tool("expire", "--days", "0")
    on.passkey_works("later", "home")
    passed(f"a new person sets a password, passkey and codes at https://{HOST}/ and then needs only the passkey")

    tool("add", "casey", "casey@example.invalid", "Casey", "Made-Up")
    casey, casey_signed_in = on.enroll("casey phone", "casey"), time.monotonic()

    # Having an account is not enough for an app.
    assert all(re.search(rf"^{who}: .*; GoreeShield: no$", tool("people"), re.M) for who in ("alex", "casey")), tool("people")
    tool("allow", "alex", "goreeshield", "--admin", refused="nothing to administer")
    tool("allow", "alex", "goreeshield")
    use_app = check_app(on)
    shield.new_keys()
    settle()
    on.passkey_works("after two restarts", "home")
    use_app("app")
    assert "1 of " in on.on("app", ".count")
    passed("the app gets new keys, and nobody notices")

    # A second device, without any app.
    on.ask("open", "tablet", device=True)
    on.visit("tablet", "/add-device")
    on.use_code("tablet", "alex", word, codes)
    on.on("tablet", NEW_PASSKEY)
    on.press("tablet", NEW_PASSKEY)
    on.on("tablet", SIGNED_IN)
    on.passkey_works("tablet later", "tablet")
    assert re.search(r"^alex: passkeys: (home, tablet|tablet, home); recovery codes left: 11; GoreeShield: user$", tool("people"), re.M), tool("people")
    tool("remove-device", "alex", "phone", refused="these passkeys")
    tool("remove-device", "alex", "tablet")
    on.ask("open", "tablet lost", like="tablet")
    on.visit("tablet lost")
    on.on("tablet lost", FORM)
    assert on.ask("wait", "tablet lost", selector=SIGNED_IN, seconds=3).get("timeout"), "a removed device still signs in"
    on.leave("tablet lost")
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
    check_guessing(web, on)
    tool("start-over", "alex")
    assert "alex: still setting up; passkeys: none; recovery codes left: 0" in tool("people")
    on.visit("home")
    on.on("home", FORM)
    assert on.ask("wait", "home", selector=SIGNED_IN, seconds=3).get("timeout"), "the old passkey or session still works"
    on.leave("home")
    fresh_allowance()
    word, codes = on.enroll("new phone", "alex", silent=True)
    passed("when a passkey app never answers, the page says so and offers another try")
    passed("signing out and starting an account over work, and an account is never left with only a password")

    check_account(web, on, "new phone", *casey, casey_signed_in)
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

    for part in identity.PARTS:
        if part == "database":
            hold_connections()
        pid = int(docker("inspect", "-f", "{{.State.Pid}}", f"{identity.PROJECT}-{part}-1"))
        os.kill(pid, signal.SIGKILL)
        for _ in range(60):
            if int(docker("inspect", "-f", "{{.State.Pid}}", f"{identity.PROJECT}-{part}-1")) not in (0, pid):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(part + " did not start again")
        identity.healthy()
        if part == "database":
            admin = identity.operator()
            for _ in range(20):  # Fails at the first error, as a person would see it.
                admin.sign_in()
        on.comes_back(f"after a {part} crash", "new phone")
    if restart_docker:
        docker("update", "--restart", "unless-stopped", WEB)
        subprocess.run(["sudo", "systemctl", "restart", "docker.service"], check=True, timeout=300)
        identity.healthy()
        on.comes_back("after Docker restarted", "new phone")
    passed("everything comes back by itself after a crash" + (" and after Docker restarts" if restart_docker else ""))

    check_update(web, on, install, "new phone", "alex", word, codes)
    fresh_allowance()
    check_chosen_people(web, on, "new phone")
    fresh_allowance()
    check_app_without_record(web, on, "new phone")
    check_admin(web, on, "new phone", "alex")
    fresh_allowance()
    check_without_passkey(web, on, word, codes)
    tool("remove-device", "alex", "borrowed phone")
    fresh_allowance()
    check_own_changes(web, on, "new phone", word, codes)
    fresh_allowance()
    check_lens(web, on, "new phone")
    fresh_allowance()
    check_photo(web, on, "new phone", web.folder)
    placed = int(next(identity.state("photos").glob("*.jpg")).stat().st_mtime * 1000)
    for old in identity.saved():
        shutil.rmtree(old)

    # Lose the machine. A signed-in browser must not stay signed in afterwards.
    fresh_allowance()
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
    assert "Admin app: https://" in tool("check") and "robin thief" in identity.state("admin/changes.jsonl").read_text()
    assert sorted(json.loads(web.ask(AT + "/protocol/openid-connect/certs")[2])["keys"], key=str) == sorted(json.loads(keys)["keys"], key=str)
    settle()
    listed = tool("people")
    assert "alex: passkeys: new phone" in listed and "blair" not in listed, listed
    on.visit("kept")
    on.on("kept", FORM)
    on.passkey_works("after restore", "new phone")
    # The app still knows its people, because Identity gives them the same account numbers.
    assert f"Apps: GoreeShield at https://{APP_HOST}\n" in tool("check")
    use_app("after restore")
    assert "1 of " in on.on("after restore", ".count")
    on.ask("go", "after restore", url=f"https://{ADMIN_HOST}/")
    assert "People" in on.on("after restore", "main:not([aria-busy]) h1")
    check_photo_after_restore(web, on, "new phone", placed)
    passed("after a total loss, a backup brings back people, passkeys and signing keys, but no old session; the app and the admin app work again without a change")

    check_logs(word, codes)
    assert "signed by" in tool("check") and "assetlinks.json" in (identity.HOME / "identity.caddy").read_text(), "the restore forgot the admin app of the phone"
    tool("admin-phone", "none")
    tool("admin", "none")
    assert "Admin app" not in tool("check") and not identity.state("admin-key/admin.key").exists()
    passed("the logs name nobody and hold no secret")


def check_setup(options):
    """The same installation, with questions in a real terminal, from an empty machine."""
    def answer(*pairs, more=()):
        mine, theirs = pty.openpty()
        running = subprocess.Popen([sys.executable, "-I", "-B", str(HERE / "identity.py"), "setup", *map(str, more)], stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True)
        os.close(theirs)
        text, end = "", time.monotonic() + 900
        for question, given in (*pairs, (None, "")):
            seen = len(text)
            while question is None or question not in text[seen:]:
                assert time.monotonic() < end, text[-1500:]
                try:
                    text += os.read(mine, 65536).decode(errors="replace")
                except OSError:  # It has ended.
                    assert question is None, (question, text[-1500:])
                    break
            if question:
                os.write(mine, (given + "\n").encode())
        os.close(mine)
        return running.wait(60), text

    code, text = answer(("Address", "https://" + HOST), ("Only the name", HOST), ("First name", "Alex"), ("Last name", "Made-Up"), ("Username", "Alex"), ("begins with a letter", "alex"), ("Email", "alex@example.invalid"), ("Go on with step 4?", "n"), more=options)
    word = identity.state("handover", "alex.txt").read_text().split("Temporary password: ")[1].split()[0]
    assert code == 0 and "Step 3 of 4" in text and word not in text and "\x1b[" in text, (code, text[-1500:])
    code, text = answer(("Is that done?", "y"), ("Is that done?", "n"))
    # Another Identity answers at the real address. That is not this one.
    assert code == 0 and "does not lead to this server's Identity yet" in text and "First name" not in text, (code, text[-1500:])
    assert "alex: still setting up" in tool("people") and "Last backup" in tool("check")
    tool("remove", "--confirm", HOST)
    passed("setup in the terminal asks, installs, makes the first account, and goes on later where it stopped")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("The rehearsal runs only on a disposable hosted machine")
    archive, = (ROOT / "engines/keycloak/quarkus/dist/target").glob("*.zip")
    rehearse(archive, os.environ["IDENTITY_CLIENT_KEY"], os.environ["IDENTITY_ENTRANCE"], restart_docker=True)


if __name__ == "__main__":
    main()
