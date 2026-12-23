"""Disposable check of GoreeShield's web sign-in against the built engine.

Synthetic people use GoreeShield's own server through its page API. Never
provisions a live realm, client, person or service.
"""
from contextlib import contextmanager
from copy import copy
from html.parser import HTMLParser
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import build_api, build_person_client, build_scope
from shield_choices_fixture import new_key

READ, WRITE = "shield.choices.read", "shield.choices.write"
REALM, CLIENT = "identity-shield-web-ci", "shield-web"
ORIGIN = "https://127.0.0.1:18773"
SESSION = "__Host-goreeshield-session"
METRICS = "demo-local-metrics"
FAILED = "/#sign-in-failed"
LABEL = "GoreeShield sign-in: "


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = []

    def handle_starttag(self, tag, attrs):
        if tag == "a" and dict(attrs).get("href"):
            self.found.append(dict(attrs)["href"])


# A signed or encrypted token: at least three parts, and the first starts with "eyJ".
# Those three letters alone also appear by chance in random session and form codes.
A_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}")


def qualify_shield_sign_in(request, new_opener, LoginForm, base, fresh_admin, cert, key):
    command = os.environ.get("IDENTITY_CI_SHIELD_WEB")
    if not command:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the GoreeShield web service"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return
    assert os.access(command, os.X_OK), "GoreeShield web service was not built"

    people = {name: secrets.token_urlsafe(48) for name in ("alex", "blair")}
    key_folder = tempfile.TemporaryDirectory()
    key_file = {name: key_folder.name + "/" + name + ".key" for name in ("web", "api", "next-web", "next-api", "stranger")}
    public = {name: new_key(path) for name, path in key_file.items()}

    # The search below must find the engine's real tokens, or it proves nothing.
    assert A_TOKEN.search("x=" + fresh_admin() + ";")

    def admin(path="", **kwargs):
        return request("/admin/realms/" + REALM + path, token=fresh_admin(), **kwargs)

    def one(path, field, value):
        found = [r for r in json.loads(admin(path)) if r[field] == value]
        assert len(found) == 1
        return found[0]

    request("/admin/realms", token=fresh_admin(), expected=201, payload={
        "realm": REALM, "enabled": True, "registrationAllowed": False,
        "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
        "users": [{"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
                   "firstName": "Sign-in", "lastName": "Fixture",
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}
                  for name, password in people.items()]})
    admin("/clients", expected=201, payload={**build_api("shield", public_keys=public["api"]), "enabled": True})
    for scope in (READ, WRITE):
        admin("/client-scopes", expected=201, payload=build_scope(scope))

    def web_client(keys):
        return build_person_client(CLIENT, "web", ORIGIN + "/callback", [READ, WRITE], account_name=True, public_keys=keys)

    admin("/clients", expected=201, payload={**web_client(public["web"]), "enabled": True})

    def register(record):
        """Change a client's public keys, as an administrator would."""
        now = one("/clients?clientId=" + record["clientId"], "clientId", record["clientId"])
        admin("/clients/" + now["id"], method="PUT", expected=204, payload={
            **now, "attributes": {**now["attributes"], "jwks.string": record["attributes"]["jwks.string"]}})

    class Browser:
        def __init__(self):
            self.jar = http.cookiejar.CookieJar()
            self.agent = new_opener(urllib.request.HTTPCookieProcessor(self.jar))
            self.token, self.account = "", None

        def site(self, path, body=None, expected=200):
            """One request to GoreeShield. Its replies must never hold a token."""
            headers = {}
            if body is not None:
                headers = {"Origin": ORIGIN, "Content-Type": "application/json", "X-GoreeShield-Token": self.token}
                body = json.dumps(body).encode()
            try:
                with self.agent.open(urllib.request.Request(ORIGIN + path, data=body, headers=headers), timeout=20) as r:
                    status, text, headers = r.status, r.read().decode(), r.headers
            except urllib.error.HTTPError as e:
                with e:
                    status, text, headers = e.code, e.read().decode(), e.headers
            assert status == expected, ("GoreeShield", path.split("?")[0], status, expected)
            assert not A_TOKEN.search(text) and not A_TOKEN.search(str(headers)), "A token reached the browser"
            return json.loads(text) if headers.get_content_type() == "application/json" else headers

        def mode(self):
            page = self.site("/api/v1/session")
            self.token, self.account = page["token"], page.get("account")
            return page["mode"]

        def identity(self, address, data=None):
            """Follow Identity's own pages until a form or GoreeShield's callback."""
            for _ in range(6):
                target = urllib.parse.urlsplit(urllib.parse.urljoin(base, address))
                if target._replace(query="", fragment="").geturl() == ORIGIN + "/callback":
                    return target.path + "?" + target.query, None
                assert target.scheme + "://" + target.netloc == base and target.path.startswith("/realms/" + REALM + "/")
                body, headers = request(target.path + "?" + target.query, client=self.agent, accept="text/html",
                                        data=data, expected=(200, 302, 303), with_headers=True)
                data = None
                if not headers.get("Location"):
                    return None, body.decode()
                address = headers["Location"]
            raise AssertionError("Too many Identity redirects")

        def begin(self, another=False):
            assert self.mode() == "signed-out"
            address = self.site("/api/v1/sign-in", {"another_account": another})["next"]
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(address).query)
            assert set(query["scope"][0].split()) == {"openid", READ, WRITE} and query["code_challenge_method"] == ["S256"]
            return address

        def password(self, page, name):
            form = LoginForm()
            form.feed(page)
            assert form.action, "Identity did not show its sign-in form"
            callback, _ = self.identity(form.action, {"username": name, "password": people[name]})
            assert callback, "Identity did not finish the sign-in"
            return callback

        def finish(self, callback, want="/"):
            assert self.site(callback, expected=303)["Location"] == want
            assert self.mode() == ("signed-in" if want == "/" else "signed-out")

        def sign_in(self, name):
            _, page = self.identity(self.begin())
            self.finish(self.password(page, name))
            assert self.account == name, "The page shows the wrong account"
            return self

        def allowed(self, *want):
            page = self.site("/api/v1/choices")
            assert [p["id"] for p in page["purposes"] if p["allowed"]] == list(want)

        def allow(self, purpose):
            reviewed = self.site("/api/v1/impact", {"purpose": purpose, "grant": True})["digest"]
            self.site("/api/v1/choices", {"purpose": purpose, "notice_version": "1", "grant": True, "acknowledged": True,
                                          "revision": "0", "impact": reviewed})

        def sign_out(self):
            self.site("/api/v1/sign-out", {})
            assert self.mode() == "signed-out"

    def app_sessions(name):
        user = one("/users?" + urllib.parse.urlencode({"username": name, "exact": "true"}), "username", name)
        path = "/users/" + urllib.parse.quote(user["id"], safe="") + "/sessions"
        return sum(CLIENT in s.get("clients", {}).values() for s in json.loads(admin(path)))

    # Ask the engine what it would put in this app's tokens for alex.
    record = one("/clients?clientId=" + CLIENT, "clientId", CLIENT)
    alex_id = one("/users?username=alex&exact=true", "username", "alex")["id"]
    example = {kind: json.loads(admin("/clients/" + record["id"] + "/evaluate-scopes/generate-example-" + kind + "-token?" +
                                      urllib.parse.urlencode({"scope": f"openid {READ} {WRITE}", "userId": alex_id})))
               for kind in ("access", "id")}
    assert example["access"]["sub"] == example["id"]["sub"] == alex_id and example["access"]["aud"] == "shield-api"
    assert example["id"].pop("preferred_username") == "alex"
    for claims in example.values():
        assert not {"name", "given_name", "family_name", "email", "preferred_username", "locale"} & set(claims)
        assert "alex" not in claims.values()
    print(LABEL + "the app learns only the account name; the access token carries no name.", flush=True)

    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "page" / "assets").mkdir(parents=True)
        (folder / "page" / "index.html").write_text("<!doctype html><title>Fixture</title>")

        def private(name, text):
            path = folder / name
            path.write_text(text)
            path.chmod(0o600)
            return str(path)

        @contextmanager
        def service(web="web", api="api"):
            settings = {"public_url": ORIGIN, "listen": ORIGIN.removeprefix("https://"),
                        "tls_certificate": str(cert), "tls_key": str(key),
                        "issuer": base + "/realms/" + REALM, "issuer_ca": str(cert),
                        "client_id": CLIENT, "client_key_file": key_file[web],
                        "api_key_file": key_file[api], "instance": "fixture-home",
                        "data_directory": str(folder / "choices"), "assets": str(folder / "page")}
            process = subprocess.Popen([command, "--config", private("settings.json", json.dumps(settings))],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={})
            try:
                assert select.select([process.stdout], [], [], 30)[0], "GoreeShield did not start"
                assert process.stdout.readline().strip() == "Privacy Center: " + ORIGIN
                yield
            finally:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

        with service():
            alex, blair = Browser().sign_in("alex"), Browser().sign_in("blair")
            alex.allowed()
            alex.allow(METRICS)
            alex.allowed(METRICS)
            blair.allowed()
            print(LABEL + "two people sign in and see only their own account name and choices; no token reaches the browser.", flush=True)

            # Tokens this short are renewed on every call, with single-use refresh tokens.
            record = one("/clients?clientId=" + CLIENT, "clientId", CLIENT)
            record["attributes"]["access.token.lifespan"] = "15"
            admin("/clients/" + record["id"], method="PUT", payload=record, expected=204)
            renewing = Browser().sign_in("alex")
            for _ in range(4):
                renewing.allowed(METRICS)
            print(LABEL + "access is renewed with rotating refresh tokens and stays with the same person.", flush=True)

            before = app_sessions("alex")
            copied = Browser()
            copied.jar.set_cookie(copy(next(c for c in renewing.jar if c.name == SESSION)))
            assert copied.mode() == "signed-in"
            renewing.sign_out()
            assert copied.mode() == "signed-out" and app_sessions("alex") == before - 1
            alex.allowed(METRICS)
            print(LABEL + "sign-out ends a copied cookie and the session at Identity, and no other browser.", flush=True)

            # The same browser moves from alex to blair without a password for alex.
            alex.sign_out()
            callback, page = alex.identity(alex.begin(another=True))
            assert callback is None, "Identity continued without asking who is signing in"
            links = Links()
            links.feed(page)
            restart = [href for href in links.found if "/login-actions/restart" in href]
            if restart:
                callback, page = alex.identity(restart[0])
                assert callback is None
            alex.finish(alex.password(page, "blair"))
            assert alex.account == "blair"
            alex.allowed()
            print(LABEL + "another person can take over the same browser and gets only their own choices"
                  + (", after Identity's own restart link." if restart else "."), flush=True)

            path = "/users/" + urllib.parse.quote(one("/users?username=blair&exact=true", "username", "blair")["id"], safe="")
            admin(path, payload={**json.loads(admin(path)), "enabled": False}, method="PUT", expected=204)
            for browser in (alex, blair):
                browser.site("/api/v1/choices", expected=401)
                assert browser.mode() == "signed-out"
            print(LABEL + "a disabled account is signed out at the next call.", flush=True)

        def nobody_gets_in(**wrong):
            with service(**wrong):
                visitor = Browser()
                _, page = visitor.identity(visitor.begin())
                visitor.finish(visitor.password(page, "alex"), FAILED)

        nobody_gets_in(web="stranger")
        nobody_gets_in(api="stranger")
        with service():
            Browser().sign_in("alex").allowed(METRICS)
        print(LABEL + "a key that is not registered signs nobody in; choices survive restarts.", flush=True)

        # Replace both keys: register old and new, move the service over, remove the old ones.
        both = lambda old, new: {"keys": public[old]["keys"] + public[new]["keys"]}
        register(web_client(both("web", "next-web")))
        register(build_api("shield", public_keys=both("api", "next-api")))
        with service():
            Browser().sign_in("alex").allowed(METRICS)
        with service(web="next-web", api="next-api"):
            moved = Browser().sign_in("alex")
            register(web_client(public["next-web"]))
            register(build_api("shield", public_keys=public["next-api"]))
            moved.allowed(METRICS)  # renewed with the new key, because these tokens are short
            before = app_sessions("alex")
            moved.sign_out()
            assert app_sessions("alex") == before - 1
        nobody_gets_in(web="web", api="next-api")
        nobody_gets_in(web="next-web", api="api")
        print(LABEL + "both keys are replaced without an interruption, and the old ones stop working.", flush=True)
