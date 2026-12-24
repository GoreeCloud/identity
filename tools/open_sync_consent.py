"""GoreeShield's own Privacy Center beside Open Sync, in the same disposable Space.

Synthetic people sign in there and decide whether their app data may be
synchronized. Used only by open_sync_fixture.py.
"""
import datetime
import http.cookiejar
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/oidc"))
from service_access import build_api, build_person_client, build_scope, build_service_client

ORIGIN, CLIENT = "https://127.0.0.1:18774", "shield-web"
CHOICES = ("shield.choices.read", "shield.choices.write")
CONSENT, PURPOSE = "shield.consent.read", "demo-app-sync"
WITHDRAWALS, CLEANER = "shield.withdrawals.read", "opensync-cleanup"


class PrivacyCenter:
    def __init__(self, request, new_opener, LoginForm, base, realm, admin, people, cert, key, folder, make_key):
        self.request, self.new_opener, self.LoginForm = request, new_opener, LoginForm
        self.base, self.realm, self.people, self.process = base, realm, people, None
        self.command = os.environ["IDENTITY_CI_SHIELD_WEB"]
        assert os.access(self.command, os.X_OK), "GoreeShield web service was not built"
        admin(realm, "/clients", expected=201, payload={**build_api("shield", public_keys=make_key("shield-api")), "enabled": True})
        for scope in CHOICES:
            admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
        admin(realm, "/clients", expected=201, payload={**build_person_client(
            CLIENT, "web", ORIGIN + "/callback", list(CHOICES), public_keys=make_key("shield-web")), "enabled": True})
        # The program that deletes after a withdrawal signs in as itself, with its own key.
        admin(realm, "/client-scopes", expected=201, payload=build_scope(WITHDRAWALS))
        admin(realm, "/clients", expected=201, payload={**build_service_client(
            CLEANER, [WITHDRAWALS], public_keys=make_key(CLEANER)), "enabled": True})
        folder = Path(folder)
        self.choices = folder / "choices"
        (folder / "page" / "assets").mkdir(parents=True)
        (folder / "page" / "index.html").write_text("<!doctype html><title>Fixture</title>")
        self.settings = folder / "shield.json"
        self.settings.write_text(json.dumps({
            "public_url": ORIGIN, "listen": ORIGIN.removeprefix("https://"), "tls_certificate": str(cert), "tls_key": str(key),
            "issuer": base + "/realms/" + realm, "issuer_ca": str(cert), "client_id": CLIENT,
            "client_key_file": str(folder / "shield-web.key"), "api_key_file": str(folder / "shield-api.key"),
            "instance": "fixture-home", "data_directory": str(self.choices), "assets": str(folder / "page"),
            "services": {"opensync-api": [PURPOSE]}, "deleters": {CLEANER: [PURPOSE]}}))
        self.settings.chmod(0o600)

    def __enter__(self):
        self.process = subprocess.Popen([self.command, "--config", str(self.settings)],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={})
        assert select.select([self.process.stdout], [], [], 30)[0], "GoreeShield did not start"
        assert self.process.stdout.readline().strip() == "Privacy Center: " + ORIGIN
        return self

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait(timeout=15)
        self.process.stdout.close()

    def backdate(self, days):
        """Moves the one withdrawal in the stopped service's files into the past."""
        assert self.process.poll() is not None
        moved = 0
        for path in self.choices.glob("instance-*.json"):
            state = json.loads(path.read_text())
            choice = state["choices"].get(PURPOSE)
            if choice and not choice["granted"]:
                then = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
                choice["changed_at"] = then.strftime("%Y-%m-%dT%H:%M:%SZ")
                path.write_text(json.dumps(state))
                moved += 1
        assert moved == 1

    def decide(self, name, agree):
        """One person signs in, reads what it means and decides."""
        agent, token = self.new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())), ""

        def site(path, body=None):
            headers = {} if body is None else {
                "Origin": ORIGIN, "Content-Type": "application/json", "X-GoreeShield-Token": token}
            data = None if body is None else json.dumps(body).encode()
            try:
                with agent.open(urllib.request.Request(ORIGIN + path, data=data, headers=headers), timeout=20) as answer:
                    return json.loads(answer.read())
            except urllib.error.HTTPError as answer:
                with answer:
                    assert answer.code == 303, ("GoreeShield", path.split("?")[0], answer.code)

        token = site("/api/v1/session")["token"]
        address = site("/api/v1/sign-in", {"another_account": False})["next"]
        form = self.LoginForm()

        def identity(address, **more):
            target = urllib.parse.urlsplit(urllib.parse.urljoin(self.base, address))
            assert target.scheme + "://" + target.netloc == self.base and target.path.startswith("/realms/" + self.realm + "/")
            return self.request(target.path + "?" + target.query, client=agent, accept="text/html", with_headers=True, **more)

        form.feed(identity(address)[0].decode())
        _, headers = identity(form.action, data={"username": name, "password": self.people[name]}, expected=302)
        assert headers["Location"].startswith(ORIGIN + "/callback?")
        site(headers["Location"].removeprefix(ORIGIN))
        page = site("/api/v1/session")
        assert page["mode"] == "signed-in"
        token = page["token"]
        choice = {"purpose": PURPOSE, "notice_version": "2", "grant": agree, "acknowledged": True, "revision": "0"}
        choice["impact"] = site("/api/v1/impact", {"purpose": PURPOSE, "grant": agree})["digest"]
        after = site("/api/v1/choices", choice)
        assert [p["allowed"] for p in after["purposes"] if p["id"] == PURPOSE] == [agree]
