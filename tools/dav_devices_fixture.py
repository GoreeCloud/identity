"""Disposable check that DAV lets people manage only their own device passwords.

Real engine tokens for synthetic people drive GoreeCloud DAV's own server. Never
provisions a live realm, client, person or service.
"""
from base64 import b64encode
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "integrations/oidc"), str(ROOT / "deploy")]
from identity import app_records, approved_apps
from service_access import build_api, build_person_client, build_scope, build_service_client
from access_token_fixture import payload
from shield_choices_fixture import new_key

SCOPE, OTHER_SERVICE = "dav.devices.manage", "mesh.status.read"
CALLBACK = "http://127.0.0.1:18774/callback"
APP, RETURN = "dav-connect-android", "com.goreecloud.dav.connect:/signed-in"
MAIN, OTHER = "identity-dav-main-ci", "identity-dav-other-ci"
PAGE = "/.goreecloud/devices"
PHONE = {"name": "phone", "access": "full", "days": 30}
EVENT = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Synthetic fixture//EN\r\nBEGIN:VEVENT\r\nUID:a\r\n"
         "DTSTAMP:20261215T000000Z\r\nDTSTART:20270115T100000Z\r\nSUMMARY:Made up\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
LABEL = "DAV devices: "


def qualify_dav_devices(request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    python, checkout = os.environ.get("IDENTITY_CI_DAV_PYTHON"), os.environ.get("IDENTITY_CI_DAV_CHECKOUT")
    if not python:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require DAV"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return

    # The same usernames exist in both Spaces, as different people.
    names = ("alex", "blair", "casey")
    people = {realm: {name: secrets.token_urlsafe(48) for name in names} for realm in (MAIN, OTHER)}
    worker_secret, mesh_secret = (secrets.token_urlsafe(48) for _ in range(2))

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    def sign_in(name, scope="openid " + SCOPE, realm=MAIN, client="dav-admin", back=CALLBACK):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        query = {"client_id": client, "response_type": "code", "scope": scope, "redirect_uri": back,
                 "state": state, "nonce": nonce, "code_challenge": challenge(verifier), "code_challenge_method": "S256"}
        form = LoginForm()
        form.feed(request(endpoint(realm, "auth") + "?" + urllib.parse.urlencode(query), client=agent, accept="text/html").decode())
        assert form.action
        action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
        assert action.scheme + "://" + action.netloc == base
        _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html", expected=302,
                             data={"username": name, "password": people[realm][name]}, with_headers=True)
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == back
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [state] and len(args.get("code", [])) == 1
        return json.loads(request(endpoint(realm, "token"), data={
            "grant_type": "authorization_code", "client_id": client, "redirect_uri": back,
            "code": args["code"][0], "code_verifier": verifier}))

    def token(*args, **kwargs):
        return sign_in(*args, **kwargs)["access_token"]

    def user_path(name):
        found = json.loads(admin(MAIN, "/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        assert len(found) == 1 and found[0]["username"] == name
        return "/users/" + urllib.parse.quote(found[0]["id"], safe="")

    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for realm in (MAIN, OTHER):
            request("/admin/realms", token=fresh_admin(), expected=201, payload={
                "realm": realm, "enabled": True, "registrationAllowed": False,
                "users": [{"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
                           "firstName": "Devices", "lastName": "Fixture",
                           "credentials": [{"type": "password", "value": password, "temporary": False}]}
                          for name, password in people[realm].items()]})
            # DAV signs in with its own key in each Space. It has no secret.
            scopes, clients = app_records(approved_apps()["dav"], None, {"dav-api": new_key(folder / (realm + ".key"))})
            assert set(scopes) == {SCOPE} and set(clients) == {"dav-api", APP}
            admin(realm, "/clients", expected=201, payload=clients["dav-api"])
            admin(realm, "/clients", expected=201, payload={**build_api("mesh"), "enabled": True, "secret": mesh_secret})
            for scope in (SCOPE, OTHER_SERVICE):
                admin(realm, "/client-scopes", expected=201, payload=scopes.get(scope) or build_scope(scope))
            admin(realm, "/clients", expected=201, payload=clients[APP])
            admin(realm, "/clients", expected=201, payload={
                **build_person_client("dav-admin", "native", CALLBACK, [SCOPE, OTHER_SERVICE]), "enabled": True})
            admin(realm, "/clients", expected=201, payload={
                **build_service_client("dav-worker", [SCOPE]), "enabled": True, "secret": worker_secret})

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        # DAV checks the certificate with the usual rules; only the trusted root differs.
        env = {**os.environ, "SSL_CERT_FILE": str(cert)}

        def settings(realm):
            path = folder / (realm + ".toml")
            path.write_text(f'data = "{folder}/data"\nkey_file = "{folder}/journal.key"\nlisten = "127.0.0.1:{port}"\n'
                            f'[identity]\nissuer = "{base}/realms/{MAIN}"\nclient_key_file = "{folder}/{realm}.key"\n'
                            'apps = ["dav-admin", "dav-connect-android"]\n')
            return str(path)

        def dav_admin(*arguments):
            done = subprocess.run([python, "-B", "-m", "services.dav_policy.admin", settings(MAIN), *arguments],
                                  cwd=checkout, env=env, check=True, capture_output=True, text=True, timeout=60)
            return json.loads(done.stdout)

        class Server:
            def __init__(self, realm=MAIN):
                self.path = settings(realm)

            def __enter__(self):
                self.process = subprocess.Popen([python, "-B", "-m", "services.dav_policy.server", self.path],
                                                cwd=checkout, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                assert self.process.stdout.readline() == "ready\n", "DAV did not start"
                return self

            def __exit__(self, *_):
                self.process.terminate()
                _, self.log = self.process.communicate(timeout=30)

        def dav(method, path, body, authorization, kind, expected):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            headers = {"Content-Type": kind} | ({"Authorization": authorization} if authorization else {})
            connection.request(method, path, body, headers)
            answer = connection.getresponse()
            text = answer.read().decode()
            connection.close()
            assert answer.status == expected, (method, path, answer.status, expected)
            return text

        def page(method, bearer, expected, body=None, one=""):
            text = dav(method, PAGE + one, None if body is None else json.dumps(body), "Bearer " + bearer, "application/json", expected)
            return json.loads(text) if text else None

        def calendar(method, path, name, password, expected, body=None):
            return dav(method, path, body, "Basic " + b64encode(f"{name}:{password}".encode()).decode(), "text/calendar", expected)

        dav_admin("prepare")
        subjects = {}
        for name in ("alex", "blair"):
            subjects[name] = payload(token(name))["sub"]
            dav_admin("add", "calendar", name + "/home", "Home")
            dav_admin("allow", name, name + "/home", "full")
            dav_admin("link", name, f"{base}/realms/{MAIN}", subjects[name])

        with Server() as server:
            session = sign_in("alex")
            alex, blair = session["access_token"], token("blair")
            claims = payload(alex)
            assert claims["aud"] == "dav-api" and SCOPE in claims["scope"].split() and "auth_time" in claims
            made = page("POST", alex, 201, PHONE)
            assert made["user"] == "alex" and made["password"] not in json.dumps(page("GET", alex, 200))
            calendar("PUT", "/alex/home/a.ics", "alex", made["password"], 201, EVENT)
            assert "Made up" in calendar("GET", "/alex/home/a.ics", "alex", made["password"], 200)
            calendar("GET", "/blair/home/", "alex", made["password"], 403)
            assert page("GET", blair, 200)["devices"] == []
            page("DELETE", blair, 404, one="/" + made["id"])
            other = page("POST", blair, 201, PHONE)
            print(LABEL + "a person signs in, makes a device password and uses the calendar with it; another person "
                  "sees and withdraws only their own.", flush=True)

            # The phone app gets the person's profile for itself. DAV gets none of it, and nobody stays signed in.
            phone = sign_in("blair", client=APP, back=RETURN)
            shown, sent = payload(phone["id_token"]), payload(phone["access_token"])
            assert (shown["preferred_username"], shown["name"], shown["email"]) == ("blair", "Devices Fixture", "blair@example.invalid")
            assert not {"preferred_username", "name", "email"} & set(sent) and sent["client_id"] == APP
            page("DELETE", phone["access_token"], 204, one="/" + page("POST", phone["access_token"], 201, PHONE | {"name": "app"})["id"])
            for more in ("offline_access", "profile", "email", OTHER_SERVICE):
                query = {"client_id": APP, "response_type": "code", "scope": f"openid {SCOPE} {more}", "redirect_uri": RETURN,
                         "state": "s", "nonce": "n", "code_challenge": challenge("v" * 64), "code_challenge_method": "S256"}
                _, headers = request(endpoint(MAIN, "auth") + "?" + urllib.parse.urlencode(query), client=new_opener(), accept="text/html",
                                     expected=302, with_headers=True)
                assert "error=invalid_scope" in headers["Location"] and headers["Location"].startswith(RETURN), more
            print(LABEL + "the phone app signs in with its reviewed record, shows the person's own profile, and gets no "
                  "other permission and no long sign-in.", flush=True)

            # Casey can sign in, but nobody gave Casey an account in DAV.
            assert page("POST", token("casey"), 403, PHONE) == {"error": "no_account"}
            worker = json.loads(request(endpoint(MAIN, "token"), data={
                "grant_type": "client_credentials", "client_id": "dav-worker", "client_secret": worker_secret,
                "scope": SCOPE}))["access_token"]
            for bearer in (worker, session["id_token"], session["refresh_token"], token("alex", "openid"),
                           token("alex", "openid " + OTHER_SERVICE), token("alex", f"openid {SCOPE} {OTHER_SERVICE}"),
                           token("alex", realm=OTHER), "made-up"):
                assert page("POST", bearer, 401, PHONE | {"name": "tablet"}) == {"error": "invalid_token"}
            assert len(page("GET", alex, 200)["devices"]) == 1
            print(LABEL + "a person without an account and service, ID, refresh, sign-in-only, other-service, two-service "
                  "and other-Space tokens are refused.", flush=True)

            second = token("alex")
            request(endpoint(MAIN, "revoke"), data={"client_id": "dav-admin", "token": alex, "token_type_hint": "access_token"})
            page("GET", alex, 401)
            page("GET", second, 200)
            admin(MAIN, user_path("blair") + "/logout", data={}, expected=204)
            page("GET", blair, 401)
            blair = token("blair")
            page("GET", blair, 200)
            path = user_path("blair")
            admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": False}, method="PUT", expected=204)
            page("GET", blair, 401)
            # Known limit: a device password belongs to DAV and outlives the account.
            calendar("GET", "/blair/home/", "blair", other["password"], 200)
            page("DELETE", second, 204, one="/" + made["id"])
            calendar("GET", "/alex/home/a.ics", "alex", made["password"], 401)
            print(LABEL + "a revoked token, a sign-out and a disabled account stop the next call, and a withdrawn "
                  "device password the next sync.", flush=True)
        for private in ("alex", "blair", "Made up", made["password"], *subjects.values()):
            assert private not in server.log, "DAV logged something private"

        # DAV restarts with the key of another Space: refuse, change nothing.
        with Server(OTHER):
            assert page("GET", second, 503) == {"error": "temporarily_unavailable"}
            calendar("GET", "/blair/home/", "blair", other["password"], 200)
        with Server():
            assert [d["active"] for d in page("GET", token("alex"), 200)["devices"]] == [False]
        print(LABEL + "a key that Identity does not know refuses everyone, while calendars keep working; "
              "the log names nobody.", flush=True)
