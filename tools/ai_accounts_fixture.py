"""Disposable check that the GoreeCloud AI server opens each person's own data, and nothing else.

Real engine tokens for synthetic people drive GoreeCloud AI's own server. Never
provisions a live realm, client, person or service.
"""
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
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "integrations/oidc"), str(ROOT / "deploy")]
from identity import MAY_USE, app_records, approved_apps
from service_access import build_api, build_person_client, build_scope, build_service_client
from access_token_fixture import payload
from shield_choices_fixture import new_key

READ, WRITE, OTHER_SERVICE = "ai.data.read", "ai.data.write", "mesh.status.read"
LOOK_UP, MESH_APP = "aimesh.tools.read", "aimesh-android"
BOTH = f"openid {READ} {WRITE}"
APP = "ai-android"
RETURN = approved_apps()["ai"]["clients"][APP]["package"] + ":/signed-in"
CALLBACK = "http://127.0.0.1:18775/callback"
MAIN, OTHER = "identity-ai-main-ci", "identity-ai-other-ci"
PRIVATE = "A made-up chat about a boat"
LABEL = "AI accounts: "
# The server wants the token of its model program, also when none runs.
ENGINE = "GCAI_ENGINE_TOKEN"


def qualify_ai_accounts(request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    python, checkout = os.environ.get("IDENTITY_CI_AI_PYTHON"), os.environ.get("IDENTITY_CI_AI_CHECKOUT")
    if not python:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require GoreeCloud AI"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return

    # The same usernames exist in both Spaces, as different people.
    people = {realm: {name: secrets.token_urlsafe(48) for name in ("alex", "blair")} for realm in (MAIN, OTHER)}
    worker_secret, mesh_secret = (secrets.token_urlsafe(48) for _ in range(2))

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    def ask_for(scope, client, back, state, nonce, verifier):
        return urllib.parse.urlencode({"client_id": client, "response_type": "code", "scope": scope, "redirect_uri": back,
                                       "state": state, "nonce": nonce, "code_challenge": challenge(verifier), "code_challenge_method": "S256"})

    def sign_in(name, scope=BOTH, realm=MAIN, client=APP, back=RETURN, refused=False):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        form = LoginForm()
        form.feed(request(endpoint(realm, "auth") + "?" + ask_for(scope, client, back, state, nonce, verifier), client=agent, accept="text/html").decode())
        assert form.action
        action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
        assert action.scheme + "://" + action.netloc == base
        _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html", expected=302,
                             data={"username": name, "password": people[realm][name]}, with_headers=True)
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == back
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [state]
        if refused:
            assert args.get("error") == ["access_denied"] and "code" not in args, sorted(args)
            return None
        assert len(args.get("code", [])) == 1, args.get("error")
        return json.loads(request(endpoint(realm, "token"), data={
            "grant_type": "authorization_code", "client_id": client, "redirect_uri": back,
            "code": args["code"][0], "code_verifier": verifier}))

    def token(*args, **kwargs):
        return sign_in(*args, **kwargs)["access_token"]

    def user_path(name, realm=MAIN):
        found = json.loads(admin(realm, "/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        assert len(found) == 1 and found[0]["username"] == name
        return "/users/" + urllib.parse.quote(found[0]["id"], safe="")

    def may_use(name, yes=True, realm=MAIN):
        """What the owner decides in Identity Admin. The person, the session and the tokens stay as they are."""
        app = json.loads(admin(realm, "/clients?clientId=" + APP))[0]["id"]
        role = json.loads(admin(realm, f"/clients/{app}/roles/{MAY_USE}"))
        admin(realm, user_path(name, realm) + "/role-mappings/clients/" + app, payload=[role], method="POST" if yes else "DELETE", expected=204)

    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for realm in (MAIN, OTHER):
            request("/admin/realms", token=fresh_admin(), expected=201, payload={"realm": realm, "enabled": True, "registrationAllowed": False})
            # Added one by one, as in a real installation. People who come with an import may not stay signed in.
            for name, password in people[realm].items():
                admin(realm, "/users", expected=201, payload={
                    "username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True, "firstName": "Accounts",
                    "lastName": "Fixture", "credentials": [{"type": "password", "value": password, "temporary": False}]})
            # The server signs in with its own key in each Space. It has no secret.
            scopes, clients = app_records(approved_apps()["ai"], None, {"ai-api": new_key(folder / (realm + ".key"))})
            assert set(scopes) == {READ, WRITE} and set(clients) == {"ai-api", APP}
            admin(realm, "/clients", expected=201, payload=clients["ai-api"])
            admin(realm, "/clients", expected=201, payload={**build_api("mesh"), "enabled": True, "secret": mesh_secret})
            for scope in (READ, WRITE, OTHER_SERVICE):
                admin(realm, "/client-scopes", expected=201, payload=scopes.get(scope) or build_scope(scope))
            admin(realm, "/clients", expected=201, payload=clients[APP])
            admin(realm, "/clients/" + json.loads(admin(realm, "/clients?clientId=" + APP))[0]["id"] + "/roles", expected=201, payload={"name": MAY_USE})
            scopes, clients = app_records(approved_apps()["aimesh"], None, {"aimesh-api": new_key(folder / (realm + "-mesh.key"))})
            assert set(scopes) == {LOOK_UP} and set(clients) == {"aimesh-api", MESH_APP}
            admin(realm, "/clients", expected=201, payload=clients["aimesh-api"])
            admin(realm, "/client-scopes", expected=201, payload=scopes[LOOK_UP])
            admin(realm, "/clients", expected=201, payload=clients[MESH_APP])
            # Another app that Identity knows, but that GoreeCloud AI does not accept.
            admin(realm, "/clients", expected=201, payload={
                **build_person_client("ai-stranger", "native", CALLBACK, [READ, WRITE, OTHER_SERVICE]), "enabled": True})
            admin(realm, "/clients", expected=201, payload={
                **build_service_client("ai-worker", [READ, WRITE]), "enabled": True, "secret": worker_secret})

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        program = [python, "-B", "-m", "goreecloud_ai", "server", "--state-dir", str(folder / "state")]
        subprocess.run([*program, "make-data-key", str(folder / "data.key")], cwd=checkout, check=True, capture_output=True, timeout=60)

        def ai(method, path, bearer, expected, body=None):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            headers = {"Authorization": "Bearer " + bearer} | ({} if body is None else {"Content-Type": "application/json"})
            connection.request(method, "/v1/account" + path, None if body is None else json.dumps(body), headers)
            answer = connection.getresponse()
            text = answer.read().decode()
            connection.close()
            assert answer.status == expected, (method, path, answer.status, expected)
            return json.loads(text)

        def chats(bearer):
            return [(one["id"], one.get("value")) for one in ai("GET", "/changes?after=0", bearer, 200)["data"]["records"]]

        def save(bearer, expected=200, name="boat"):
            return ai("POST", "/changes", bearer, expected, {"changes": [
                {"kind": "chat", "id": name, "base": 0, "change": secrets.token_hex(8), "value": {"title": PRIVATE}}]})

        class Server:
            """GoreeCloud AI's own program. No model answers here: this is about accounts only."""

            def __init__(self, realm=MAIN):
                self.realm = realm

            def __enter__(self):
                self.out = tempfile.TemporaryFile("w+")
                self.process = subprocess.Popen(
                    [*program, "run", "--listen", f"127.0.0.1:{port}", "--engine", "http://127.0.0.1:9", "--model", "none",
                     "--data-key", str(folder / "data.key"), "--identity", f"{base}/realms/{MAIN}",
                     "--identity-key", str(folder / (self.realm + ".key")), "--identity-authority", str(cert)],
                    cwd=checkout, stdout=self.out, stderr=self.out, text=True, env={**os.environ, ENGINE: secrets.token_urlsafe(32)})
                for _ in range(100):
                    if self.process.poll() is not None:
                        self.out.seek(0)
                        raise AssertionError("GoreeCloud AI did not start: " + self.out.read()[-600:])
                    with socket.socket() as probe:
                        if probe.connect_ex(("127.0.0.1", port)) == 0:
                            return self
                    time.sleep(0.2)
                raise AssertionError("GoreeCloud AI does not answer")

            def __exit__(self, *_):
                self.process.terminate()
                self.process.wait(timeout=30)
                self.out.seek(0)
                self.log = self.out.read()
                self.out.close()

        with Server() as server:
            # An account alone opens nothing.
            sign_in("alex", refused=True)
            may_use("alex")
            sign_in("blair", refused=True)
            may_use("blair")
            may_use("alex", realm=OTHER)
            session = sign_in("alex")
            alex, blair = session["access_token"], token("blair")
            claims, shown = payload(alex), payload(session["id_token"])
            assert claims["aud"] == "ai-api" and claims["client_id"] == APP and {READ, WRITE} <= set(claims["scope"].split())
            assert shown["preferred_username"] == "alex" and not {"name", "email"} & set(shown)
            assert not {"preferred_username", "name", "email"} & set(claims), "The server learned who this is"
            save(alex)
            assert chats(alex) == [("boat", {"title": PRIVATE})] and chats(blair) == []
            assert chats(token("alex")) == [("boat", {"title": PRIVATE})], "A second phone sees the same"
            print(LABEL + "a person signs in with the reviewed phone app and saves a chat; a second phone has it, another "
                  "person has nothing, and the server learns no name.", flush=True)

            may_use("blair", False)
            ai("GET", "", blair, 401)
            save(blair, 401)
            sign_in("blair", refused=True)
            assert len(chats(alex)) == 1, "Somebody else lost the app, too"
            may_use("blair")
            assert chats(blair) == []
            print(LABEL + "only a person whom the owner chose gets in; taking the app away stops the next request, and nobody else's.", flush=True)

            reader = token("alex", "openid " + READ)
            assert chats(reader) and save(reader, 403, "second") and len(chats(alex)) == 1
            for more in ("profile", "email", OTHER_SERVICE):
                _, headers = request(endpoint(MAIN, "auth") + "?" + ask_for(f"{BOTH} {more}", APP, RETURN, "s", "n", "v" * 64),
                                     client=new_opener(), accept="text/html", expected=302, with_headers=True)
                assert "error=invalid_scope" in headers["Location"] and headers["Location"].startswith(RETURN), more
            print(LABEL + "someone who may only read cannot save, and the phone app gets no other permission.", flush=True)

            worker = json.loads(request(endpoint(MAIN, "token"), data={
                "grant_type": "client_credentials", "client_id": "ai-worker", "client_secret": worker_secret, "scope": f"{READ} {WRITE}"}))["access_token"]
            stranger = {"client": "ai-stranger", "back": CALLBACK}
            for bearer in (worker, session["id_token"], session["refresh_token"], token("alex", "openid"), token("alex", **stranger),
                           token("alex", "openid " + OTHER_SERVICE, **stranger), token("alex", f"{BOTH} {OTHER_SERVICE}", **stranger),
                           token("alex", realm=OTHER), "made-up"):
                ai("GET", "", bearer, 401)
                save(bearer, 401)
            assert len(chats(alex)) == 1
            print(LABEL + "a program, an app that was not approved, and ID, refresh, sign-in-only, other-service, two-service "
                  "and other-Space tokens are refused.", flush=True)

            # The same app at Mesh: a second sign-in, for reading only. Neither token opens the other service.
            mesh = sign_in("alex", f"openid offline_access {LOOK_UP}", client=MESH_APP)
            about = payload(mesh["access_token"])
            assert about["aud"] == "aimesh-api" and about["client_id"] == MESH_APP and LOOK_UP in about["scope"].split() and about["exp"] - about["iat"] <= 300
            assert not {"preferred_username", "name", "email"} & (set(about) | set(payload(mesh["id_token"]))), "Mesh learned who this is"
            ai("GET", "", mesh["access_token"], 401)
            save(mesh["access_token"], 401)
            for client, scope in ((MESH_APP, READ), (MESH_APP, WRITE), (APP, LOOK_UP)):
                _, headers = request(endpoint(MAIN, "auth") + "?" + ask_for("openid " + scope, client, RETURN, "s", "n", "v" * 64),
                                     client=new_opener(), accept="text/html", expected=302, with_headers=True)
                assert "error=invalid_scope" in headers["Location"], (client, scope)
            print(LABEL + "the app's sign-in at Mesh only reads, opens nothing at the AI server, and names nobody.", flush=True)

            # The phone stays signed in without the password, until the person signs out.
            stays = sign_in("alex", BOTH + " offline_access")
            renew = {"grant_type": "refresh_token", "client_id": APP, "refresh_token": stays["refresh_token"]}
            again = json.loads(request(endpoint(MAIN, "token"), data=renew))
            assert len(chats(again["access_token"])) == 1
            request(endpoint(MAIN, "revoke"), data={"client_id": APP, "token": again["refresh_token"], "token_type_hint": "refresh_token"})
            ai("GET", "", again["access_token"], 401)
            request(endpoint(MAIN, "token"), data={**renew, "refresh_token": again["refresh_token"]}, expected=400)

            second = token("alex")
            request(endpoint(MAIN, "revoke"), data={"client_id": APP, "token": alex, "token_type_hint": "access_token"})
            ai("GET", "", alex, 401)
            assert len(chats(second)) == 1
            admin(MAIN, user_path("blair") + "/logout", data={}, expected=204)
            ai("GET", "", blair, 401)
            blair, path = token("blair"), user_path("blair")
            assert chats(blair) == []
            admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": False}, method="PUT", expected=204)
            ai("GET", "", blair, 401)
            print(LABEL + "the phone app renews its sign-in; a sign-out, a revoked token and a disabled account stop the next "
                  "request.", flush=True)
        for private in ("alex", "blair", PRIVATE, claims["sub"], alex, second):
            assert private not in server.log, "GoreeCloud AI logged something private"

        # The server starts with a key that Identity does not know: refuse everyone, change nothing.
        with Server(OTHER):
            ai("GET", "", second, 503)
            save(second, 503)
        with Server():
            assert len(chats(token("alex"))) == 1
        print(LABEL + "with a key that Identity does not know, nobody gets in and nothing changes; the log names nobody.", flush=True)
