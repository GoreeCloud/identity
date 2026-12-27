"""Disposable check that GoreeCloud Support keeps people's reports apart.

Real engine tokens for synthetic people drive GoreeCloud Support's own server,
with a PostgreSQL of its own. Never provisions a live realm, client, person or
service.
"""
import hashlib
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
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import build_api, build_person_client, build_scope, build_service_client
from access_token_fixture import payload
from shield_choices_fixture import new_key

READ, WRITE, CREATE = "support.tickets.read", "support.tickets.write", "support.reports.create"
DESK_READ, DESK_WRITE, OTHER_SERVICE = "support.desk.read", "support.desk.write", "mesh.status.read"
OWN, DESK = f"openid {READ} {WRITE}", f"openid {DESK_READ} {DESK_WRITE}"
CALLBACK = "http://127.0.0.1:18776/callback"
MAIN, OTHER = "identity-support-main-ci", "identity-support-other-ci"
NAMES = ("alex", "blair", "casey", "robin")
LABEL = "Support reports: "


def report(words, kind="bug-report", product="drive"):
    return json.dumps({"schemaVersion": 3, "kind": kind, "product": product, "fields": {"description": words},
                       "context": {}, "device": None, "steps": [], "evidence": []}, separators=(",", ":")).encode()


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Database:
    """A PostgreSQL that belongs to this check alone and keeps nothing."""

    def __init__(self, tools, folder):
        self.tools, self.data, self.port = Path(tools), folder / "database", free_port()
        self.words = {name: secrets.token_hex(24) for name in ("root", "support_owner", "support_server", "support_keeper")}
        # PostgreSQL refuses to run as root, which only happens in a local rehearsal.
        self.user = ["runuser", "-u", "postgres", "--"] if os.getuid() == 0 else []
        self.data.mkdir(mode=0o700)
        word = folder / "root.password"
        word.write_text(self.words["root"])
        if self.user:
            subprocess.run(["chown", "postgres", str(self.data), str(word)], check=True)
        self.call("initdb", "-D", self.data, "-U", "root", "-A", "scram-sha-256", f"--pwfile={word}", "-E", "UTF8", "--no-locale")

    def call(self, tool, *arguments, **more):
        return subprocess.run([*self.user, str(self.tools / tool), *map(str, arguments)], check=True, cwd="/", stdin=subprocess.DEVNULL,
                              capture_output="stdout" not in more, timeout=60, **more)

    def sql(self, text, base="support"):
        done = subprocess.run([str(self.tools / "psql"), "-h", "127.0.0.1", "-p", str(self.port), "-U", "root", "-d", base, "-qAtX",
                               "-v", "ON_ERROR_STOP=1"], input=text, check=True, capture_output=True, text=True, timeout=30,
                              env={**os.environ, "PGPASSWORD": self.words["root"]})
        return done.stdout.strip()

    def __enter__(self):
        settings = f"-c port={self.port} -c listen_addresses=127.0.0.1 -c unix_socket_directories="
        self.call("pg_ctl", "-D", self.data, "-o", settings, "-w", "start", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for name in ("support_owner", "support_server", "support_keeper"):
            self.sql(f"create role {name} login password '{self.words[name]}'", "postgres")
        self.sql("create database support owner support_owner", "postgres")
        return self

    def __exit__(self, *_):
        self.call("pg_ctl", "-D", self.data, "-m", "immediate", "-w", "stop", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def qualify_support(request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    program, tools = os.environ.get("IDENTITY_CI_SUPPORT"), os.environ.get("IDENTITY_CI_SUPPORT_POSTGRES")
    if not program:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require GoreeCloud Support"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return
    assert os.access(program, os.X_OK) and os.access(Path(tools, "initdb"), os.X_OK), "Support or its database was not prepared"

    # The same usernames exist in both Spaces, as different people.
    people = {realm: {name: secrets.token_urlsafe(48) for name in NAMES} for realm in (MAIN, OTHER)}
    worker_secret, mesh_secret = (secrets.token_urlsafe(48) for _ in range(2))

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    def sign_in(name, scope=OWN, realm=MAIN, client="support-app"):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        query = {"client_id": client, "response_type": "code", "scope": scope, "redirect_uri": CALLBACK,
                 "state": state, "nonce": nonce, "code_challenge": challenge(verifier), "code_challenge_method": "S256"}
        form = LoginForm()
        form.feed(request(endpoint(realm, "auth") + "?" + urllib.parse.urlencode(query), client=agent, accept="text/html").decode())
        assert form.action
        action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
        assert action.scheme + "://" + action.netloc == base
        _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html", expected=302,
                             data={"username": name, "password": people[realm][name]}, with_headers=True)
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == CALLBACK
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [state] and len(args.get("code", [])) == 1
        return json.loads(request(endpoint(realm, "token"), data={
            "grant_type": "authorization_code", "client_id": client, "redirect_uri": CALLBACK,
            "code": args["code"][0], "code_verifier": verifier}))

    def token(*args, **kwargs):
        return sign_in(*args, **kwargs)["access_token"]

    def account(name):
        found = json.loads(admin(MAIN, "/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        assert len(found) == 1 and found[0]["username"] == name
        return found[0]["id"]

    def user_path(name):
        return "/users/" + urllib.parse.quote(account(name), safe="")

    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        folder.chmod(0o755)
        for realm in (MAIN, OTHER):
            request("/admin/realms", token=fresh_admin(), expected=201, payload={
                "realm": realm, "enabled": True, "registrationAllowed": False,
                "users": [{"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
                           "firstName": "Support", "lastName": "Fixture",
                           "credentials": [{"type": "password", "value": password, "temporary": False}]}
                          for name, password in people[realm].items()]})
            # Support signs in with its own key in each Space. It has no secret.
            admin(realm, "/clients", expected=201, payload={**build_api("support", public_keys=new_key(folder / (realm + ".key"))), "enabled": True})
            admin(realm, "/clients", expected=201, payload={**build_api("mesh"), "enabled": True, "secret": mesh_secret})
            for scope in (READ, WRITE, CREATE, DESK_READ, DESK_WRITE, OTHER_SERVICE):
                admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
            # An everyday app can't ask for the desk. The last app exists, but Support does not know it.
            for client, scopes in (("support-app", [READ, WRITE, OTHER_SERVICE]), ("support-desk", [DESK_READ, DESK_WRITE]), ("support-unlisted", [READ, WRITE])):
                admin(realm, "/clients", expected=201, payload={**build_person_client(client, "native", CALLBACK, scopes), "enabled": True})
            admin(realm, "/clients", expected=201, payload={**build_service_client("backup-worker", [CREATE, READ, DESK_READ]), "enabled": True, "secret": worker_secret})

        def private(name, text):
            path = folder / name
            path.write_text(text)
            path.chmod(0o600)
            return str(path)

        with Database(tools, folder) as database:
            files_key = private("files.key", secrets.token_urlsafe(32))

            def settings(key=MAIN):
                return private("settings.json", json.dumps({
                    "id": "support", "address": "127.0.0.1", "port": 0, "names": ["127.0.0.1"], "files_key_file": files_key,
                    "identity": {"issuer": base + "/realms/" + MAIN, "certificates": str(cert), "key_file": str(folder / (key + ".key")),
                                 "people": ["support-app", "support-desk"], "programs": {"backup-worker": "backup"}},
                    "database": {"host": "127.0.0.1", "port": database.port, "name": "support", **{
                        who: {"name": "support_" + who, "password_file": private(who + ".password", database.words["support_" + who])}
                        for who in ("owner", "server", "keeper")}}}))

            def command(*arguments):
                return subprocess.run([program, *arguments], check=True, capture_output=True, text=True, timeout=60, env={}).stdout

            assert command("prepare", settings()) == "2 new steps\n"
            command("administrator", settings(), account("robin"))

            class Server:
                def __init__(self, key=MAIN):
                    self.path = settings(key)

                def __enter__(self):
                    self.errors = (folder / "support.log").open("a+")
                    self.process = subprocess.Popen([program, "serve", self.path], env={}, stdout=subprocess.PIPE, stderr=self.errors, text=True)
                    line = self.process.stdout.readline()
                    assert line.startswith("port "), "Support did not start"
                    self.port = int(line.split()[1])
                    return self

                def __exit__(self, *_):
                    self.process.terminate()
                    assert self.process.wait(timeout=30) == 0
                    self.errors.close()

                def ask(self, method, path, body=None, bearer=None):
                    connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
                    body = json.dumps(body).encode() if isinstance(body, dict) else body
                    connection.request(method, "/v1" + path, body, {"Authorization": "Bearer " + bearer} if bearer else {})
                    response = connection.getresponse()
                    result = response.status, json.loads(response.read())
                    connection.close()
                    return result

                def send(self, bearer, words, *more, request_id=None, expected=201):
                    body, number = report(words, *more), request_id or str(uuid.uuid4())
                    status, answer = self.ask("PUT", "/reports/" + number, body, bearer)
                    assert status == expected, (status, answer)
                    if expected == 201:
                        assert answer["requestId"] == number and answer["sha256"] == hashlib.sha256(body).hexdigest(), answer
                        return int(answer["reference"])

                def titles(self, bearer, desk=False):
                    status, answer = self.ask("GET", ("/desk" if desk else "") + "/tickets", None, bearer)
                    assert status == 200, (status, answer)
                    return sorted(ticket["title"] for ticket in answer)

                def refused(self, bearer, expected):
                    number = str(uuid.uuid4())
                    for method, path, body in (("GET", "/tickets", None), ("GET", f"/tickets/{first}", None), ("GET", "/reports/" + number, None),
                                               ("PUT", "/reports/" + number, report("Refused")), ("PUT", f"/tickets/{first}/messages/{number}", {"text": "Refused"}),
                                               ("GET", "/desk/tickets", None), ("GET", "/desk/people", None)):
                        assert self.ask(method, path, body, bearer)[0] == expected, (method, path)

            with Server() as support:
                alex_session = sign_in("alex")
                alex, blair = alex_session["access_token"], token("blair")
                for bearer in (alex, blair):
                    claims = payload(bearer)
                    assert claims["aud"] == "support-api" and {READ, WRITE} <= set(claims["scope"].split())
                same = str(uuid.uuid4())
                first, second = support.send(alex, "Alex reports", request_id=same), support.send(blair, "Blair reports", request_id=same)
                assert first != second and support.titles(alex) == ["Alex reports"] and support.titles(blair) == ["Blair reports"]
                assert support.ask("GET", f"/tickets/{second}", None, alex) == support.ask("GET", "/tickets/999999", None, alex) == (404, {"error": "there is nothing here"})
                assert support.ask("PUT", f"/tickets/{second}/messages/{uuid.uuid4()}", {"text": "Not mine"}, alex)[0] == 404
                print(LABEL + "two people in one Space send reports and see only their own, even with the same request number.", flush=True)

                reader, writer = token("alex", "openid " + READ), token("alex", "openid " + WRITE)
                assert support.titles(reader) == ["Alex reports"]
                support.send(reader, "Refused", expected=403)
                assert support.ask("GET", "/tickets", None, writer)[0] == 403
                assert support.ask("GET", "/desk/tickets", None, alex)[0] == 403
                for bearer in (alex_session["id_token"], alex_session["refresh_token"], token("alex", "openid"), token("alex", "openid " + OTHER_SERVICE),
                               token("alex", OWN + " " + OTHER_SERVICE), token("alex", realm=OTHER), token("alex", client="support-unlisted"), None):
                    support.refused(bearer, 401)
                print(LABEL + "read and write stay separate; ID, refresh, sign-in-only, other-service, two-service, other-Space and "
                      "unlisted-app tokens are refused.", flush=True)

                worker = json.loads(request(endpoint(MAIN, "token"), data={
                    "grant_type": "client_credentials", "client_id": "backup-worker", "client_secret": worker_secret,
                    "scope": f"{CREATE} {READ} {DESK_READ}"}))["access_token"]
                assert "auth_time" not in payload(worker)
                support.send(worker, "The disk is full", "bug-report", "backup")
                support.send(worker, "Refused", "bug-report", "drive", expected=403)
                assert support.ask("GET", "/tickets", None, worker)[0] == support.ask("GET", "/desk/tickets", None, worker)[0] == 403
                print(LABEL + "a service without a person reports problems of its own product and can do nothing else.", flush=True)

                private_one = support.send(alex, "A folder of somebody else opens", "security-report")
                robin, casey = token("robin", DESK, client="support-desk"), token("casey", DESK, client="support-desk")
                assert support.ask("GET", "/desk/tickets", None, casey)[0] == 403
                everything = ["A folder of somebody else opens", "Alex reports", "Blair reports", "The disk is full"]
                assert support.titles(robin, desk=True) == everything
                # An account name comes from Identity while the sign-in is checked, and never from the app.
                casey_reports = token("casey")
                support.send(casey_reports, "Casey reports", "bug-report", "music")
                known = {person["name"]: person for person in support.ask("GET", "/desk/people", None, robin)[1]}
                assert set(known) == {"alex", "blair", "casey", "robin"}, set(known)
                assert support.ask("PUT", f"/desk/people/{known['casey']['id']}", {"role": "helper", "products": ["drive"]}, robin)[0] == 200
                assert support.titles(casey, desk=True) == ["Alex reports", "Blair reports"]
                assert support.ask("GET", f"/desk/tickets/{private_one}", None, casey)[0] == 404
                assert support.ask("PUT", f"/desk/tickets/{first}/messages/{uuid.uuid4()}", {"text": "Which version?"}, casey)[0] == 201
                told = support.ask("GET", f"/tickets/{first}", None, alex)[1]["messages"]
                assert [(message["name"], message["text"]) for message in told] == [("casey", "Which version?")]
                print(LABEL + "an administrator sees everything and names a helper, who sees one product and never a security report.", flush=True)

                another = token("alex")
                request(endpoint(MAIN, "revoke"), data={"client_id": "support-app", "token": alex, "token_type_hint": "access_token"})
                support.refused(alex, 401)
                assert len(support.titles(another)) == 2
                admin(MAIN, user_path("blair") + "/logout", data={}, expected=204)
                support.refused(blair, 401)
                blair = token("blair")
                assert support.titles(blair) == ["Blair reports"]
                for name, bearer in (("blair", blair), ("casey", casey)):
                    path = user_path(name)
                    admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": False}, method="PUT", expected=204)
                    support.refused(bearer, 401)
                desk_app, = json.loads(admin(MAIN, "/clients?clientId=support-desk"))
                assert support.titles(robin, desk=True)
                admin(MAIN, "/clients/" + desk_app["id"], payload={**desk_app, "enabled": False}, method="PUT", expected=204)
                support.refused(robin, 401)
                print(LABEL + "a revoked token, a sign-out, a disabled account, a disabled helper and a disabled app stop the next call.", flush=True)

            kept = database.sql("select count(*) from tickets")
            # Support restarts with a key that this Space does not know: nobody gets in, and nothing changes.
            with Server(OTHER) as support:
                support.refused(another, 503)
            assert database.sql("select count(*) from tickets") == kept
            with Server() as support:
                assert support.titles(another) == ["A folder of somebody else opens", "Alex reports"]
            log = (folder / "support.log").read_text()
            assert not any(word in log for word in ("Alex", "alex", "folder", another[:40], base))
            print(LABEL + "an unknown key lets nobody in and changes nothing; reports survive a restart; the log names nobody.", flush=True)
