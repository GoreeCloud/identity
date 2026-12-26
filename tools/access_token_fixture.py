"""Disposable access-token profile qualification; never provisions live services."""
import base64
from contextlib import contextmanager
import http.cookiejar
import http.server
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import (CALLER_NETWORK_CLAIMS, build_api, build_person_client, build_scope,
                            build_service_client)

SCOPE, OTHER_SCOPE = "mesh.status.read", "relay.status.read"
OWNER_SCOPE = "wardveil.status.read"
CALLBACK = "http://127.0.0.1:18772/callback"
USER = "access-user"
KEY_CACHE_SECONDS, KEY_COOLDOWN_SECONDS, TOLERANCE_SECONDS = 4, 1, 5
# Each verifier names its refusals in its own words. The fixture checks the meaning.
NODE = {"type": "ERR_JWT_CLAIM_VALIDATION_FAILED:typ", "algorithm": "ERR_JOSE_ALG_NOT_ALLOWED",
        "audience": "ERR_JWT_CLAIM_VALIDATION_FAILED:aud", "several audiences": "multiple_audiences",
        "foreign": "ERR_JWKS_NO_MATCHING_KEY", "withdrawn key": "ERR_JWKS_NO_MATCHING_KEY", "expired": "ERR_JWT_EXPIRED:exp"}
MESH = {"type": "type", "algorithm": "format", "audience": "audience", "several audiences": "audience",
        "foreign": "issuer", "withdrawn key": "key", "expired": "expired"}
NOTIFY = {"type": "type", "algorithm": "algorithm", "audience": "audience", "several audiences": "several_audiences",
          "foreign": "issuer", "withdrawn key": "key", "expired": "expired"}
ALLOWED_CLAIMS = {"exp", "iat", "auth_time", "jti", "iss", "aud", "sub", "typ", "azp", "client_id", "sid", "scope"}


def payload(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def verifiers():
    """The reference check always runs. Hosted runs must also test the pinned Mesh verifier."""
    found = [("reference", ["node", str(ROOT / "integrations/oidc/consumer-fixture/access-token-service.mjs")], NODE)]
    mesh = os.environ.get("IDENTITY_CI_MESH_VERIFIER")
    if mesh:
        assert os.access(mesh, os.X_OK), "Mesh verifier was not built"
        found.append(("mesh", [mesh], MESH))
    else:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the Mesh verifier"
        print("Access tokens (mesh): SKIPPED in this local run.", flush=True)
    notify = os.environ.get("IDENTITY_CI_NOTIFY_VERIFIER")
    if notify:
        assert os.access(notify, os.X_OK), "Notify verifier was not built"
        found.append(("notify", [notify], NOTIFY))
    else:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the Notify verifier"
        print("Access tokens (notify): SKIPPED in this local run.", flush=True)
    return found


@contextmanager
def test_service(command, config, cert, default_scope=SCOPE):
    """Run one verifier as its own process; tokens go only through stdin."""
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))
    env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
    env.pop("NODE_OPTIONS", None)
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, env=env)

    def ask(value, limit=20):
        process.stdin.write(json.dumps(value) + "\n")
        process.stdin.flush()
        assert select.select([process.stdout], [], [], limit)[0], "Test service timeout"
        line = process.stdout.readline()
        assert line, "Test service stopped"
        return json.loads(line)

    try:
        # A browser can start slowly on a shared machine.
        assert ask({**config, "caFile": str(cert)}, 70) == {"ready": True}
        def check(token, scope=default_scope, online=False):
            return ask({"token": token, "scope": scope, "online": online})

        check.ask = ask
        yield check
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def disposable_owner(callers=None):
    """Run the pinned Wardveil on loopback with random credentials and no data.

    With callers, Wardveil decides about each caller and has no shared status credential.
    """
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url, credential = f"http://127.0.0.1:{port}", secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as data:
        mode = {"WARDVEIL_STATUS_TOKEN": credential}
        if callers:
            path = data + "/callers.json"
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
                json.dump(callers, file)
            mode = {"WARDVEIL_STATUS_CALLERS": path}
        process = subprocess.Popen([os.environ["IDENTITY_CI_WARDVEIL"]], cwd=data, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={
            "WARDVEIL_LISTEN": f"127.0.0.1:{port}", "WARDVEIL_DATA_DIR": data + "/journal", **mode,
            "WARDVEIL_INGEST_TOKEN": secrets.token_hex(32), "WARDVEIL_READ_TOKEN": secrets.token_hex(32)})

        def stop():
            if process.poll() is None:
                process.kill()
            process.wait()

        def status(token):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(urllib.request.Request(url + "/v1/status", headers={"Authorization": "Bearer " + token}), timeout=5) as r:
                    return r.status
            except urllib.error.HTTPError as error:
                return error.code

        try:
            for _ in range(100):
                try:
                    assert status(credential) == (401 if callers else 200)
                    break
                except (urllib.error.URLError, OSError):
                    assert process.poll() is None, "Wardveil stopped"
                    time.sleep(0.1)
            else:
                raise AssertionError("Wardveil did not start")
            yield {"url": url, **({"forward": OWNER_SCOPE} if callers else {"credential": credential})}, status, stop
        finally:
            stop()


@contextmanager
def owner_reads(command, config, cert, owner):
    """Run Mesh's test service in front of one owner. Each caller may read one instance."""
    recovery = Path(os.environ["IDENTITY_CI_MESH_RECOVERY"]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as state:
        for instance in ("alpha", "beta"):
            subprocess.run([sys.executable, "-I", "-B", str(recovery / "worker_coordinator.py"), "--initialize", f"{state}/{instance}"],
                           check=True, timeout=10)
        owner = {**owner, "scope": SCOPE, "recoveryDir": str(recovery), "stateRoot": state,
                 "allow": {"mesh-desktop": "alpha", "relay-worker": "beta"}}
        with test_service(command, {**config, "owner": owner}, cert) as check:
            reached = 0

            def read(token, instance, during=None):
                """Return the answer, and how many requests reached the owner."""
                nonlocal reached
                answer = check.ask({"token": token, "read": instance, "hold": during is not None})
                if during is not None:
                    assert answer == {"held": True}, answer
                    during()
                    answer = check.ask({"resume": True})
                total = answer.pop("ownerRequests")
                contacted, reached = total - reached, total
                return answer, contacted

            def expect(result, allowed, contacted, reason):
                want = {"outcome": "ok", "state": "ready"} if allowed else {"outcome": "unavailable"}
                assert result == (want, contacted), (reason, result)

            yield read, expect


@contextmanager
def deciding_owner(ask, allowed, seen):
    """A stand-in owner: it checks each token itself and keeps its own list of subjects."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            result = ask(token, OWNER_SCOPE, True)
            seen.append((token, result))
            permitted = self.path == "/v1/status" and result["ok"] and result["principal"]["subject"] in allowed
            now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
            body = json.dumps({"schema_version": "wardveil.status.v1", "state": "ok", "observed_at": now}, separators=(",", ":")).encode() + b"\n"
            self.send_response(200 if permitted else 403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body) if permitted else 0))
            self.end_headers()
            if permitted:
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def qualify_forwarded_read(label, command, config, cert, person_tokens, service_token, revoke, sign_out, owner_key):
    """Mesh swaps its caller's engine token, and the owner decides for the real caller."""
    if not os.environ.get("IDENTITY_CI_MESH_RECOVERY"):
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the Mesh worker"
        print(label + "read decided by the owner SKIPPED in this local run.", flush=True)
        return
    reference = ["node", str(ROOT / "integrations/oidc/consumer-fixture/access-token-service.mjs")]
    checks = {**config, "audience": "wardveil-api", "key": owner_key, "callers": {"mesh-api": "intermediary"}}
    person, worker = person_tokens(), service_token("relay-worker")
    token = person["access_token"]
    subjects = {"person": payload(token)["sub"], "service": payload(worker)["sub"]}
    allowed, seen = set(subjects.values()), []
    with (test_service(reference, checks, cert) as ask, deciding_owner(ask, allowed, seen) as url,
          owner_reads(command, config, cert, {"url": url, "forward": OWNER_SCOPE}) as (read, expect)):
        for original, instance, caller in ((token, "alpha", "person"), (worker, "beta", "service")):
            expect(read(original, instance), True, 1, caller)
            sent, result = seen[-1]
            principal = result["principal"]
            assert sent != original and payload(sent)["aud"] == "wardveil-api"
            assert (principal["subject"], principal["callerType"], principal["clientId"], principal["intermediary"]) == (
                subjects[caller], caller, "mesh-api", True)
        expect(read("", "alpha"), False, 0, "anonymous")
        expect(read(token, "beta"), False, 0, "refused by Mesh")

        # Mesh allows both callers. Only the owner tells them apart.
        allowed.discard(subjects["person"])
        expect(read(token, "alpha"), False, 1, "refused by the owner")
        expect(read(worker, "beta"), True, 1, "other caller unaffected")
        allowed.add(subjects["person"])

        # The owner has already accepted the exchanged token when the original
        # ends. Mesh's second check must hide the answer.
        expect(read(worker, "beta", during=lambda: revoke(worker)), False, 1, "revoked during the read")
        assert seen[-1][1]["ok"]
        expect(read(worker, "beta"), False, 0, "revoked before the read")
        expect(read(token, "alpha", during=lambda: sign_out(person["refresh_token"])), False, 1, "signed out during the read")
        expect(read(token, "alpha"), False, 0, "signed out before the read")
        assert len(seen) == 6
    print(label + "exchanged token for each read, the owner's own decision, and revocation and sign-out during a read passed.", flush=True)


def qualify_wardveil_decision(label, command, config, cert, person_tokens, service_token, sign_out, owner_key):
    """The whole path: engine token, Mesh, exchanged token, and Wardveil's own decision."""
    if not (os.environ.get("IDENTITY_CI_WARDVEIL") and os.environ.get("IDENTITY_CI_MESH_RECOVERY")):
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require Wardveil and the Mesh worker"
        print(label + "Wardveil's own decision SKIPPED in this local run.", flush=True)
        return
    person, worker = person_tokens(), service_token("relay-worker")
    token = person["access_token"]
    # Mesh allows the person and the service account. Wardveil lists only the person.
    callers = {"issuer": config["issuer"], "key_file": owner_key, "ca_file": str(cert),
               "intermediaries": ["mesh-api"], "readers": [payload(token)["sub"]]}
    with (disposable_owner(callers) as (owner, status, stop),
          owner_reads(command, config, cert, owner) as (read, expect)):
        expect(read(token, "alpha"), True, 1, "person listed by Wardveil")
        expect(read(worker, "beta"), False, 1, "service account refused by Wardveil")
        expect(read("", "alpha"), False, 0, "anonymous")
        expect(read(token, "beta"), False, 0, "refused by Mesh")
        assert status(token) == 401 and status(worker) == 401, "Wardveil must refuse a token made for Mesh"
        expect(read(token, "alpha", during=lambda: sign_out(person["refresh_token"])), False, 1, "signed out during the read")
        expect(read(token, "alpha"), False, 0, "signed out before the read")
        expect(read(person_tokens()["access_token"], "alpha"), True, 1, "signed in again")
    print(label + "Wardveil decided for the real caller: listed person served, service account that Mesh allows refused.", flush=True)


def qualify_request_limit(label, command, config, cert, person_tokens, service_token, revoke):
    """One busy caller is held back at Mesh. Others are not, and the limit passes."""
    token, other = person_tokens()["access_token"], service_token("relay-worker")
    busy = {"ok": False, "code": "temporarily_unavailable", "status": 503, "reason": "busy"}
    with test_service(command, config, cert) as check:
        served = 0
        started = time.monotonic()
        while True:
            answer = check(token, online=True)
            if not answer["ok"]:
                break
            served += 1
            assert served < 3000, "One caller was never limited"
        spent = time.monotonic() - started
        assert answer == busy, answer
        # A burst of 60, then 20 each second. Allow one second for measuring.
        assert 60 <= served <= 60 + 20 * (spent + 1), (served, spent)
        assert check(other, online=True)["ok"], "Another caller was held back"
        assert check(token)["ok"], "An offline check needs no request"
        # A caller who is held back is never served from an old answer.
        revoke(token, "mesh-desktop")
        time.sleep(1.5)
        ended = check(token, online=True)
        assert (ended["code"], ended["reason"]) == ("invalid_token", "inactive"), ended
        assert check(other, online=True)["ok"]
    print(label + f"one busy caller was held back after {served} checks, others were served, and the limit passed.", flush=True)


def qualify_owner_read(label, command, config, cert, person_tokens, service_token, revoke, foreign_realm):
    """One whole read: engine token, Mesh decision, confined worker, Wardveil."""
    if not (os.environ.get("IDENTITY_CI_WARDVEIL") and os.environ.get("IDENTITY_CI_MESH_RECOVERY")):
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require Wardveil and the Mesh worker"
        print(label + "protected Wardveil read SKIPPED in this local run.", flush=True)
        return
    with disposable_owner() as (owner, status, stop):
        with owner_reads(command, config, cert, owner) as (read, expect):
            person, worker = person_tokens(), service_token("relay-worker")
            token = person["access_token"]
            expect(read(token, "alpha"), True, 1, "person")
            expect(read(worker, "beta"), True, 1, "service")
            for reason, bad, instance in (
                    ("anonymous", "", "alpha"), ("ID token", person["id_token"], "alpha"), ("refresh token", person["refresh_token"], "alpha"),
                    ("sign-in only", person_tokens("openid")["access_token"], "alpha"),
                    ("other service", service_token("relay-worker", OTHER_SCOPE), "beta"),
                    ("other Space", service_token("relay-worker", realm=foreign_realm), "beta"),
                    ("overlong token", service_token("lasting-worker"), "beta"),
                    ("person on another instance", token, "beta"), ("service on another instance", worker, "alpha")):
                expect(read(bad, instance), False, 0, reason)
            assert status(token) in (401, 403), "Wardveil must refuse an Identity token"

            expect(read(worker, "beta", during=lambda: None), True, 1, "held read")
            expect(read(worker, "beta", during=lambda: revoke(worker)), False, 1, "revoked during the read")
            expect(read(worker, "beta"), False, 0, "revoked before the read")
            expect(read(token, "alpha"), True, 1, "unrelated caller after revocation")
            stop()
            expect(read(token, "alpha"), False, 1, "stopped owner")
    print(label + "protected Wardveil read through Mesh, refusals before the owner, and revocation during a read passed.", flush=True)


def qualify_exchange(label, command, config, cert, person_tokens, service_token, exchange, revoke, sign_out, log_out, disable,
                     owner_secret, foreign_realm):
    """A service swaps its caller's token for one that only the owning service accepts."""
    refused_codes = (400, 401, 403)
    owner = {**config, "audience": "wardveil-api", "secret": owner_secret, "callers": {"mesh-api": "intermediary"}}
    with test_service(command, config, cert) as mesh, test_service(command, owner, cert) as wardveil:
        def at_owner(token, online=False):
            return wardveil(token, OWNER_SCOPE, online)

        person, worker = person_tokens(), service_token("relay-worker")
        time.sleep(2)  # So that a full new lifetime would be visibly longer.
        for original, caller in ((person["access_token"], "person"), (worker, "service")):
            before, swapped = payload(original), exchange(original)
            after = payload(swapped)
            assert set(after) <= ALLOWED_CLAIMS, sorted(set(after) - ALLOWED_CLAIMS)
            assert after["aud"] == "wardveil-api" and after["scope"] == OWNER_SCOPE
            assert after["client_id"] == after["azp"] == "mesh-api" and after["sub"] == before["sub"]
            assert after["exp"] <= before["exp"], "An exchanged token must not outlive the original"
            for online in (False, True):
                result = at_owner(swapped, online)
                assert result["ok"], result.get("reason")
                principal = result["principal"]
                assert (principal["subject"], principal["callerType"], principal["clientId"], principal["intermediary"]) == (
                    before["sub"], caller, "mesh-api", True)
            assert not at_owner(original)["ok"] and not mesh(swapped)["ok"], "Each token must work at one service only"

        token = person["access_token"]
        relay_token = service_token("relay-worker", OTHER_SCOPE)
        for reason, attempt in {
                "service without permission to forward": lambda: exchange(service_token("relay-worker", OTHER_SCOPE), "relay-api", refused_codes),
                "the caller itself": lambda: exchange(worker, "relay-worker", refused_codes),
                "token meant for another service": lambda: exchange(relay_token, expected=refused_codes),
                "ID token": lambda: exchange(person["id_token"], expected=refused_codes),
                "refresh token": lambda: exchange(person["refresh_token"], expected=refused_codes),
                "another Space": lambda: exchange(service_token("relay-worker", realm=foreign_realm), expected=refused_codes),
                "scope not registered for forwarding": lambda: exchange(token, expected=refused_codes, scope=OTHER_SCOPE, audience="relay-api"),
                "audience without its scope": lambda: exchange(token, expected=refused_codes, audience="relay-api"),
                "refresh token requested": lambda: exchange(token, expected=refused_codes,
                                                            requested_token_type="urn:ietf:params:oauth:token-type:refresh_token"),
                "chosen subject": lambda: exchange(token, expected=refused_codes, requested_subject=USER),
                "owner forwarding further": lambda: exchange(exchange(token), "wardveil-api", refused_codes)}.items():
            try:
                attempt()
            except AssertionError as error:
                raise AssertionError(reason) from error
        print(label + "exchange for an owning service, its lifetime limit and every refused exchange passed.", flush=True)

        # Revoking one token stops new exchanges, but not a token already
        # exchanged from it. These checks record that, so that an engine update
        # that changes it is noticed.
        changed = "Exchanged-token revocation changed: update the profile"
        swapped = exchange(token)
        revoke(token, "mesh-desktop")
        assert at_owner(swapped, True)["ok"], changed
        exchange(token, expected=refused_codes)

        swapped = exchange(worker)
        revoke(worker)
        assert at_owner(swapped, True)["ok"], changed
        exchange(worker, expected=refused_codes)

        # An exchanged token stays linked to the person's sign-in, so ending the
        # sign-in ends it at once.
        for end in (lambda tokens: sign_out(tokens["refresh_token"]),
                    lambda tokens: log_out(payload(tokens["access_token"])["sub"])):
            person = person_tokens()
            swapped = exchange(person["access_token"])
            assert at_owner(swapped, True)["ok"]
            end(person)
            assert at_owner(swapped)["ok"] and not at_owner(swapped, True)["ok"]
            exchange(person["access_token"], expected=refused_codes)

        # Disabling the intermediary ends the tokens it holds for anyone.
        swapped = exchange(service_token("relay-worker"))
        assert at_owner(swapped, True)["ok"]
        disable("mesh-api")
        assert not at_owner(swapped, True)["ok"]
        print(label + "revocation stops new exchanges but an exchanged token lasts until expiry; sign-out and "
              "disabling the intermediary end it at once.", flush=True)


@contextmanager
def client_keys(names, realms):
    """A new key for each service in each Space. Yields key files and public halves."""
    make = str(Path(os.environ["IDENTITY_CI_SIGNED_CLIENT"], "client-key").resolve(strict=True))
    with tempfile.TemporaryDirectory() as folder:
        files = {realm: {name: f"{folder}/{realm}-{name}.key" for name in (*names, "unregistered")} for realm in realms}
        yield files, {realm: {name: json.loads(subprocess.run([make, "new", "--out", file], check=True, capture_output=True, timeout=20).stdout)
                              for name, file in found.items()} for realm, found in files.items()}


def refuse_own_token(request, base, realm, name, file, cert):
    """A receiving service signs in correctly, but may not get a token of its own."""
    issuer, now = base + "/realms/" + realm, int(time.time())
    with test_service(["node", str(ROOT / "integrations/oidc/consumer-fixture/signed-client.mjs")], {}, cert) as helper:
        helper.ask({"do": "load", "name": name, "file": file})
        proof = helper.ask({"do": "sign", "name": name, "claims": {
            "iss": name, "sub": name, "aud": issuer, "jti": secrets.token_urlsafe(24), "iat": now, "exp": now + 60}})["jwt"]
    answer = json.loads(request("/realms/" + realm + "/protocol/openid-connect/token", expected=(400, 401), data={
        "grant_type": "client_credentials", "client_assertion": proof,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}))
    assert answer["error"] == "unauthorized_client" and "access_token" not in answer, answer


def spaces(name):
    return f"identity-access-{name}-ci", f"identity-access-{name}other-ci"


def qualify_access_tokens(*args):
    for verifier in verifiers():
        if verifier[0] != "mesh":
            qualify_verifier(verifier, None, *args)
            continue
        # Mesh, and Wardveil behind it, have their own keys and no shared secret.
        with client_keys(("mesh-api", "wardveil-api"), spaces("mesh")) as made:
            qualify_verifier(verifier, made, *args)


def qualify_verifier(verifier, made, request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    name, command, words = verifier
    label = f"Access tokens ({name}): "
    # Notify is tested with its own approved name and permission. The others share Mesh's.
    service, wanted = ("notify", "notify.inbox.read") if name == "notify" else ("mesh", SCOPE)
    api, unregistered = service + "-api", service + ".status.write"
    realms = spaces(name)
    files, public = made or ({}, {})
    callers = {"mesh-desktop": "person", "relay-worker": "service", "disabled-worker": "service",
               "expiring-worker": "service", "lasting-worker": "service", "untyped-worker": "service"}
    unlisted = "unlisted-worker"
    keys = {realm: {name: secrets.token_urlsafe(48) for name in (*callers, unlisted, api, "relay-api", "wardveil-api")} for realm in realms}
    password = {realm: secrets.token_urlsafe(48) for realm in realms}

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def client_path(realm, name):
        found = json.loads(admin(realm, "/clients?" + urllib.parse.urlencode({"clientId": name})))
        assert len(found) == 1 and found[0]["clientId"] == name
        return "/clients/" + urllib.parse.quote(found[0]["id"], safe="")

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    for realm in realms:
        request("/admin/realms", token=fresh_admin(), expected=201, payload={
            "realm": realm, "enabled": True, "registrationAllowed": False,
            "users": [{"username": USER, "enabled": True, "email": "access@example.invalid", "emailVerified": True,
                       "firstName": "Access", "lastName": "Fixture",
                       "credentials": [{"type": "password", "value": password[realm], "temporary": False}]}]})
        # Remove the caller's host name and network address from service tokens.
        shared = [s for s in json.loads(admin(realm, "/client-scopes")) if s["name"] == "service_account"]
        assert len(shared) == 1
        removed = set()
        for mapper in shared[0]["protocolMappers"]:
            if mapper["config"].get("claim.name") in CALLER_NETWORK_CLAIMS:
                admin(realm, f"/client-scopes/{shared[0]['id']}/protocol-mappers/models/{mapper['id']}",
                      method="DELETE", expected=204)
                removed.add(mapper["config"]["claim.name"])
        assert removed == CALLER_NETWORK_CLAIMS
        keyed = public.get(realm, {})
        apis = [build_api(service, [OWNER_SCOPE], keyed.get(api)), build_api("relay"), build_api("wardveil", public_keys=keyed.get("wardveil-api"))]
        clients = [build_person_client("mesh-desktop", "native", CALLBACK, [wanted, OTHER_SCOPE])]
        clients += [build_service_client(name, [wanted, OTHER_SCOPE]) for name in (*callers, unlisted) if name != "mesh-desktop"]
        by_name = {c["clientId"]: c for c in clients}
        # Three deliberately wrong registrations that the service itself must refuse.
        by_name["expiring-worker"]["attributes"]["access.token.lifespan"] = "2"
        by_name["lasting-worker"]["attributes"]["access.token.lifespan"] = "3600"
        by_name["untyped-worker"]["attributes"]["access.token.header.type.rfc9068"] = "false"
        # An audience mapper names its service, so services come first. A service
        # that forwards calls needs the owner's scope, so it comes last.
        for record in apis[1:]:
            admin(realm, "/clients", expected=201, payload={**record, "enabled": True, "secret": keys[realm][record["clientId"]]})
        admin(realm, "/client-scopes", expected=201, payload=build_scope(OWNER_SCOPE))
        admin(realm, "/clients", expected=201, payload={**apis[0], "enabled": True, "secret": keys[realm][api]})
        for scope in (wanted, OTHER_SCOPE):
            admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
        for record in clients:
            secret = {} if record["publicClient"] else {"secret": keys[realm][record["clientId"]]}
            admin(realm, "/clients", expected=201, payload={**record, "enabled": True, **secret})

    def service_token(name, scope=wanted, realm=realms[0], expected=200):
        result = json.loads(request(endpoint(realm, "token"), expected=expected, data={
            "grant_type": "client_credentials", "client_id": name, "client_secret": keys[realm][name], "scope": scope}))
        assert "refresh_token" not in result and "id_token" not in result
        return result.get("access_token")

    def person_tokens(scope="openid " + wanted, realm=realms[0]):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        query = {"client_id": "mesh-desktop", "response_type": "code", "scope": scope, "redirect_uri": CALLBACK,
                 "state": state, "nonce": nonce, "code_challenge": challenge(verifier), "code_challenge_method": "S256"}
        form = LoginForm()
        form.feed(request(endpoint(realm, "auth") + "?" + urllib.parse.urlencode(query), client=agent, accept="text/html").decode())
        assert form.action
        action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
        assert action.scheme + "://" + action.netloc == base
        _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html", expected=302,
                             data={"username": USER, "password": password[realm]}, with_headers=True)
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == CALLBACK
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [state] and len(args.get("code", [])) == 1
        return json.loads(request(endpoint(realm, "token"), data={
            "grant_type": "authorization_code", "client_id": "mesh-desktop", "redirect_uri": CALLBACK,
            "code": args["code"][0], "code_verifier": verifier}))

    def revoke(token, client="relay-worker"):
        secret = {} if client == "mesh-desktop" else {"client_secret": keys[realms[0]][client]}
        request(endpoint(realms[0], "revoke"), data={"client_id": client, **secret, "token": token, "token_type_hint": "access_token"})

    def exchange(token, client=api, expected=200, **changes):
        """Swap a caller's token at the engine, as the named service."""
        kind = "urn:ietf:params:oauth:token-type:access_token"
        result = json.loads(request(endpoint(realms[0], "token"), expected=expected, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "client_id": client,
            "client_secret": keys[realms[0]][client], "subject_token": token, "subject_token_type": kind,
            "requested_token_type": kind, "audience": "wardveil-api", "scope": OWNER_SCOPE, **changes}))
        if expected != 200:
            assert "access_token" not in result and result.get("error"), "An exchange was not refused clearly"
            return None
        assert "refresh_token" not in result and "id_token" not in result
        return result["access_token"]

    def disable(name):
        path = client_path(realms[0], name)
        admin(realms[0], path, payload={**json.loads(admin(realms[0], path)), "enabled": False}, method="PUT", expected=204)

    def sign_out(refresh_token):
        """The person signs out of this app."""
        request(endpoint(realms[0], "logout"), data={"client_id": "mesh-desktop", "refresh_token": refresh_token}, expected=204)

    def log_out(subject):
        """An administrator signs the person out everywhere."""
        admin(realms[0], "/users/" + urllib.parse.quote(subject, safe="") + "/logout", data={}, expected=204)

    def refused(result, code, reason):
        got = {key: result.get(key) for key in ("ok", "code", "reason")}
        assert got == {"ok": False, "code": code, "reason": words.get(reason, reason)}, (reason, got)

    realm = realms[0]
    issuer = base + "/realms/" + realm
    own, wrong = {"secret": keys[realm][api]}, {"secret": secrets.token_urlsafe(48)}
    if made:
        own, wrong = {"key": files[realm][api]}, {"key": files[realm]["unregistered"]}
    config = {"issuer": issuer, "audience": api, **own, "callers": callers,
              "keyCacheSeconds": KEY_CACHE_SECONDS, "keyCooldownSeconds": KEY_COOLDOWN_SECONDS}
    with test_service(command, config, cert, wanted) as check:
        expiring, expiring_since = service_token("expiring-worker"), time.monotonic()
        person = person_tokens()
        worker = service_token("relay-worker")
        for token, caller, client in ((person["access_token"], "person", "mesh-desktop"), (worker, "service", "relay-worker")):
            claims = payload(token)
            assert set(claims) <= ALLOWED_CLAIMS, sorted(set(claims) - ALLOWED_CLAIMS)
            assert claims["aud"] == api and claims["exp"] - claims["iat"] == 300
            for online in (False, True):
                result = check(token, online=online)
                assert result["ok"], result.get("reason")
                principal = result["principal"]
                assert (principal["issuer"], principal["callerType"], principal["clientId"]) == (issuer, caller, client)
                assert principal["subject"] == claims["sub"] and wanted in principal["scopes"]
        assert payload(worker)["sub"] != payload(person["access_token"])["sub"]

        refused(check(person["id_token"]), "invalid_token", "type")
        refused(check(person["refresh_token"]), "invalid_token", "algorithm")
        refused(check(service_token("untyped-worker")), "invalid_token", "type")
        refused(check(person_tokens("openid")["access_token"]), "invalid_token", "audience")
        refused(check(service_token("relay-worker", OTHER_SCOPE)), "invalid_token", "audience")
        refused(check(service_token("relay-worker", wanted + " " + OTHER_SCOPE)), "invalid_token", "several audiences")
        refused(check(worker, unregistered), "insufficient_scope", "scope")
        refused(check(service_token("lasting-worker")), "invalid_token", "lifetime")
        refused(check(service_token(unlisted)), "invalid_token", "unregistered_client")
        for foreign in (service_token("relay-worker", realm=realms[1]), person_tokens(realm=realms[1])["access_token"]):
            # Another Space has its own issuer and its own keys. Either one is enough to refuse.
            refused(check(foreign), "invalid_token", "foreign")
        assert service_token("relay-worker", unregistered, expected=400) is None
        if made:
            refuse_own_token(request, base, realm, api, files[realm][api], cert)
        else:
            request(endpoint(realm, "token"), expected=401, data={"grant_type": "client_credentials", "client_id": api,
                                                                "client_secret": keys[realm][api]})
        # A service cannot learn about a token that was meant for another service.
        blind = json.loads(request(endpoint(realm, "token/introspect"), data={
            "client_id": "relay-api", "client_secret": keys[realm]["relay-api"], "token": worker}))
        assert blind == {"active": False}
        print(label + "person and service callers, one audience, exact scope, and ID, refresh, untyped, foreign-Space, "
              "long-lived and unregistered refusals passed.", flush=True)

        def only_online(token):
            assert check(token)["ok"], "Offline validation cannot see this change yet"
            refused(check(token, online=True), "invalid_token", "inactive")

        revoked = service_token("relay-worker")
        revoke(revoked)
        only_online(revoked)
        assert check(worker, online=True)["ok"], "Revoking one token must not affect another"

        disabled = service_token("disabled-worker")
        disable("disabled-worker")
        only_online(disabled)
        assert service_token("disabled-worker", expected=401) is None

        subject = payload(person["access_token"])["sub"]
        log_out(subject)
        only_online(person["access_token"])

        # An ordinary client update must not bring the network claims back.
        path = client_path(realm, "relay-worker")
        admin(realm, path, payload=json.loads(admin(realm, path)), method="PUT", expected=204)
        assert not CALLER_NETWORK_CLAIMS & set(payload(service_token("relay-worker")))

        time.sleep(max(0, 2 + TOLERANCE_SECONDS + 2 - (time.monotonic() - expiring_since)))
        refused(check(expiring), "invalid_token", "expired")
        print(label + "revocation, disabled client and logout are refused online at once, and offline only at expiry.", flush=True)

        # Rotate the signing key: old and new tokens overlap, then the old key is withdrawn.
        def key_ids():
            return {k["kid"] for k in json.loads(request(endpoint(realm, "certs")))["keys"] if k.get("use") == "sig"}

        old_ids, old_token = key_ids(), service_token("relay-worker")
        realm_id = json.loads(admin(realm))["id"]
        providers = [p for p in json.loads(admin(realm, "/components?type=org.keycloak.keys.KeyProvider"))
                     if p["providerId"] == "rsa-generated"]
        assert len(old_ids) == len(providers) == 1
        admin(realm, "/components", expected=201, payload={
            "name": "rotated-signing-ci", "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": realm_id, "config": {"priority": ["200"], "enabled": ["true"], "active": ["true"],
                                             "algorithm": ["RS256"], "keySize": ["2048"]}})
        time.sleep(KEY_COOLDOWN_SECONDS + 1)
        new_token = service_token("relay-worker")
        header = json.loads(base64.urlsafe_b64decode(new_token.split(".")[0] + "=="))
        assert header["kid"] in key_ids() - old_ids and header["typ"] == "at+jwt"
        assert check(new_token)["ok"] and check(old_token)["ok"]
        old = providers[0]
        old["config"].update(enabled=["false"], active=["false"])
        admin(realm, "/components/" + urllib.parse.quote(old["id"], safe=""), payload=old, method="PUT", expected=204)
        assert not old_ids & key_ids()
        time.sleep(KEY_CACHE_SECONDS + 1)
        refused(check(old_token), "invalid_token", "withdrawn key")
        assert check(new_token)["ok"]
        print(label + "signing-key rotation with overlap, then withdrawal of the old key, passed.", flush=True)

    # Without a working credential, the service must report an outage, not accept the token.
    with test_service(command, {**config, **wrong}, cert, wanted) as check:
        token = service_token("relay-worker")
        assert check(token)["ok"]
        refused(check(token, online=True), "temporarily_unavailable", "introspection")
        print(label + "failed introspection refuses the call.", flush=True)

    if name == "mesh":
        qualify_request_limit(label, command, config, cert, person_tokens, service_token, revoke)
        qualify_owner_read(label, command, config, cert, person_tokens, service_token, revoke, realms[1])
        qualify_forwarded_read(label, command, config, cert, person_tokens, service_token, revoke, sign_out, files[realm]["wardveil-api"])
        qualify_wardveil_decision(label, command, config, cert, person_tokens, service_token, sign_out, files[realm]["wardveil-api"])
    elif name == "reference":
        # Mesh is an intermediary, not an owner, so its verifier does not accept them. Notify does not either.
        qualify_exchange(label, command, config, cert, person_tokens, service_token, exchange, revoke, sign_out, log_out, disable,
                         keys[realm]["wardveil-api"], realms[1])
