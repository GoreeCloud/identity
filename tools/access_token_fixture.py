"""Disposable access-token profile qualification; never provisions live services."""
import base64
from contextlib import contextmanager
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import (CALLER_NETWORK_CLAIMS, build_api, build_person_client, build_scope,
                            build_service_client)

SCOPE, OTHER_SCOPE = "mesh.status.read", "relay.status.read"
CALLBACK = "http://127.0.0.1:18772/callback"
USER = "access-user"
KEY_CACHE_SECONDS, KEY_COOLDOWN_SECONDS, TOLERANCE_SECONDS = 4, 1, 5
# Each verifier names its refusals in its own words. The fixture checks the meaning.
NODE = {"type": "ERR_JWT_CLAIM_VALIDATION_FAILED:typ", "algorithm": "ERR_JOSE_ALG_NOT_ALLOWED",
        "audience": "ERR_JWT_CLAIM_VALIDATION_FAILED:aud", "several audiences": "multiple_audiences",
        "foreign": "ERR_JWKS_NO_MATCHING_KEY", "withdrawn key": "ERR_JWKS_NO_MATCHING_KEY", "expired": "ERR_JWT_EXPIRED:exp"}
MESH = {"type": "type", "algorithm": "format", "audience": "audience", "several audiences": "audience",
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
    return found


@contextmanager
def test_service(command, config, cert):
    """Run one verifier as its own process; tokens go only through stdin."""
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))
    env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
    env.pop("NODE_OPTIONS", None)
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, env=env)

    def ask(value):
        process.stdin.write(json.dumps(value) + "\n")
        process.stdin.flush()
        assert select.select([process.stdout], [], [], 20)[0], "Test service timeout"
        line = process.stdout.readline()
        assert line, "Test service stopped"
        return json.loads(line)

    try:
        assert ask({**config, "caFile": str(cert)}) == {"ready": True}
        yield lambda token, scope=SCOPE, online=False: ask({"token": token, "scope": scope, "online": online})
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def qualify_access_tokens(*args):
    for verifier in verifiers():
        qualify_verifier(verifier, *args)


def qualify_verifier(verifier, request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    name, command, words = verifier
    label = f"Access tokens ({name}): "
    realms = (f"identity-access-{name}-ci", f"identity-access-{name}other-ci")
    callers = {"mesh-desktop": "person", "relay-worker": "service", "disabled-worker": "service",
               "expiring-worker": "service", "lasting-worker": "service", "untyped-worker": "service"}
    unlisted = "unlisted-worker"
    keys = {realm: {name: secrets.token_urlsafe(48) for name in (*callers, unlisted, "mesh-api", "relay-api")} for realm in realms}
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
        apis = [build_api("mesh"), build_api("relay")]
        clients = [build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE, OTHER_SCOPE])]
        clients += [build_service_client(name, [SCOPE, OTHER_SCOPE]) for name in (*callers, unlisted) if name != "mesh-desktop"]
        by_name = {c["clientId"]: c for c in clients}
        # Three deliberately wrong registrations that the service itself must refuse.
        by_name["expiring-worker"]["attributes"]["access.token.lifespan"] = "2"
        by_name["lasting-worker"]["attributes"]["access.token.lifespan"] = "3600"
        by_name["untyped-worker"]["attributes"]["access.token.header.type.rfc9068"] = "false"
        for record in apis:
            admin(realm, "/clients", expected=201, payload={**record, "enabled": True, "secret": keys[realm][record["clientId"]]})
        for scope in (SCOPE, OTHER_SCOPE):
            admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
        for record in clients:
            secret = {} if record["publicClient"] else {"secret": keys[realm][record["clientId"]]}
            admin(realm, "/clients", expected=201, payload={**record, "enabled": True, **secret})

    def service_token(name, scope=SCOPE, realm=realms[0], expected=200):
        result = json.loads(request(endpoint(realm, "token"), expected=expected, data={
            "grant_type": "client_credentials", "client_id": name, "client_secret": keys[realm][name], "scope": scope}))
        assert "refresh_token" not in result and "id_token" not in result
        return result.get("access_token")

    def person_tokens(scope="openid " + SCOPE, realm=realms[0]):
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

    def refused(result, code, reason):
        got = {key: result.get(key) for key in ("ok", "code", "reason")}
        assert got == {"ok": False, "code": code, "reason": words.get(reason, reason)}, (reason, got)

    realm = realms[0]
    issuer = base + "/realms/" + realm
    config = {"issuer": issuer, "audience": "mesh-api", "secret": keys[realm]["mesh-api"], "callers": callers,
              "keyCacheSeconds": KEY_CACHE_SECONDS, "keyCooldownSeconds": KEY_COOLDOWN_SECONDS}
    with test_service(command, config, cert) as check:
        expiring, expiring_since = service_token("expiring-worker"), time.monotonic()
        person = person_tokens()
        worker = service_token("relay-worker")
        for token, caller, client in ((person["access_token"], "person", "mesh-desktop"), (worker, "service", "relay-worker")):
            claims = payload(token)
            assert set(claims) <= ALLOWED_CLAIMS, sorted(set(claims) - ALLOWED_CLAIMS)
            assert claims["aud"] == "mesh-api" and claims["exp"] - claims["iat"] == 300
            for online in (False, True):
                result = check(token, online=online)
                assert result["ok"], result.get("reason")
                principal = result["principal"]
                assert (principal["issuer"], principal["callerType"], principal["clientId"]) == (issuer, caller, client)
                assert principal["subject"] == claims["sub"] and SCOPE in principal["scopes"]
        assert payload(worker)["sub"] != payload(person["access_token"])["sub"]

        refused(check(person["id_token"]), "invalid_token", "type")
        refused(check(person["refresh_token"]), "invalid_token", "algorithm")
        refused(check(service_token("untyped-worker")), "invalid_token", "type")
        refused(check(person_tokens("openid")["access_token"]), "invalid_token", "audience")
        refused(check(service_token("relay-worker", OTHER_SCOPE)), "invalid_token", "audience")
        refused(check(service_token("relay-worker", SCOPE + " " + OTHER_SCOPE)), "invalid_token", "several audiences")
        refused(check(worker, "mesh.status.write"), "insufficient_scope", "scope")
        refused(check(service_token("lasting-worker")), "invalid_token", "lifetime")
        refused(check(service_token(unlisted)), "invalid_token", "unregistered_client")
        for foreign in (service_token("relay-worker", realm=realms[1]), person_tokens(realm=realms[1])["access_token"]):
            # Another Space has its own issuer and its own keys. Either one is enough to refuse.
            refused(check(foreign), "invalid_token", "foreign")
        assert service_token("relay-worker", "mesh.status.write", expected=400) is None
        request(endpoint(realm, "token"), expected=401, data={"grant_type": "client_credentials", "client_id": "mesh-api",
                                                            "client_secret": keys[realm]["mesh-api"]})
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
        request(endpoint(realm, "revoke"), data={"client_id": "relay-worker", "client_secret": keys[realm]["relay-worker"],
                                               "token": revoked, "token_type_hint": "access_token"})
        only_online(revoked)
        assert check(worker, online=True)["ok"], "Revoking one token must not affect another"

        disabled = service_token("disabled-worker")
        path = client_path(realm, "disabled-worker")
        admin(realm, path, payload={**json.loads(admin(realm, path)), "enabled": False}, method="PUT", expected=204)
        only_online(disabled)
        assert service_token("disabled-worker", expected=401) is None

        subject = payload(person["access_token"])["sub"]
        admin(realm, "/users/" + urllib.parse.quote(subject, safe="") + "/logout", data={}, expected=204)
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
    with test_service(command, {**config, "secret": secrets.token_urlsafe(48)}, cert) as check:
        token = service_token("relay-worker")
        assert check(token)["ok"]
        refused(check(token, online=True), "temporarily_unavailable", "introspection")
        print(label + "failed introspection refuses the call.", flush=True)
