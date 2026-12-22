"""Disposable check that a service can sign in with a key instead of a shared secret.

Synthetic keys and clients only. Never provisions a live realm, client or service.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import build_api, build_scope, build_service_client
from access_token_fixture import payload, test_service

SCOPE, OWNER_SCOPE = "mesh.status.read", "wardveil.status.read"
MAIN, OTHER = "identity-signed-main-ci", "identity-signed-other-ci"
ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
LABEL = "Signed client login: "


def qualify_signed_clients(request, base, fresh_admin, cert):
    folder = os.environ.get("IDENTITY_CI_SIGNED_CLIENT")
    if not folder:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the signed-client commands"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return
    make_key, check = (str(Path(folder, name).resolve(strict=True)) for name in ("client-key", "check-signed-client"))
    helper = ["node", str(ROOT / "integrations/oidc/consumer-fixture/signed-client.mjs")]

    def admin(path, realm=MAIN, **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def issuer(realm=MAIN):
        return base + "/realms/" + realm

    def endpoint(name, realm=MAIN):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    def stored(client_id):
        found = json.loads(admin("/clients?" + urllib.parse.urlencode({"clientId": client_id})))
        assert len(found) == 1 and found[0]["clientId"] == client_id
        return found[0]

    def change(record):
        """Apply a changed registration, as an administrator would."""
        now = stored(record["clientId"])
        admin("/clients/" + now["id"], method="PUT", expected=204, payload={
            **now, "attributes": {**now["attributes"], **record["attributes"]}})

    with tempfile.TemporaryDirectory() as work, test_service(helper, {}, cert) as service:
        def ask(action, **values):
            return service.ask({"do": action, **values})

        def tool(*args):
            return json.loads(subprocess.run([make_key, *args], check=True, capture_output=True, text=True, timeout=20).stdout)

        old, new = work + "/mesh-old.key", work + "/mesh-new.key"
        mesh_old, mesh_new = tool("new", "--out", old), tool("new", "--out", new)
        worker, stranger = ({"keys": [ask("key", name=name)["public"]]} for name in ("worker", "stranger"))
        ask("key", name="rsa", alg="RS256")
        shared = secrets.token_urlsafe(48)
        for realm in (MAIN, OTHER):
            request("/admin/realms", token=fresh_admin(), expected=201, payload={"realm": realm, "enabled": True, "registrationAllowed": False})
            admin("/clients", realm, expected=201, payload={**build_api("wardveil"), "enabled": True, "secret": secrets.token_urlsafe(48)})
            admin("/client-scopes", realm, expected=201, payload=build_scope(OWNER_SCOPE))
            admin("/clients", realm, expected=201, payload={**build_api("mesh", [OWNER_SCOPE], mesh_old), "enabled": True})
            admin("/client-scopes", realm, expected=201, payload=build_scope(SCOPE))
            # A leftover secret must be useless once a client signs in with a key.
            admin("/clients", realm, expected=201, payload={
                **build_service_client("relay-worker", [SCOPE], worker), "enabled": True, "secret": shared})
        admin("/clients", expected=201, payload={**build_service_client("other-worker", [SCOPE], stranger), "enabled": True})

        def claims(**changes):
            now = int(time.time())
            full = {"iss": "relay-worker", "sub": "relay-worker", "aud": issuer(), "jti": secrets.token_urlsafe(24),
                    "iat": now, "exp": now + 60, **changes}
            return {name: value for name, value in full.items() if value is not None}

        def signed(name="worker", header=None, **changes):
            return ask("sign", name=name, claims=claims(**changes), header=header or {})["jwt"]

        def login(assertion=None, realm=MAIN, **form):
            if assertion is not None:
                form = {"client_assertion_type": ASSERTION, "client_assertion": assertion, **form}
            return json.loads(request(endpoint("token", realm), expected=(200, 400, 401),
                                      data={"grant_type": "client_credentials", "scope": SCOPE, **form}))

        def refused(why, answer):
            assert "access_token" not in answer and answer["error"] == "invalid_client", answer
            assert why in answer.get("error_description", ""), (why, answer)

        now = int(time.time())
        first = signed()
        got = payload(login(first)["access_token"])
        assert got["aud"] == "mesh-api" and got["client_id"] == got["azp"] == "relay-worker" and "auth_time" not in got
        assert got["exp"] - got["iat"] <= 300 and SCOPE in got["scope"].split() and got["iss"] == issuer()
        library = payload(ask("grant", name="worker", issuer=issuer(), clientId="relay-worker", scope=SCOPE)["token"])
        assert library["sub"] == got["sub"] and library["jti"] != got["jti"]
        assert login(signed(), client_id="relay-worker")["access_token"]
        print(LABEL + "a service gets a token with its key, and a maintained library does the same.", flush=True)

        for why, answer in (
                ("Token reuse detected", login(first)),
                ("Token is not active", login(signed(iat=now - 50, exp=now - 20))),
                ("Token was issued too far in the past to be used now", login(signed(iat=now - 120, exp=now + 3600))),
                ("Token expiration is too far in the future and iat claim not present in token", login(signed(iat=None, exp=now + 3600))),
                ("Token was issued in the future", login(signed(iat=now + 120, exp=now + 180))),
                ("Token exp claim is required", login(signed(exp=None))),
                ("Token jti claim is required", login(signed(jti=None))),
                ("Invalid token audience", login(signed(aud=issuer(OTHER)))),
                ("Invalid token audience", login(signed(aud="https://mesh.example.invalid"))),
                ("Multiple audiences not allowed", login(signed(aud=[issuer(), issuer(OTHER)]))),
                ("Invalid token audience", login(signed(aud=None))),
                ("Invalid token audience", login(signed(), realm=OTHER)),
                ("Unable to load public key", login(signed("stranger"))),
                ("Signature on JWT token failed validation", login(signed("stranger", {"kid": worker["keys"][0]["kid"]}))),
                ("Invalid signature algorithm", login(signed("rsa", {"alg": "RS256"}))),
                ("Invalid signature algorithm", login(signed("rsa", {"alg": "RS256", "kid": worker["keys"][0]["kid"]}))),
                ("Invalid signature algorithm", login(ask("confuse", name="worker", claims=claims())["jwt"])),
                ("Invalid signature algorithm", login(ask("unsigned", claims=claims())["jwt"])),
                ("Invalid client or Invalid client credentials", login(signed(iss="other-worker"))),
                ("Invalid client or Invalid client credentials", login(signed(sub="other-worker"))),
                ("Unable to load public key", login(signed(iss="other-worker", sub="other-worker"))),
                ("client_id parameter does not match authenticated client", login(signed(), client_id="other-worker")),
                ("Invalid client or Invalid client credentials", login(signed(iss="nobody", sub="nobody"))),
                ("Invalid client or Invalid client credentials", login(signed(), client_assertion_type="urn:example:other")),
                ("Parameter client_assertion_type is missing", login(client_id="relay-worker", client_secret=shared)),
                ("Parameter client_assertion_type is missing", login(client_id="relay-worker"))):
            refused(why, answer)
        disabled = stored("relay-worker")
        admin("/clients/" + disabled["id"], method="PUT", expected=204, payload={**disabled, "enabled": False})
        refused("", login(signed()))
        admin("/clients/" + disabled["id"], method="PUT", expected=204, payload=disabled)
        assert login(signed())["access_token"]
        print(LABEL + "a reused, expired, old, undated, misdirected, unsigned, wrongly signed or mismatched proof is refused, "
              "and so are another client's key, a shared secret and a disabled client.", flush=True)

        def receiver(key):
            return test_service([check], {"issuer": issuer(), "audience": "mesh-api", "key": key,
                                          "callers": {"relay-worker": "service"}}, cert)

        def asks(mesh, token, **more):
            return mesh.ask({"token": token, "scope": SCOPE, **more})

        lost = {"ok": False, "code": "temporarily_unavailable", "reason": "introspection"}
        token = login(signed())["access_token"]
        with receiver(old) as mesh:
            good = asks(mesh, token)
            assert good == {"ok": True, "subject": payload(token)["sub"], "client": "relay-worker", "type": "service"}, good
            swapped = asks(mesh, token, forwards=OWNER_SCOPE)
            assert swapped["ok"], swapped
            onward = payload(swapped["token"])
            assert onward["aud"] == "wardveil-api" and onward["azp"] == "mesh-api" and onward["sub"] == payload(token)["sub"]
            # The caller revokes its own token, also with a signed proof.
            request(endpoint("revoke"), data={"client_assertion_type": ASSERTION, "client_assertion": signed(),
                                              "token": token, "token_type_hint": "access_token"})
            assert asks(mesh, token) == {"ok": False, "code": "invalid_token", "reason": "inactive"}
            print(LABEL + "a receiving service checks, exchanges and refuses tokens with its key.", flush=True)

            # Replace the key: add the new one, move the service over, then remove the old one.
            token = login(signed())["access_token"]
            with receiver(new) as moved:
                assert asks(moved, token) == lost
                change(build_api("mesh", [OWNER_SCOPE], tool("public", "--key", old, "--next", new)))
                assert asks(mesh, token)["ok"] and asks(moved, token)["ok"]
                change(build_api("mesh", [OWNER_SCOPE], mesh_new))
                assert asks(mesh, token) == lost and asks(moved, token)["ok"]
                assert asks(mesh, token, forwards=OWNER_SCOPE)["reason"] == "exchange"
        print(LABEL + "a key is replaced without a gap, and the removed key stops working at once.", flush=True)
