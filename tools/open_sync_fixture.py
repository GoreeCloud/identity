"""Disposable check that Open Sync admits only live sign-ins from approved devices.

Real engine tokens for synthetic people drive Open Sync's own gateway and
Identity adapter. Never provisions a live realm, client, person or service.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import build_api, build_person_client, build_scope, build_service_client
from access_token_fixture import payload, test_service
from open_sync_consent import CONSENT, ORIGIN, PURPOSE, PrivacyCenter
from open_sync_program import check_program

READ, WRITE, OTHER_SERVICE = "opensync.state.read", "opensync.state.write", "mesh.status.read"
BOTH = f"openid {READ} {WRITE}"
MANAGE = "opensync.devices.manage"
CALLBACK = "http://127.0.0.1:18773/callback"
MAIN, OTHER = "identity-sync-main-ci", "identity-sync-other-ci"
INSTANCE = "fixture-home"
KEY_COOLDOWN_SECONDS = 30  # Fixed in Open Sync, like the profile's own limit.
LABEL = "Open Sync sign-in: "


def qualify_open_sync(request, new_opener, LoginForm, challenge, base, fresh_admin, cert, key):
    command, tools = os.environ.get("IDENTITY_CI_OPEN_SYNC"), os.environ.get("IDENTITY_CI_SIGNED_CLIENT")
    if not command or not tools:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the Open Sync test service"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return
    assert os.access(command, os.X_OK), "Open Sync test service was not built"
    checkout, programs = (os.environ.get("IDENTITY_CI_OPEN_SYNC_" + name) for name in ("CHECKOUT", "PROGRAMS"))
    if not checkout or not programs:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the Open Sync program"
    client_key = str(Path(tools, "client-key").resolve(strict=True))

    # The same two usernames exist in both Spaces, as different people.
    people = {realm: {name: secrets.token_urlsafe(48) for name in ("alex", "blair")} for realm in (MAIN, OTHER)}
    worker_secret = secrets.token_urlsafe(48)

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    with tempfile.TemporaryDirectory() as folder:
        def make_key(name):
            """The private half stays in the file. Only the public half is returned."""
            made = subprocess.run([client_key, "new", "--out", f"{folder}/{name}.key"],
                                  check=True, capture_output=True, text=True, timeout=20)
            return json.loads(made.stdout)

        public = make_key("opensync")
        make_key("unregistered")
        for realm in (MAIN, OTHER):
            request("/admin/realms", token=fresh_admin(), expected=201, payload={
                "realm": realm, "enabled": True, "registrationAllowed": False,
                "users": [{"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
                           "firstName": "Sync", "lastName": "Fixture",
                           "credentials": [{"type": "password", "value": password, "temporary": False}]}
                          for name, password in people[realm].items()]})
            scopes = [READ, WRITE, OTHER_SERVICE, MANAGE, CONSENT]
            admin(realm, "/clients", expected=201, payload={**build_api("mesh"), "enabled": True, "secret": secrets.token_urlsafe(48)})
            for scope in scopes:
                admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
            # Open Sync may ask GoreeShield one question for the person it serves.
            admin(realm, "/clients", expected=201,
                  payload={**build_api("opensync", [CONSENT], public_keys=public), "enabled": True})
            admin(realm, "/clients", expected=201,
                  payload={**build_person_client("sync-app", "native", CALLBACK, [READ, WRITE, OTHER_SERVICE]), "enabled": True})
            # Operators use an app of their own, so an everyday sign-in never carries this permission.
            admin(realm, "/clients", expected=201,
                  payload={**build_person_client("sync-admin", "native", CALLBACK, [MANAGE]), "enabled": True})
            admin(realm, "/clients", expected=201, payload={**build_service_client("sync-worker", [READ, WRITE, OTHER_SERVICE]), "enabled": True,
                                                           "secret": worker_secret})

        def sign_in(name, scope=BOTH, realm=MAIN, client="sync-app"):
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

        def browse(address, name):
            """A new browser: Identity's own page, the password, and where it sends the person."""
            agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

            def visit(address, **more):
                target = urllib.parse.urlsplit(urllib.parse.urljoin(base, address))
                assert target.scheme + "://" + target.netloc == base
                return request(target.path + "?" + target.query, client=agent, accept="text/html", with_headers=True, **more)

            form = LoginForm()
            form.feed(visit(address)[0].decode())
            assert form.action
            return visit(form.action, data={"username": name, "password": people[MAIN][name]}, expected=302)[1]["Location"]

        def sessions(name, client):
            found = json.loads(admin(MAIN, user_path(name) + "/sessions"))
            return sum(client in s.get("clients", {}).values() for s in found)

        def token(*args, **kwargs):
            return sign_in(*args, **kwargs)["access_token"]

        def user_path(name):
            found = json.loads(admin(MAIN, "/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
            assert len(found) == 1 and found[0]["username"] == name
            return "/users/" + urllib.parse.quote(found[0]["id"], safe="")

        # Each device has its own secret. Open Sync is given only its digest.
        devices = {(person, device): secrets.token_hex(32)
                   for person, device in (("alex", "phone"), ("alex", "laptop"), ("alex", "spare"), ("blair", "phone"))}
        subjects = {name: user_path(name).rsplit("/", 1)[1] for name in ("alex", "blair")}

        def enrollments(*left_out):
            """The document that Open Sync's recovery ledger writes."""
            return json.dumps({"version": 1, "instance": INSTANCE, "epoch": 1, "devices": sorted(
                [person, device, subjects[person], hashlib.sha256(bytes.fromhex(secret)).hexdigest()]
                for (person, device), secret in devices.items() if (person, device) not in left_out)})

        config = {"issuer": base + "/realms/" + MAIN, "audience": "opensync-api", "readScope": READ, "writeScope": WRITE,
                  "client": "sync-app", "key": folder + "/opensync.key", "instance": INSTANCE, "enrollments": enrollments(),
                  # The spare laptop is approved but has been granted nothing.
                  "granted": [{"account": person, "device": device} for person, device in devices if device != "spare"],
                  "consent": {"address": ORIGIN, "audience": "shield-api", "scope": CONSENT, "purpose": PURPOSE, "caFile": str(cert)}}
        center = PrivacyCenter(request, new_opener, LoginForm, base, MAIN, admin, people[MAIN], cert, key, folder, make_key)

        with center, test_service([command], config, cert) as service:
            def ask(what, bearer, person="alex", device="phone", secret=None, **more):
                return service.ask({"do": what, "token": bearer, "device": device,
                                    "secret": secret or devices[person, device], **more})

            def sees(bearer, *changes, **who):
                result = ask("read", bearer, **who)
                assert result == {"ok": True, "changes": list(changes)}, result

            def refused(bearer, kind, reason, *only, **who):
                for what in only or ("read", "write"):
                    result = ask(what, bearer, id="must-not-appear", **who)
                    reasons = reason if isinstance(reason, tuple) else (reason,)
                    assert (result["ok"], result.get("refused")) == (False, kind) and result.get("reason") in reasons, (what, result)

            session = sign_in("alex")
            alex, blair = session["access_token"], token("blair")
            for bearer in (alex, blair):
                claims = payload(bearer)
                assert claims["aud"] == "opensync-api" and {READ, WRITE} <= set(claims["scope"].split())
            refused(alex, "consent_required", "no_consent")
            center.decide("alex", True)
            sees(alex)
            refused(blair, "consent_required", "no_consent", person="blair")
            center.decide("blair", True)
            sees(alex)
            assert ask("write", alex, id="from-phone")["ok"]
            sees(alex, "from-phone", device="laptop")
            assert ask("write", alex, device="laptop", id="from-laptop")["ok"]
            sees(blair, person="blair")
            assert ask("write", blair, person="blair", id="from-blair")["ok"]
            sees(alex, "from-phone", "from-laptop")
            sees(blair, "from-blair", person="blair")
            print(LABEL + "one person's devices share changes, and another person never sees them.", flush=True)

            lost = ("unauthenticated", "device")
            refused(alex, *lost, secret=devices["alex", "laptop"])
            refused(alex, *lost, secret=devices["blair", "phone"])
            refused(blair, *lost)  # Blair's sign-in on Alex's phone.
            refused(alex, *lost, device="unknown", secret=secrets.token_hex(32))
            refused(alex, "denied", None, device="spare")
            print(LABEL + "a valid sign-in is refused on another person's, an unknown or a not yet granted device, "
                  "and with a wrong device secret.", flush=True)

            reader, writer = token("alex", "openid " + READ), token("alex", "openid " + WRITE)
            sees(reader, "from-phone", "from-laptop")
            refused(reader, "insufficient_scope", "scope", "write")
            refused(writer, "insufficient_scope", "scope", "read")
            worker = json.loads(request(endpoint(MAIN, "token"), data={
                "grant_type": "client_credentials", "client_id": "sync-worker", "client_secret": worker_secret,
                "scope": READ + " " + WRITE}))["access_token"]
            header, body, signature = alex.split(".")
            changed = json.dumps({**payload(alex), "sub": subjects["blair"]}).encode()
            forged = ".".join((header, base64.urlsafe_b64encode(changed).decode().rstrip("="), signature))
            for bearer, reason in ((worker, "unregistered_client"), (session["id_token"], "type"),
                                   (session["refresh_token"], ("algorithm", "header")), (token("alex", "openid"), "audience"),
                                   (token("alex", "openid " + OTHER_SERVICE), "audience"),
                                   (token("alex", BOTH + " " + OTHER_SERVICE), "audience"),
                                   (forged, "signature"), (token("alex", realm=OTHER), "unknown_key"), ("", "size")):
                refused(bearer, "unauthenticated", reason)
            last_download = time.monotonic()  # The other Space's key ID caused one.
            print(LABEL + "read and write stay separate; service, ID, refresh, sign-in-only, other-service, "
                  "two-service, altered and other-Space tokens are refused.", flush=True)

            center.decide("alex", False)
            refused(alex, "consent_required", "no_consent")
            sees(blair, "from-blair", person="blair")
            center.decide("alex", True)
            sees(alex, "from-phone", "from-laptop")
            print(LABEL + "nothing syncs until its owner agrees in the Privacy Center, and a withdrawal counts "
                  "at the next call, with the same sign-in.", flush=True)

            second = token("alex")
            request(endpoint(MAIN, "revoke"), data={"client_id": "sync-app", "token": alex, "token_type_hint": "access_token"})
            refused(alex, "unauthenticated", "inactive")
            sees(second, "from-phone", "from-laptop")
            admin(MAIN, user_path("blair") + "/logout", data={}, expected=204)
            refused(blair, "unauthenticated", "inactive", person="blair")
            blair = token("blair")
            sees(blair, "from-blair", person="blair")
            path = user_path("blair")
            admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": False}, method="PUT", expected=204)
            refused(blair, "unauthenticated", "inactive", person="blair")
            print(LABEL + "a revoked token, a sign-out and a disabled account stop the next call.", flush=True)

            # The person stays signed in, but one device is no longer approved.
            assert service.ask({"do": "enroll", "instance": INSTANCE, "enrollments": enrollments(("alex", "laptop"))})["ok"]
            refused(second, *lost, device="laptop")
            sees(second, "from-phone", "from-laptop")
            print(LABEL + "a removed device is refused while its owner is still signed in.", flush=True)

            # Rotate the signing key: both work, then the old one is withdrawn.
            providers = [p for p in json.loads(admin(MAIN, "/components?type=org.keycloak.keys.KeyProvider"))
                         if p["providerId"] == "rsa-generated"]
            assert len(providers) == 1
            admin(MAIN, "/components", expected=201, payload={
                "name": "rotated-signing-ci", "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
                "parentId": json.loads(admin(MAIN))["id"],
                "config": {"priority": ["200"], "enabled": ["true"], "active": ["true"], "algorithm": ["RS256"], "keySize": ["2048"]}})
            newest = token("alex")
            key_id = [json.loads(base64.urlsafe_b64decode(t.split(".")[0] + "=="))["kid"] for t in (second, newest)]
            assert key_id[0] != key_id[1]
            time.sleep(max(0, KEY_COOLDOWN_SECONDS + 1 - (time.monotonic() - last_download)))
            sees(newest, "from-phone", "from-laptop")
            sees(second, "from-phone", "from-laptop")
            old = providers[0]
            old["config"].update(enabled=["false"], active=["false"])
            admin(MAIN, "/components/" + urllib.parse.quote(old["id"], safe=""), payload=old, method="PUT", expected=204)
            # Open Sync may still hold the old key, so only the online check can refuse at once.
            refused(second, "unauthenticated", "inactive")
            sees(newest, "from-phone", "from-laptop")
            print(LABEL + "a new signing key is picked up, and a token from a withdrawn key is refused at once.", flush=True)

            found = json.loads(admin(MAIN, "/clients?" + urllib.parse.urlencode({"clientId": "sync-app"})))
            assert len(found) == 1 and found[0]["clientId"] == "sync-app"
            admin(MAIN, "/clients/" + found[0]["id"], payload={**found[0], "enabled": False}, method="PUT", expected=204)
            refused(newest, "unauthenticated", "inactive")
            admin(MAIN, "/clients/" + found[0]["id"], payload=found[0], method="PUT", expected=204)

        # A key that Identity does not know is an outage, never an acceptance.
        with test_service([command], {**config, "key": folder + "/unregistered.key"}, cert) as service:
            for what in ("read", "write"):
                result = service.ask({"do": what, "token": token("alex"), "device": "phone",
                                      "secret": devices["alex", "phone"], "id": "must-not-appear"})
                assert result == {"ok": False, "refused": "identity_unavailable", "reason": "introspection"}, result
        print(LABEL + "a disabled app is refused, and so is every call when Open Sync cannot prove who it is.", flush=True)

        if not checkout or not programs:
            print(LABEL + "program SKIPPED in this local run.", flush=True)
            return
        path = user_path("blair")
        admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": True}, method="PUT", expected=204)
        check_program(checkout, programs, base + "/realms/" + MAIN, cert, Path(folder), token, subjects, center, browse, sessions,
                      lambda bearer, client="sync-app": request(endpoint(MAIN, "revoke"), data={
                          "client_id": client, "token": bearer, "token_type_hint": "access_token"}),
                      lambda text: print(LABEL + text, flush=True))
