"""Disposable check that GoreeShield keeps people's privacy choices apart.

Real engine tokens for synthetic people drive GoreeShield's own code. Never
provisions a live realm, client, person or service.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/oidc"))
from service_access import build_api, build_person_client, build_scope, build_service_client
from access_token_fixture import payload, test_service

READ, WRITE, OTHER_SERVICE = "shield.choices.read", "shield.choices.write", "mesh.status.read"
BOTH = f"openid {READ} {WRITE}"
CALLBACK = "http://127.0.0.1:18772/callback"
MAIN, OTHER = "identity-shield-main-ci", "identity-shield-other-ci"
METRICS, REMOTE = "demo-local-metrics", "demo-remote-assistance"
LABEL = "GoreeShield choices: "


def new_key(path):
    """Make a key file with this repository's own command and return its public half."""
    command = str(Path(os.environ["IDENTITY_CI_SIGNED_CLIENT"], "client-key").resolve(strict=True))
    return json.loads(subprocess.run([command, "new", "--out", str(path)], check=True, capture_output=True, text=True, timeout=20).stdout)


def qualify_shield_choices(request, new_opener, LoginForm, challenge, base, fresh_admin, cert):
    command = os.environ.get("IDENTITY_CI_SHIELD_CHECK")
    if not command:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Hosted runs require the GoreeShield test service"
        print(LABEL + "SKIPPED in this local run.", flush=True)
        return
    assert os.access(command, os.X_OK), "GoreeShield test service was not built"

    # The same two usernames exist in both Spaces, as different people.
    people = {realm: {name: secrets.token_urlsafe(48) for name in ("alex", "blair")} for realm in (MAIN, OTHER)}
    keys = {realm: {name: secrets.token_urlsafe(48) for name in ("mesh-api", "shield-worker")} for realm in (MAIN, OTHER)}
    key_folder = tempfile.TemporaryDirectory()
    key_files = {realm: key_folder.name + "/" + realm + ".key" for realm in (MAIN, OTHER)}

    def admin(realm, path="", **kwargs):
        return request("/admin/realms/" + realm + path, token=fresh_admin(), **kwargs)

    def endpoint(realm, name):
        return "/realms/" + realm + "/protocol/openid-connect/" + name

    for realm in (MAIN, OTHER):
        request("/admin/realms", token=fresh_admin(), expected=201, payload={
            "realm": realm, "enabled": True, "registrationAllowed": False,
            "users": [{"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
                       "firstName": "Choices", "lastName": "Fixture",
                       "credentials": [{"type": "password", "value": password, "temporary": False}]}
                      for name, password in people[realm].items()]})
        scopes = [READ, WRITE, OTHER_SERVICE]
        # GoreeShield signs in with its own key in each Space. It has no secret.
        admin(realm, "/clients", expected=201, payload={**build_api("shield", public_keys=new_key(key_files[realm])), "enabled": True})
        admin(realm, "/clients", expected=201, payload={**build_api("mesh"), "enabled": True, "secret": keys[realm]["mesh-api"]})
        for scope in scopes:
            admin(realm, "/client-scopes", expected=201, payload=build_scope(scope))
        admin(realm, "/clients", expected=201,
              payload={**build_person_client("shield-app", "native", CALLBACK, scopes), "enabled": True})
        admin(realm, "/clients", expected=201, payload={**build_service_client("shield-worker", scopes), "enabled": True,
                                                       "secret": keys[realm]["shield-worker"]})

    def sign_in(name, scope=BOTH, realm=MAIN):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        agent = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        query = {"client_id": "shield-app", "response_type": "code", "scope": scope, "redirect_uri": CALLBACK,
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
            "grant_type": "authorization_code", "client_id": "shield-app", "redirect_uri": CALLBACK,
            "code": args["code"][0], "code_verifier": verifier}))

    def token(*args, **kwargs):
        return sign_in(*args, **kwargs)["access_token"]

    def user_path(name):
        found = json.loads(admin(MAIN, "/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        assert len(found) == 1 and found[0]["username"] == name
        return "/users/" + urllib.parse.quote(found[0]["id"], safe="")

    with tempfile.TemporaryDirectory() as folder:
        def config(realm, **changes):
            return {"issuer": base + "/realms/" + realm, "key": key_files[realm], "clients": ["shield-app"],
                    "instance": "fixture-home", "directory": folder + "/choices", **changes}

        def actions(service):
            def do(what, bearer, **more):
                return service.ask({"do": what, "token": bearer, **more})

            def allowed(bearer, *want):
                result = do("view", bearer)
                assert result["ok"] and result["view"]["allowed"] == list(want), result

            def allow(bearer, purpose):
                reviewed = do("explain", bearer, purpose=purpose)["reviewed"]
                result = do("allow", bearer, purpose=purpose, reviewed=reviewed)
                assert result["ok"] and purpose in result["view"]["allowed"], result
                return reviewed

            def refused(bearer, why, *only):
                for what in only or ("view", "explain", "allow", "withdraw", "withdraw-all"):
                    result = do(what, bearer, purpose=METRICS, reviewed="0" * 64)
                    assert result == {"ok": False, "refused": why}, (what, result)

            return do, allowed, allow, refused

        with test_service([command], config(MAIN), cert) as service:
            do, allowed, allow, refused = actions(service)
            alex_session = sign_in("alex")
            alex, blair = alex_session["access_token"], token("blair")
            for bearer in (alex, blair):
                claims = payload(bearer)
                assert claims["aud"] == "shield-api" and {READ, WRITE} <= set(claims["scope"].split())
            allowed(alex)
            used = allow(alex, METRICS)
            allow(alex, REMOTE)
            allowed(blair)
            assert do("allow", alex, purpose=METRICS, reviewed=used) == {"ok": False, "refused": "changed"}
            allow(blair, METRICS)
            assert do("withdraw", alex, purpose=METRICS)["ok"]
            allowed(alex, REMOTE)
            allowed(blair, METRICS)
            print(LABEL + "two people in one Space see and change only their own choices.", flush=True)

            reader, writer = token("alex", "openid " + READ), token("alex", "openid " + WRITE)
            allowed(reader, REMOTE)
            refused(reader, "denied", "allow", "withdraw", "withdraw-all")
            refused(writer, "denied", "view", "explain")
            worker = json.loads(request(endpoint(MAIN, "token"), data={
                "grant_type": "client_credentials", "client_id": "shield-worker",
                "client_secret": keys[MAIN]["shield-worker"], "scope": READ + " " + WRITE}))["access_token"]
            for bearer in (worker, alex_session["id_token"], alex_session["refresh_token"], token("alex", "openid"),
                           token("alex", "openid " + OTHER_SERVICE), token("alex", BOTH + " " + OTHER_SERVICE),
                           token("alex", realm=OTHER), ""):
                refused(bearer, "denied")
            allowed(alex, REMOTE)
            print(LABEL + "read and write stay separate; service, ID, refresh, sign-in-only, other-service, "
                  "two-service and other-Space tokens are refused.", flush=True)

            second = token("alex")
            request(endpoint(MAIN, "revoke"), data={"client_id": "shield-app", "token": alex, "token_type_hint": "access_token"})
            refused(alex, "denied")
            allowed(second, REMOTE)
            admin(MAIN, user_path("blair") + "/logout", data={}, expected=204)
            refused(blair, "denied")
            blair = token("blair")
            allowed(blair, METRICS)
            path = user_path("blair")
            admin(MAIN, path, payload={**json.loads(admin(MAIN, path)), "enabled": False}, method="PUT", expected=204)
            refused(blair, "denied")
            print(LABEL + "a revoked token, a sign-out and a disabled account stop the next call.", flush=True)

        # The same username in another Space is another person, in the same folder.
        with test_service([command], config(OTHER), cert) as service:
            _, allowed, allow, refused = actions(service)
            namesake = token("alex", realm=OTHER)
            allowed(namesake)
            allow(namesake, METRICS)
            refused(second, "denied")

        # GoreeShield restarts with another Space's key: refuse, change nothing.
        with test_service([command], config(MAIN, key=key_files[OTHER]), cert) as service:
            actions(service)[3](second, "unavailable")
        with test_service([command], config(MAIN), cert) as service:
            do, allowed, _, _ = actions(service)
            allowed(second, REMOTE)
            assert do("withdraw-all", second)["ok"]
            allowed(token("alex"))
        print(LABEL + "same username in another Space is separate; an Identity failure changes nothing; "
              "choices survive a restart.", flush=True)
