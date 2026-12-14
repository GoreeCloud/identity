"""Disposable same-email realm isolation qualification; never provisions live accounts."""
import http.cookiejar
import json
from pathlib import Path
import secrets
import subprocess
import urllib.parse
import urllib.request


def qualify_identity_spaces(request, new_opener, LoginForm, challenge, base, admin_token):
    email = "spaces@example.invalid"
    client = "space-native-ci"
    callback = "http://127.0.0.1:18771/callback"
    realms = ("identity-space-personal-ci", "identity-space-restricted-ci")
    passwords = {realm: secrets.token_urlsafe(48) for realm in realms}
    assert len(set(passwords.values())) == 2
    users = {}
    for realm in realms:
        path = "/admin/realms/" + realm
        request("/admin/realms", token=admin_token, expected=201, payload={
            "realm": realm, "enabled": True, "registrationAllowed": False,
            "loginWithEmailAllowed": True, "duplicateEmailsAllowed": False,
            "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
            "clients": [{"clientId": client, "enabled": True, "publicClient": True,
                         "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                         "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
                         "fullScopeAllowed": False, "protocol": "openid-connect",
                         "redirectUris": [callback], "webOrigins": [],
                         "defaultClientScopes": ["basic", "profile", "email"],
                         "optionalClientScopes": [],
                         "attributes": {"pkce.code.challenge.method": "S256"}}],
            "users": [{"username": "space-user", "enabled": True, "email": email,
                       "emailVerified": True, "firstName": "Space", "lastName": "Fixture",
                       "credentials": [{"type": "password", "value": passwords[realm],
                                        "temporary": False}]}]})
        settings = json.loads(request(path, token=admin_token))
        assert settings["loginWithEmailAllowed"] and not settings["duplicateEmailsAllowed"]
        result = json.loads(request(path + "/users?username=space-user&exact=true", token=admin_token))
        assert len(result) == 1 and result[0]["email"] == email and result[0]["emailVerified"]
        users[realm] = result[0]["id"]
    assert len(set(users.values())) == 2

    def browser():
        return new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def protocol(realm, endpoint):
        return "/realms/" + realm + "/protocol/openid-connect/" + endpoint

    def transaction(realm, agent, password=None, silent=False, wrong=False):
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        query = {"client_id": client, "response_type": "code", "scope": "openid profile email",
                 "redirect_uri": callback, "state": state, "nonce": nonce,
                 "code_challenge": challenge(verifier), "code_challenge_method": "S256",
                 "prompt": "none" if silent else "login"}
        auth = protocol(realm, "auth") + "?" + urllib.parse.urlencode(query)
        if silent:
            _, headers = request(auth, client=agent, expected=302, with_headers=True)
        else:
            form = LoginForm()
            form.feed(request(auth, client=agent, accept="text/html").decode())
            assert form.action
            action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
            assert action.scheme + "://" + action.netloc == base
            assert action.path.startswith("/realms/" + realm + "/login-actions/")
            body, headers = request(action.path + "?" + action.query, client=agent,
                                    data={"username": email, "password": password},
                                    expected=200 if wrong else 302, accept="text/html", with_headers=True)
            if wrong:
                assert "Location" not in headers
                rejected = LoginForm()
                rejected.feed(body.decode())
                assert rejected.action, "Expected a provider login failure page"
                return None
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == callback and not location.fragment
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [state]
        if silent:
            assert args.get("error") == ["login_required"] and "code" not in args
            return None
        assert "error" not in args and len(args.get("code", [])) == 1
        result = json.loads(request(protocol(realm, "token"), data={
            "grant_type": "authorization_code", "client_id": client,
            "redirect_uri": callback, "code": args["code"][0], "code_verifier": verifier}))
        issuer = base + "/realms/" + realm
        discovery = json.loads(request("/realms/" + realm + "/.well-known/openid-configuration"))
        assert discovery["issuer"] == issuer
        keys = json.loads(request(protocol(realm, "certs")))
        verify = Path(__file__).with_name("verify-id-token.mjs")
        subject = subprocess.run(["node", str(verify)], input=json.dumps({
            "token": result["id_token"], "jwks": keys, "issuer": issuer,
            "audience": client, "nonce": nonce}), capture_output=True, text=True,
            check=True, timeout=15).stdout.strip()
        info = json.loads(request(protocol(realm, "userinfo"), token=result["access_token"]))
        assert subject == users[realm] == info["sub"] and info["email"] == email
        return result

    first, second = realms
    shared_browser = browser()
    a = transaction(first, shared_browser, passwords[first])
    transaction(second, shared_browser, silent=True)
    transaction(second, browser(), passwords[first], wrong=True)
    transaction(first, browser(), passwords[second], wrong=True)
    b = transaction(second, browser(), passwords[second])
    assert a["id_token"] != b["id_token"]
    for realm, other in ((first, b), (second, a)):
        request(protocol(realm, "userinfo"), token=other["access_token"], expected=401)
        request(protocol(realm, "token"), data={"grant_type": "refresh_token",
            "client_id": client, "refresh_token": other["refresh_token"]}, expected=400)
    request("/admin/realms/" + first + "/users/" + urllib.parse.quote(users[first], safe="") + "/logout",
            token=admin_token, data={}, expected=204)
    request(protocol(first, "userinfo"), token=a["access_token"], expected=401)
    request(protocol(first, "token"), data={"grant_type": "refresh_token",
        "client_id": client, "refresh_token": a["refresh_token"]}, expected=400)
    info = json.loads(request(protocol(second, "userinfo"), token=b["access_token"]))
    assert info["sub"] == users[second]
    refreshed = json.loads(request(protocol(second, "token"), data={"grant_type": "refresh_token",
        "client_id": client, "refresh_token": b["refresh_token"]}))
    assert refreshed.get("access_token")
    print("Identity Spaces: independent same-email realms, explicit login, signed identity, cross-space denial and isolated logout passed.", flush=True)
