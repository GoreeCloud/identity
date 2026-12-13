"""Disposable two-client OIDC single-sign-on conformance fixture, not an SDK."""
import http.cookiejar
import json
from pathlib import Path
import secrets
import subprocess
import urllib.parse
import urllib.request


def qualify_sso(request, new_opener, LoginForm, challenge, base, realm, admin_token, username, password):
    prefix = "/realms/" + realm
    issuer = base + prefix
    auth = prefix + "/protocol/openid-connect/auth"
    token = prefix + "/protocol/openid-connect/token"
    discovery = json.loads(request(prefix + "/.well-known/openid-configuration"))
    assert discovery["issuer"] == issuer
    assert discovery["authorization_endpoint"] == base + auth
    assert discovery["token_endpoint"] == base + token
    assert discovery["jwks_uri"] == issuer + "/protocol/openid-connect/certs"
    jwks = json.loads(request(prefix + "/protocol/openid-connect/certs"))
    web_secret = secrets.token_urlsafe(48)
    clients = {
        "sso-native-ci": {"callback": "http://127.0.0.1:18768/callback", "public": True},
        "sso-web-ci": {"callback": "https://127.0.0.1:18769/callback", "public": False},
    }
    for client_id, cfg in clients.items():
        payload = {"clientId": client_id, "enabled": True, "publicClient": cfg["public"],
                   "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                   "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
                   "fullScopeAllowed": False, "protocol": "openid-connect",
                   "redirectUris": [cfg["callback"]], "webOrigins": [],
                   "defaultClientScopes": ["profile"], "optionalClientScopes": [],
                   "attributes": {"pkce.code.challenge.method": "S256"}}
        if not cfg["public"]:
            payload.update(secret=web_secret, clientAuthenticatorType="client-secret")
        request("/admin/realms/" + realm + "/clients", token=admin_token, payload=payload, expected=201)

    def transaction(client_id, prompt=None):
        cfg = clients[client_id]
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        query = {"client_id": client_id, "response_type": "code", "scope": "openid profile",
                 "redirect_uri": cfg["callback"], "state": state, "nonce": nonce,
                 "code_challenge": challenge(verifier), "code_challenge_method": "S256"}
        if prompt:
            query["prompt"] = prompt
        return query, verifier

    def callback(headers, q, error=None):
        location = urllib.parse.urlsplit(headers["Location"])
        assert location._replace(query="", fragment="").geturl() == q["redirect_uri"] and not location.fragment
        args = urllib.parse.parse_qs(location.query)
        assert args.get("state") == [q["state"]]
        if error:
            assert args.get("error") == [error] and "code" not in args
            return None
        assert "error" not in args and len(args.get("code", [])) == 1
        return args["code"][0]

    def exchange(q, verifier, code):
        form = {"grant_type": "authorization_code", "client_id": q["client_id"],
                "redirect_uri": q["redirect_uri"], "code_verifier": verifier, "code": code}
        if not clients[q["client_id"]]["public"]:
            form["client_secret"] = web_secret
        result = json.loads(request(token, data=form))
        assert result.get("access_token") and result.get("id_token")
        # Use Node's standard cryptographic implementation; no custom JWT signature algorithm.
        verify = Path(__file__).with_name("verify-id-token.mjs")
        validation = {"token": result["id_token"], "jwks": jwks, "issuer": issuer,
                      "audience": q["client_id"], "nonce": q["nonce"]}
        subject = subprocess.run(["node", str(verify)], input=json.dumps(validation),
                                 capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        assert subject
        info = json.loads(request(prefix + "/protocol/openid-connect/userinfo", token=result["access_token"]))
        assert info["sub"] == subject and info["preferred_username"] == username
        # Sign-in is not administrative or account-management authorization.
        request("/admin/realms", token=result["access_token"], expected=401)
        request(prefix + "/account/", token=result["access_token"], expected=401)
        return subject, result

    browser = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    empty = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    q, _ = transaction("sso-web-ci", "none")
    _, headers = request(auth + "?" + urllib.parse.urlencode(q), client=empty, expected=302, with_headers=True)
    callback(headers, q, "login_required")

    q, verifier = transaction("sso-native-ci")
    bad = dict(q, redirect_uri="https://unregistered.example.invalid/callback")
    request(auth + "?" + urllib.parse.urlencode(bad), client=empty, expected=400, accept="text/html")
    form = LoginForm()
    form.feed(request(auth + "?" + urllib.parse.urlencode(q), client=browser, accept="text/html").decode())
    assert form.action
    action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
    assert action.scheme + "://" + action.netloc == base and action.path.startswith(prefix + "/login-actions/")
    _, headers = request(action.path + "?" + action.query, client=browser, accept="text/html",
                         data={"username": username, "password": password}, expected=302, with_headers=True)
    first_subject, first = exchange(q, verifier, callback(headers, q))

    # Same external user-agent session, distinct app, no second password prompt.
    q, verifier = transaction("sso-web-ci", "none")
    _, headers = request(auth + "?" + urllib.parse.urlencode(q), client=browser, expected=302, with_headers=True)
    second_subject, second = exchange(q, verifier, callback(headers, q))
    assert first_subject == second_subject
    assert first["id_token"] != second["id_token"] and first["access_token"] != second["access_token"]
    print("Sign In with Identity: native and confidential web client SSO, signed ID tokens, nonce, audience, issuer, redirect and privilege isolation passed.", flush=True)
