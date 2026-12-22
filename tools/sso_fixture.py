"""Disposable OIDC single-sign-on and client lifecycle fixture, not an SDK."""
import base64
import http.cookiejar
import json
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from integrations.oidc.client_registration import build_client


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
        "sso-minimal-ci": {"callback": "http://127.0.0.1:18770/callback", "public": True,
                           "profile": False},
    }
    registrations = {}
    for client_id, cfg in clients.items():
        profile = cfg.get("profile", True)
        payload = build_client(client_id, "native" if cfg["public"] else "web",
                               cfg["callback"], cfg["callback"] if profile else None, profile=profile)
        # Verify the actual generated record imports disabled, then activate
        # only this disposable fixture. Never provision a live consumer here.
        request("/admin/realms/" + realm + "/clients", token=admin_token, payload=payload, expected=201)
        matches = json.loads(request("/admin/realms/" + realm + "/clients?" +
                                     urllib.parse.urlencode({"clientId": client_id}), token=admin_token))
        assert len(matches) == 1 and matches[0]["clientId"] == client_id
        client_path = "/admin/realms/" + realm + "/clients/" + urllib.parse.quote(matches[0]["id"], safe="")
        actual = json.loads(request(client_path, token=admin_token))
        for key in ("enabled", "publicClient", "protocol", "standardFlowEnabled", "directAccessGrantsEnabled",
                    "implicitFlowEnabled", "serviceAccountsEnabled", "fullScopeAllowed", "redirectUris", "webOrigins"):
            assert actual.get(key) == payload[key], "Registration readback mismatch: " + key
        assert actual["attributes"]["pkce.code.challenge.method"] == "S256"
        assert actual["attributes"]["post.logout.redirect.uris"] == payload["attributes"]["post.logout.redirect.uris"]
        # A complete, syntactically valid authorization request must be denied
        # before activation, not merely show a disabled flag in admin readback.
        disabled_query = {"client_id": client_id, "response_type": "code", "scope": "openid",
                          "redirect_uri": cfg["callback"], "state": secrets.token_urlsafe(32),
                          "nonce": secrets.token_urlsafe(32),
                          "code_challenge": challenge(secrets.token_urlsafe(48)), "code_challenge_method": "S256"}
        _, disabled_headers = request(auth + "?" + urllib.parse.urlencode(disabled_query),
                                      expected=400, accept="text/html", with_headers=True)
        assert "Location" not in disabled_headers
        for endpoint, key in (("default-client-scopes", "defaultClientScopes"),
                              ("optional-client-scopes", "optionalClientScopes")):
            scopes = json.loads(request(client_path + "/" + endpoint, token=admin_token))
            assert sorted(x["name"] for x in scopes) == sorted(payload[key])
        payload["enabled"] = True
        if not cfg["public"]:
            payload["secret"] = web_secret
        request(client_path, token=admin_token, payload=payload, method="PUT", expected=204)
        enabled = json.loads(request(client_path, token=admin_token))
        assert enabled["enabled"] is True
        registrations[client_id] = (client_path, payload)

    def transaction(client_id, prompt=None):
        cfg = clients[client_id]
        verifier, state, nonce = (secrets.token_urlsafe(48) for _ in range(3))
        query = {"client_id": client_id, "response_type": "code", "scope": "openid profile" if cfg.get("profile", True) else "openid",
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
        assert result.get("access_token") and result.get("id_token") and result.get("refresh_token")
        # Use Node's standard cryptographic implementation; no custom JWT signature algorithm.
        verify = Path(__file__).with_name("verify-id-token.mjs")
        validation = {"token": result["id_token"], "jwks": jwks, "issuer": issuer,
                      "audience": q["client_id"], "nonce": q["nonce"]}
        subject = subprocess.run(["node", str(verify)], input=json.dumps(validation),
                                 capture_output=True, text=True, check=True, timeout=15).stdout.strip()
        assert subject
        info = json.loads(request(prefix + "/protocol/openid-connect/userinfo", token=result["access_token"]))
        assert info["sub"] == subject
        if clients[q["client_id"]].get("profile", True):
            assert info["preferred_username"] == username
        else:
            # The signature and transaction claims were validated above.
            encoded = result["id_token"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
            personal = {"name", "given_name", "family_name", "preferred_username", "email",
                        "email_verified", "phone_number", "address", "picture", "birthdate"}
            assert set(info) == {"sub"}, "Minimal UserInfo must disclose only the subject"
            assert type(claims.get("auth_time")) is int and claims["auth_time"] > 0, "Missing basic authentication-time claim"
            assert not personal.intersection(claims), "Unexpected personal identity claims"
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

    def silent_code(client_id):
        q, verifier = transaction(client_id, "none")
        _, headers = request(auth + "?" + urllib.parse.urlencode(q), client=browser,
                             expected=302, with_headers=True)
        return q, verifier, callback(headers, q)

    def reject(form, expected, errors):
        result = json.loads(request(token, data=form, expected=expected))
        assert result.get("error") in errors
        assert not any(k in result for k in ("access_token", "refresh_token", "id_token"))

    def code_form(q, verifier, code):
        return {"grant_type": "authorization_code", "client_id": q["client_id"],
                "redirect_uri": q["redirect_uri"], "code_verifier": verifier, "code": code}

    # The shared Identity cookie never substitutes for confidential-client authentication.
    q, verifier, code = silent_code("sso-web-ci")
    form = code_form(q, verifier, code)
    reject(form, 401, {"invalid_client", "unauthorized_client"})
    reject({**form, "client_secret": secrets.token_urlsafe(48)}, 401,
           {"invalid_client", "unauthorized_client"})
    # Separate transaction: a code is one-time and a rejected attempt can consume it.
    q, verifier, code = silent_code("sso-native-ci")
    reject({**code_form(q, verifier, code), "client_id": "sso-web-ci",
            "client_secret": web_secret}, 400, {"invalid_grant"})
    q, verifier, code = silent_code("sso-web-ci")
    reject({**code_form(q, verifier, code), "client_id": "sso-native-ci"}, 400, {"invalid_grant"})

    def refresh_form(client_id, refresh_token):
        form = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token}
        if not clients[client_id]["public"]:
            form["client_secret"] = web_secret
        return form

    # Obtain fresh client tokens before checking cross-client refresh isolation.
    q, verifier, code = silent_code("sso-native-ci")
    _, first = exchange(q, verifier, code)
    q, verifier, code = silent_code("sso-web-ci")
    _, second = exchange(q, verifier, code)
    reject(refresh_form("sso-web-ci", first["refresh_token"]), 400, {"invalid_grant"})
    reject(refresh_form("sso-native-ci", second["refresh_token"]), 400, {"invalid_grant"})
    for client_id, result in (("sso-native-ci", first), ("sso-web-ci", second)):
        fresh = json.loads(request(token, data=refresh_form(client_id, result["refresh_token"])))
        assert fresh.get("access_token") and fresh.get("refresh_token")
        assert fresh["refresh_token"] != result["refresh_token"]
        result.update(fresh)

    # Minimal disclosure and per-app disablement are independent of the shared
    # account session. Preserve the other two clients for the logout checks.
    q, verifier, code = silent_code("sso-minimal-ci")
    minimal_subject, minimal = exchange(q, verifier, code)
    assert minimal_subject == first_subject
    logout = prefix + "/protocol/openid-connect/logout"
    no_redirect = {"client_id": "sso-minimal-ci", "id_token_hint": minimal["id_token"],
                   "post_logout_redirect_uri": clients["sso-minimal-ci"]["callback"],
                   "state": secrets.token_urlsafe(32)}
    _, headers = request(logout + "?" + urllib.parse.urlencode(no_redirect), client=browser,
                         expected=400, accept="text/html", with_headers=True)
    assert "Location" not in headers
    client_path, payload = registrations["sso-minimal-ci"]
    request(client_path, token=admin_token, payload={**payload, "enabled": False}, method="PUT", expected=204)
    assert json.loads(request(client_path, token=admin_token))["enabled"] is False
    q, _ = transaction("sso-minimal-ci", "none")
    _, headers = request(auth + "?" + urllib.parse.urlencode(q), client=browser,
                         expected=400, accept="text/html", with_headers=True)
    assert "Location" not in headers
    reject(refresh_form("sso-minimal-ci", minimal["refresh_token"]), 401, {"invalid_client"})
    request(prefix + "/protocol/openid-connect/userinfo", token=minimal["access_token"], expected=401)
    # Disabling one client must not terminate the shared user session or
    # interrupt unrelated applications.
    q, verifier, code = silent_code("sso-web-ci")
    surviving_subject, second = exchange(q, verifier, code)
    assert surviving_subject == first_subject
    assert json.loads(request(prefix + "/protocol/openid-connect/userinfo",
                              token=first["access_token"]))["sub"] == first_subject
    print("Sign In with Identity: disabled registration denial, minimal claim disclosure, explicit no-logout-redirect policy, per-client disablement and unaffected shared SSO passed.", flush=True)

    # RP-initiated logout: invalid redirects must not redirect or end a valid session.
    logout = prefix + "/protocol/openid-connect/logout"
    logout_state = secrets.token_urlsafe(32)
    logout_query = {"client_id": "sso-web-ci", "id_token_hint": second["id_token"],
                    "post_logout_redirect_uri": clients["sso-web-ci"]["callback"], "state": logout_state}
    bad_logout = {**logout_query, "post_logout_redirect_uri": "https://unregistered.example.invalid/logout"}
    request(logout + "?" + urllib.parse.urlencode(bad_logout), client=browser, expected=400, accept="text/html")
    q, verifier, code = silent_code("sso-web-ci")
    _, second = exchange(q, verifier, code)
    logout_query["id_token_hint"] = second["id_token"]
    _, headers = request(logout + "?" + urllib.parse.urlencode(logout_query), client=browser,
                         expected=302, with_headers=True)
    target = urllib.parse.urlsplit(headers["Location"])
    assert target._replace(query="", fragment="").geturl() == clients["sso-web-ci"]["callback"]
    assert not target.fragment and urllib.parse.parse_qs(target.query).get("state") == [logout_state]
    for client_id, result in (("sso-native-ci", first), ("sso-web-ci", second)):
        reject(refresh_form(client_id, result["refresh_token"]), 400, {"invalid_grant"})
        request(prefix + "/protocol/openid-connect/userinfo", token=result["access_token"], expected=401)
        q, _ = transaction(client_id, "none")
        _, headers = request(auth + "?" + urllib.parse.urlencode(q), client=browser,
                             expected=302, with_headers=True)
        callback(headers, q, "login_required")
    print("Sign In with Identity: confidential credential enforcement, cross-client code and refresh denial, RP logout redirect and shared-session termination passed.", flush=True)
