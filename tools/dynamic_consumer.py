"""Cross-repository protocol qualification with the actual pinned consumer adapter."""
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import urllib.parse
import urllib.request

from integrations.oidc.client_registration import build_client

ROOT = Path(__file__).resolve().parents[1]


def qualify_dynamic(request, new_opener, LoginForm, base, realm, token, username, password, cert):
    checkout = os.environ.get("IDENTITY_CI_DYNAMIC_CHECKOUT")
    if not checkout:
        # Hosted workflow must never silently omit the cross-repository test.
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Missing pinned Dynamic Websites checkout"
        print("Dynamic Websites cross-repository qualification skipped: local checkout not configured.", flush=True)
        return
    assert base == "https://127.0.0.1:18765" and realm == "identity-ci"
    issuer = base + "/realms/" + realm
    callback = "https://127.0.0.1:18770/callback"  # no listener; protocol driver receives redirect
    secret = secrets.token_urlsafe(48)
    payload = build_client("dynamic-web-ci", "web", callback)
    payload.update(enabled=True, secret=secret)
    request("/admin/realms/" + realm + "/clients", token=token, payload=payload, expected=201)
    rows = json.loads(request("/admin/realms/" + realm + "/users?" +
                              urllib.parse.urlencode({"username": username, "exact": "true"}), token=token))
    assert len(rows) == 1 and rows[0]["username"] == username
    subject = rows[0]["id"]
    other_user, other_password = "dynamic-second-ci", secrets.token_urlsafe(32)
    request("/admin/realms/" + realm + "/users", token=token, expected=201,
            payload={"username": other_user, "enabled": True,
                     "email": "dynamic-second@example.invalid", "emailVerified": True,
                     "firstName": "Dynamic", "lastName": "Fixture",
                     "credentials": [{"type": "password", "value": other_password, "temporary": False}]})
    rows = json.loads(request("/admin/realms/" + realm + "/users?" +
                              urllib.parse.urlencode({"username": other_user, "exact": "true"}), token=token))
    assert len(rows) == 1 and rows[0]["username"] == other_user
    other_subject = rows[0]["id"]
    assert other_subject != subject
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))
    env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
    env.pop("NODE_OPTIONS", None)
    child = subprocess.Popen(["node", str(ROOT / "tools/dynamic-consumer.mjs"), str(Path(checkout).resolve(strict=True))],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, env=env)
    try:
        def call(payload, expected=True):
            child.stdin.write(json.dumps(payload) + "\n")
            child.stdin.flush()
            assert select.select([child.stdout], [], [], 30)[0], "Dynamic consumer bridge timed out"
            reply = json.loads(child.stdout.readline())
            assert reply.get("ok") is expected, "Dynamic consumer bridge rejected expected operation"
            return reply
        call({"issuer": issuer, "redirectUri": callback, "clientId": "dynamic-web-ci", "clientSecret": secret, "authorizedSubject": subject})
        binding, wrong = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        browser = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        second = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        second_binding = secrets.token_urlsafe(32)

        def begin(fresh=False, bind=binding):
            reply = call({"operation": "begin", "binding": bind, "fresh": fresh})
            target = urllib.parse.urlsplit(reply["url"])
            assert target.scheme + "://" + target.netloc == base
            assert target.path == "/realms/" + realm + "/protocol/openid-connect/auth"
            query = urllib.parse.parse_qs(target.query)
            assert query["redirect_uri"] == [callback] and query["scope"] == ["openid"]
            assert query["code_challenge_method"] == ["S256"]
            if fresh:
                assert query["prompt"] == ["login"] and query["max_age"] == ["0"]
            return target

        def authorize(target, agent=browser, name=username, credential=password):
            form = LoginForm()
            form.feed(request(target.path + "?" + target.query, client=agent, accept="text/html").decode())
            assert form.action
            action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
            assert action.scheme + "://" + action.netloc == base and action.path.startswith("/realms/" + realm + "/login-actions/")
            _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html",
                                 data={"username": name, "password": credential}, expected=302, with_headers=True)
            result = urllib.parse.urlsplit(headers["Location"])
            assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
            return result.geturl()

        def finish(url, bind=binding, expected=True):
            return call({"operation": "finish", "binding": bind, "url": url}, expected)

        def status(session, expected, method="GET"):
            reply = call({"operation": "status", "session": session, "method": method})
            assert reply["status"] == expected and reply["noStore"] is True
            if method == "HEAD":
                assert reply["body"] == ""
            elif expected == 200:
                assert json.loads(reply["body"]) == {"status": "authorized"}
            else:
                assert set(json.loads(reply["body"])) == {"error"}

        status(None, 401)
        first_session = None
        for fresh in (False, True):
            response = authorize(begin(fresh))
            finish(response, wrong, False)
            result = finish(response)
            principal, session = result["principal"], result["session"]
            assert set(principal) == {"issuer", "subject", "authenticatedAt"}
            assert principal["issuer"] == issuer and principal["subject"] == subject
            assert type(principal["authenticatedAt"]) is int and principal["authenticatedAt"] > 0
            finish(response, expected=False)
            status(session, 200)
            status(session, 200, "HEAD")
            status(session, 405, "POST")
            if first_session is None:
                first_session = session
                assert call({"operation": "terminate", "session": session})["terminated"] is True
                status(session, 401)
            else:
                assert session != first_session
        other_response = authorize(begin(bind=second_binding), second, other_user, other_password)
        other = finish(other_response, second_binding)
        assert other["principal"]["subject"] == other_subject
        assert other["session"] != session
        status(other["session"], 403)
        call({"operation": "permission", "permit": False})
        status(session, 403)
        call({"operation": "permission", "permit": True})
        status(session, 200)
        assert call({"operation": "terminate", "session": other["session"]})["terminated"] is True
        status(other["session"], 401)
        status(session, 200)
        target = begin()
        state = urllib.parse.parse_qs(target.query)["state"][0]
        denied = callback + "?" + urllib.parse.urlencode({"state": state, "iss": issuer, "error": "access_denied"})
        finish(denied, expected=False)
        finish(denied, expected=False)
        call({"operation": "expire"})
        status(session, 401)
        print("Dynamic Websites exact consumer boundary: actual HTTPS exchange, fresh authentication, two subjects, explicit permission denial, local termination, expiry and replay denial passed.", flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
