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
        call({"issuer": issuer, "redirectUri": callback, "clientId": "dynamic-web-ci", "clientSecret": secret})
        binding, wrong = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        browser = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def begin(fresh=False):
            reply = call({"operation": "begin", "binding": binding, "fresh": fresh})
            target = urllib.parse.urlsplit(reply["url"])
            assert target.scheme + "://" + target.netloc == base
            assert target.path == "/realms/" + realm + "/protocol/openid-connect/auth"
            query = urllib.parse.parse_qs(target.query)
            assert query["redirect_uri"] == [callback] and query["scope"] == ["openid"]
            assert query["code_challenge_method"] == ["S256"]
            if fresh:
                assert query["prompt"] == ["login"] and query["max_age"] == ["0"]
            return target

        def authorize(target):
            form = LoginForm()
            form.feed(request(target.path + "?" + target.query, client=browser, accept="text/html").decode())
            assert form.action
            action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
            assert action.scheme + "://" + action.netloc == base and action.path.startswith("/realms/" + realm + "/login-actions/")
            _, headers = request(action.path + "?" + action.query, client=browser, accept="text/html",
                                 data={"username": username, "password": password}, expected=302, with_headers=True)
            result = urllib.parse.urlsplit(headers["Location"])
            assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
            return result.geturl()

        def finish(url, bind=binding, expected=True):
            return call({"operation": "finish", "binding": bind, "url": url}, expected)

        for fresh in (False, True):
            response = authorize(begin(fresh))
            finish(response, wrong, False)
            principal = finish(response)["principal"]
            assert set(principal) == {"issuer", "subject", "authenticatedAt"}
            assert principal["issuer"] == issuer and principal["subject"] == subject
            assert type(principal["authenticatedAt"]) is int and principal["authenticatedAt"] > 0
            finish(response, expected=False)
        target = begin()
        state = urllib.parse.parse_qs(target.query)["state"][0]
        denied = callback + "?" + urllib.parse.urlencode({"state": state, "iss": issuer, "error": "access_denied"})
        finish(denied, expected=False)
        finish(denied, expected=False)
        print("Dynamic Websites exact consumer adapter: actual HTTPS Identity exchange, fresh authentication, minimal principal, wrong binding and replay denial passed.", flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
