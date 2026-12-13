"""Exercise a disposable HTTPS relying party using maintained openid-client."""
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrations.oidc.client_registration import build_client
from integrations.web.sign_in import render_sign_in_form


def qualify_consumer(request, new_opener, LoginForm, base, realm, admin_token, username, password, cert, key):
    assert base == "https://127.0.0.1:18765" and realm == "identity-ci"
    issuer = base + "/realms/" + realm
    secret, csrf = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
    client_id = "consumer-web-ci"
    config = {"issuer": issuer, "clientId": client_id, "secret": secret, "csrf": csrf,
              "cert": str(cert), "key": str(key),
              "form": render_sign_in_form("/auth/identity/start", csrf)}
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))
    env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
    env.pop("NODE_OPTIONS", None)
    app = subprocess.Popen(["node", str(ROOT / "integrations/oidc/consumer-fixture/app.mjs")],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, env=env)
    try:
        app.stdin.write(json.dumps(config))
        app.stdin.close()
        assert select.select([app.stdout], [], [], 20)[0], "Consumer fixture startup timeout"
        origin = app.stdout.readline().strip()
        parsed = urllib.parse.urlsplit(origin)
        assert parsed.scheme == "https" and parsed.hostname == "127.0.0.1" and parsed.port and not parsed.path and not parsed.query
        callback = origin + "/callback"
        payload = build_client(client_id, "web", callback)
        payload.update(enabled=True, secret=secret)
        request("/admin/realms/" + realm + "/clients", token=admin_token, payload=payload, expected=201)
        jar = http.cookiejar.CookieJar()
        browser = new_opener(urllib.request.HTTPCookieProcessor(jar))
        anonymous = new_opener()

        def app_request(path, *, expected=200, data=None, client=browser, request_origin=origin):
            assert path.startswith("/") and not path.startswith("//")
            headers = {"Origin": request_origin} if data is not None else {}
            req = urllib.request.Request(origin + path, headers=headers,
                                         data=urllib.parse.urlencode(data).encode() if data is not None else None)
            try:
                with client.open(req, timeout=15) as r:
                    status, body, headers = r.status, r.read(), r.headers
            except urllib.error.HTTPError as e:
                with e:
                    status, body, headers = e.code, e.read(), e.headers
            assert status == expected, ("Consumer endpoint", path.split("?")[0], status, expected)
            return body, headers

        app_request("/session", expected=401)
        body, _ = app_request("/")
        assert b"Sign In with Identity" in body
        assert any(c.name == "consumer_pre" and c.secure and c.has_nonstandard_attr("HttpOnly") for c in jar)
        app_request("/auth/identity/start", data={"csrf_token": "invalid"}, expected=403)
        app_request("/auth/identity/start", data={"csrf_token": csrf}, request_origin="https://other.example.invalid", expected=403)
        _, headers = app_request("/auth/identity/start", data={"csrf_token": csrf}, expected=303)
        target = urllib.parse.urlsplit(headers["Location"])
        assert target.scheme + "://" + target.netloc == base
        assert target.path == "/realms/" + realm + "/protocol/openid-connect/auth"
        form = LoginForm()
        form.feed(request(target.path + "?" + target.query, client=browser, accept="text/html").decode())
        assert form.action
        action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
        assert action.scheme + "://" + action.netloc == base and action.path.startswith("/realms/" + realm + "/login-actions/")
        _, headers = request(action.path + "?" + action.query, client=browser, accept="text/html",
                             data={"username": username, "password": password}, expected=302, with_headers=True)
        result = urllib.parse.urlsplit(headers["Location"])
        assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
        path = result.path + "?" + result.query
        app_request(path, client=anonymous, expected=403)
        altered = urllib.parse.parse_qs(result.query)
        altered["state"] = ["invalid"]
        app_request(result.path + "?" + urllib.parse.urlencode(altered, doseq=True), expected=400)
        _, headers = app_request(path, expected=303)
        assert headers["Location"] == "/session"
        assert not any(c.name == "consumer_pre" for c in jar)
        assert any(c.name == "consumer_session" and c.secure and c.has_nonstandard_attr("HttpOnly") for c in jar)
        session = json.loads(app_request("/session")[0])
        assert set(session) == {"issuer", "sub"} and session["issuer"] == issuer and session["sub"]
        app_request("/session", client=anonymous, expected=401)
        app_request(path, expected=403)
        print("Sign In with Identity: maintained OIDC library discovery, PKCE, signed ID token and UserInfo validation, HTTPS consumer session, CSRF/state/session/replay denial passed.", flush=True)
    finally:
        if app.poll() is None:
            app.terminate()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
