"""Actual pinned Dynamic Websites request handler over disposable loopback TLS."""
from copy import copy
from html.parser import HTMLParser
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import select
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from integrations.oidc.client_registration import build_client

ROOT = Path(__file__).resolve().parents[1]


class CsrfForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tokens = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name") == "csrf_token":
            self.tokens.append(attrs.get("value"))


def qualify_website(request, new_opener, LoginForm, base, realm, token, username, password, cert, key):
    checkout = os.environ.get("IDENTITY_CI_DYNAMIC_CHECKOUT")
    if not checkout:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "Missing pinned website checkout"
        print("Dynamic website TLS qualification skipped: local checkout not configured.", flush=True)
        return
    assert base == "https://127.0.0.1:18765" and realm == "identity-ci"
    issuer = base + "/realms/" + realm
    records = json.loads(request("/admin/realms/" + realm + "/users?" +
                                 urllib.parse.urlencode({"username": username, "exact": "true"}), token=token))
    assert len(records) == 1 and records[0]["username"] == username
    subject = records[0]["id"]
    secret = secrets.token_urlsafe(48)
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert))
    env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
    env.pop("NODE_OPTIONS", None)
    child = subprocess.Popen(["node", str(ROOT / "tools/dynamic-website.mjs"), str(Path(checkout).resolve(strict=True))],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, env=env)
    try:
        child.stdin.write(json.dumps({"issuer": issuer, "clientId": "dynamic-website-ci", "clientSecret": secret,
                                      "subject": subject, "cert": str(cert), "key": str(key)}))
        child.stdin.close()
        assert select.select([child.stdout], [], [], 30)[0], "Website fixture startup timeout"
        origin = child.stdout.readline().strip()
        parsed = urllib.parse.urlsplit(origin)
        assert parsed.scheme == "https" and parsed.hostname == "127.0.0.1" and parsed.port and not parsed.path and not parsed.query
        callback = origin + "/auth/identity/callback"
        payload = build_client("dynamic-website-ci", "web", callback)
        payload.update(enabled=True, secret=secret)
        request("/admin/realms/" + realm + "/clients", token=token, payload=payload, expected=201)
        # Distinct cookie jars deliberately keep app and issuer cookies separate on
        # the shared loopback hostname. This is not a browser SameSite assessment.
        jar, other_jar = http.cookiejar.CookieJar(), http.cookiejar.CookieJar()
        browser = new_opener(urllib.request.HTTPCookieProcessor(jar))
        other = new_opener(urllib.request.HTTPCookieProcessor(other_jar))
        idp = new_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        anonymous = new_opener()

        def app(path, expected=200, agent=browser, data=None, from_origin=origin, method=None):
            assert path.startswith("/") and not path.startswith("//")
            headers = {}
            if data is not None:
                headers = {"Origin": from_origin, "Content-Type": "application/x-www-form-urlencoded"}
                data = urllib.parse.urlencode(data).encode()
            req = urllib.request.Request(origin + path, data=data, headers=headers, method=method)
            try:
                with agent.open(req, timeout=20) as r:
                    status, body, headers = r.status, r.read(), r.headers
            except urllib.error.HTTPError as e:
                with e:
                    status, body, headers = e.code, e.read(), e.headers
            assert status == expected, f"Website response status {status}, expected {expected}"
            assert headers.get("Cache-Control") == "no-store"
            return body, headers

        def form(path, agent=browser):
            body, headers = app(path, agent=agent)
            parser = CsrfForm()
            parser.feed(body.decode())
            assert len(parser.tokens) == 1 and parser.tokens[0]
            return parser.tokens[0], headers

        def begin(csrf):
            _, headers = app("/auth/identity/start", 303, data={"csrf_token": csrf})
            target = urllib.parse.urlsplit(headers["Location"])
            assert target.scheme + "://" + target.netloc == base
            assert target.path == "/realms/" + realm + "/protocol/openid-connect/auth"
            assert urllib.parse.parse_qs(target.query)["redirect_uri"] == [callback]
            return target

        def complete(target, sso=False):
            if sso:
                _, headers = request(target.path + "?" + target.query, client=idp, accept="text/html",
                                     expected=302, with_headers=True)
            else:
                login = LoginForm()
                login.feed(request(target.path + "?" + target.query, client=idp, accept="text/html").decode())
                assert login.action
                action = urllib.parse.urlsplit(urllib.parse.urljoin(base, login.action))
                assert action.scheme + "://" + action.netloc == base and action.path.startswith("/realms/" + realm + "/login-actions/")
                _, headers = request(action.path + "?" + action.query, client=idp, accept="text/html",
                                     data={"username": username, "password": password}, expected=302, with_headers=True)
            result = urllib.parse.urlsplit(headers["Location"])
            assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
            return result.path + "?" + result.query

        # Exercise the transport boundary before beginning authentication.
        # All requests stay on the disposable loopback listener, even when
        # the supplied Host header is deliberately incorrect.
        for headers, target, body, expected in (
            ({"Host": "foreign.example.invalid"}, "/auth/identity/start", None, 400),
            ({"Forwarded": "host=foreign.example.invalid;proto=https"}, "/auth/identity/start", None, 400),
            ({"X-Forwarded-Host": "foreign.example.invalid"}, "/auth/identity/start", None, 400),
            ({}, "/auth/identity/../identity/start", None, 400),
            ({}, "/auth/identity/start#fragment", None, 400),
            ({"Content-Type": "application/x-www-form-urlencoded"}, "/auth/identity/start", b"x" * 1025, 413),
        ):
            # urllib removes URL fragments locally; send the raw target via
            # HTTPSConnection to test rejection at the listener itself.
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port,
                                                context=ssl.create_default_context(cafile=str(cert)), timeout=10)
            try:
                conn.request("POST" if body is not None else "GET", target, body=body, headers=headers)
                result = conn.getresponse()
                assert result.status == expected, "Website transport denial mismatch"
                assert result.getheader("Cache-Control") == "no-store"
                assert result.read() == b""
            finally:
                conn.close()
        path = "/api/v1/private/status"
        app(path, 401)
        csrf, headers = form("/auth/identity/start")
        assert any(c.name == "__Host-gc-dw-pre" and c.secure and c.has_nonstandard_attr("HttpOnly") and not c.domain_specified for c in jar)
        assert any("SameSite=Lax" in c and "Path=/" in c and "Domain=" not in c for c in headers.get_all("Set-Cookie"))
        other_csrf, _ = form("/auth/identity/start", other)
        app("/auth/identity/start", 403, data={"csrf_token": other_csrf})
        app("/auth/identity/start", 403, data={"csrf_token": csrf}, from_origin="https://foreign.example.invalid")
        cb = complete(begin(csrf))
        app(cb, 403, anonymous)
        # Wrong browser has no started callback transaction; must not consume ours.
        app(cb, 403, other)
        _, headers = app(cb, 303)
        assert headers["Location"] == path
        assert not any(c.name == "__Host-gc-dw-pre" for c in jar)
        session = copy(next(c for c in jar if c.name == "__Host-gc-dw-session"))
        assert session.secure and session.has_nonstandard_attr("HttpOnly") and not session.domain_specified
        assert json.loads(app(path)[0]) == {"status": "authorized"}
        assert app(path, method="HEAD")[0] == b""
        app(path, 401, other)
        app(cb, 403)
        app("/auth/identity/start", 409)
        logout, _ = form("/auth/identity/sign-out")
        app("/auth/identity/sign-out", 403, data={"csrf_token": csrf})
        app("/auth/identity/sign-out", 403, data={"csrf_token": logout}, from_origin="https://foreign.example.invalid")
        app("/auth/identity/sign-out", 204, data={"csrf_token": logout})
        assert not any(c.name == "__Host-gc-dw-session" for c in jar)
        app(path, 401)
        stale = http.cookiejar.CookieJar()
        stale.set_cookie(session)
        app(path, 401, new_opener(urllib.request.HTTPCookieProcessor(stale)))
        csrf, _ = form("/auth/identity/start")
        app(complete(begin(csrf), sso=True), 303)
        assert json.loads(app(path)[0]) == {"status": "authorized"}
        assert next(c.value for c in jar if c.name == "__Host-gc-dw-session") != session.value
        print("Dynamic Websites exact request handler: actual loopback TLS, cookie transport, CSRF, callback replay denial, protected status, local logout and SSO re-entry passed.", flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
