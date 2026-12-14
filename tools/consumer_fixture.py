"""Exercise a disposable HTTPS relying party using maintained openid-client."""
from copy import copy
from html.parser import HTMLParser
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
from integrations.web.sign_in import render_sign_in_form, render_sign_in_options


def qualify_consumer(request, new_opener, LoginForm, base, realm, admin_token, username, password, cert, key):
    assert base == "https://127.0.0.1:18765" and realm == "identity-ci"
    issuer = base + "/realms/" + realm
    settings = json.loads(request("/admin/realms/" + realm, token=admin_token))
    assert settings["loginWithEmailAllowed"] is True and settings["duplicateEmailsAllowed"] is False
    secret, csrf = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
    client_id = "consumer-web-ci"
    config = {"issuer": issuer, "clientId": client_id, "secret": secret, "csrf": csrf,
              "cert": str(cert), "key": str(key),
              "form": render_sign_in_form("/auth/identity/start", csrf),
              "optionsForm": render_sign_in_options("/auth/identity/start", csrf,
                  email_password_action="/auth/identity/email", email_password_qualified=True)}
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
        second_jar = http.cookiejar.CookieJar()
        browser = new_opener(urllib.request.HTTPCookieProcessor(jar))
        second = new_opener(urllib.request.HTTPCookieProcessor(second_jar))
        anonymous = new_opener()
        other_user, other_password = "consumer-second-ci", secrets.token_urlsafe(32)
        request("/admin/realms/" + realm + "/users", token=admin_token, expected=201,
                payload={"username": other_user, "enabled": True,
                         "email": "consumer-second@example.invalid", "emailVerified": True,
                         "firstName": "Second", "lastName": "Fixture",
                         "credentials": [{"type": "password", "value": other_password, "temporary": False}]})
        expected_subjects = {}
        for name in (username, other_user):
            records = json.loads(request("/admin/realms/" + realm + "/users?" +
                                         urllib.parse.urlencode({"username": name, "exact": "true"}), token=admin_token))
            assert len(records) == 1 and records[0]["username"] == name
            expected_subjects[name] = records[0]["id"]
        assert len(set(expected_subjects.values())) == 2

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

        class CsrfForm(HTMLParser):
            def __init__(self):
                super().__init__()
                self.values = []
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "input" and attrs.get("name") == "csrf_token":
                    self.values.append(attrs.get("value"))

        def begin_form(agent, cookies, *, fresh=False):
            app_request("/session", client=agent, expected=401)
            body, _ = app_request("/reauthenticate" if fresh else "/", client=agent)
            assert b"Sign In with Identity" in body
            form = CsrfForm()
            form.feed(body.decode())
            assert len(form.values) == 1 and form.values[0] != csrf
            assert any(c.name == "consumer_pre" and c.secure and c.has_nonstandard_attr("HttpOnly") for c in cookies)
            return form.values[0]

        first_csrf = begin_form(browser, jar)
        app_request("/auth/identity/email", data={"csrf_token": first_csrf}, expected=403)
        second_csrf = begin_form(second, second_jar)
        assert first_csrf != second_csrf
        app_request("/auth/identity/start", data={"csrf_token": "invalid"}, expected=403)
        app_request("/auth/identity/start", data={"csrf_token": first_csrf}, request_origin="https://other.example.invalid", expected=403)
        app_request("/auth/identity/start", data={"csrf_token": first_csrf}, client=second, expected=403)

        def start(agent, value, *, alternate=False):
            route = "/auth/identity/email" if alternate else "/auth/identity/start"
            _, headers = app_request(route, data={"csrf_token": value}, client=agent, expected=303)
            target = urllib.parse.urlsplit(headers["Location"])
            assert target.scheme + "://" + target.netloc == base
            assert target.path == "/realms/" + realm + "/protocol/openid-connect/auth"
            return target

        first_target = start(browser, first_csrf)
        second_target = start(second, second_csrf)
        app_request("/auth/identity/start", data={"csrf_token": first_csrf}, expected=403)

        def authorize(agent, target, name, credential):
            form = LoginForm()
            form.feed(request(target.path + "?" + target.query, client=agent, accept="text/html").decode())
            assert form.action
            action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
            assert action.scheme + "://" + action.netloc == base and action.path.startswith("/realms/" + realm + "/login-actions/")
            _, headers = request(action.path + "?" + action.query, client=agent, accept="text/html",
                                 data={"username": name, "password": credential}, expected=302, with_headers=True)
            result = urllib.parse.urlsplit(headers["Location"])
            # Never log the redirect URL, query, code, or session identifiers.
            if result._replace(query="", fragment="").geturl() != callback or result.fragment:
                required = (result.scheme + "://" + result.netloc == base and
                            result.path == "/realms/" + realm + "/login-actions/required-action")
                raise AssertionError("Consumer authorization returned required action" if required
                                     else "Consumer authorization returned unexpected callback")
            return result.path + "?" + result.query

        first_path = authorize(browser, first_target, username, password)
        second_path = authorize(second, second_target, other_user, other_password)
        app_request(first_path, client=anonymous, expected=403)
        app_request(first_path, client=second, expected=400)
        app_request(second_path, client=browser, expected=400)
        altered = urllib.parse.parse_qs(urllib.parse.urlsplit(first_path).query)
        altered["state"] = ["invalid"]
        app_request("/callback?" + urllib.parse.urlencode(altered, doseq=True), expected=400)

        for agent, cookies, path, name in ((browser, jar, first_path, username),
                                           (second, second_jar, second_path, other_user)):
            _, headers = app_request(path, client=agent, expected=303)
            assert headers["Location"] == "/session"
            assert not any(c.name == "consumer_pre" for c in cookies)
            assert any(c.name == "consumer_session" and c.secure and c.has_nonstandard_attr("HttpOnly") for c in cookies)
            session = json.loads(app_request("/session", client=agent)[0])
            assert session == {"issuer": issuer, "sub": expected_subjects[name]}
            app_request(path, client=agent, expected=403)
        assert json.loads(app_request("/session")[0])["sub"] == expected_subjects[username]
        assert json.loads(app_request("/session", client=second)[0])["sub"] == expected_subjects[other_user]
        assert next(c.value for c in jar if c.name == "consumer_session") != next(c.value for c in second_jar if c.name == "consumer_session")
        app_request("/session", client=anonymous, expected=401)
        print("Sign In with Identity: two independent consumer accounts, maintained OIDC library discovery, PKCE, signed ID token and UserInfo validation, HTTPS sessions, cross-session CSRF/state and replay denial passed.", flush=True)

        def logout_token(agent):
            body, _ = app_request("/sign-out", client=agent)
            form = CsrfForm()
            form.feed(body.decode())
            assert len(form.values) == 1 and form.values[0]
            return form.values[0]

        # An app-local logout must revoke the server-side session, not merely
        # erase its cookie, and must leave other users and the IdP SSO intact.
        first_logout, second_logout = logout_token(browser), logout_token(second)
        assert first_logout != second_logout
        old_session = copy(next(c for c in jar if c.name == "consumer_session"))
        replay_jar = http.cookiejar.CookieJar()
        replay_jar.set_cookie(copy(old_session))
        replay_agent = new_opener(urllib.request.HTTPCookieProcessor(replay_jar))
        app_request("/sign-out", client=anonymous, expected=401)
        app_request("/sign-out", data={"csrf_token": first_logout}, client=anonymous, expected=403)
        app_request("/sign-out", data={"csrf_token": second_logout}, expected=403)
        app_request("/sign-out", data={"csrf_token": first_logout}, request_origin="https://other.example.invalid", expected=403)
        assert json.loads(app_request("/session")[0])["sub"] == expected_subjects[username]
        app_request("/sign-out", data={"csrf_token": first_logout}, expected=204)
        assert not any(c.name == "consumer_session" for c in jar)
        app_request("/session", expected=401)
        app_request("/session", client=replay_agent, expected=401)
        app_request("/sign-out", data={"csrf_token": first_logout}, client=replay_agent, expected=403)
        assert json.loads(app_request("/session", client=second)[0])["sub"] == expected_subjects[other_user]

        # Reuse the existing Identity browser session; do not enter credentials
        # again or conflate local logout with global Identity logout.
        target = start(browser, begin_form(browser, jar))
        _, headers = request(target.path + "?" + target.query, client=browser,
                             accept="text/html", expected=302, with_headers=True)
        result = urllib.parse.urlsplit(headers["Location"])
        assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
        _, headers = app_request(result.path + "?" + result.query, expected=303)
        assert headers["Location"] == "/session"
        assert json.loads(app_request("/session")[0])["sub"] == expected_subjects[username]
        assert next(c.value for c in jar if c.name == "consumer_session") != old_session.value
        app_request("/sign-out", data={"csrf_token": first_logout}, expected=403)
        app_request("/session", client=replay_agent, expected=401)
        assert json.loads(app_request("/session", client=second)[0])["sub"] == expected_subjects[other_user]
        print("Sign In with Identity: app-local logout, cross-session CSRF denial, stale session denial and SSO re-entry passed.", flush=True)

        # Reject overlapping login while an app session is active. Explicit
        # fresh authentication is a separate, server-selected transaction.
        app_request("/", expected=409)
        app_request("/reauthenticate", expected=409)
        app_request("/auth/identity/start", data={"csrf_token": first_csrf}, expected=409)
        app_request("/sign-out", data={"csrf_token": logout_token(browser)}, expected=204)
        target = start(browser, begin_form(browser, jar, fresh=True))
        query = urllib.parse.parse_qs(target.query)
        assert query.get("prompt") == ["login"] and query.get("max_age") == ["0"]
        path = authorize(browser, target, username, password)
        _, headers = app_request(path, expected=303)
        assert headers["Location"] == "/session"
        assert json.loads(app_request("/session")[0])["sub"] == expected_subjects[username]
        assert json.loads(app_request("/session", client=second)[0])["sub"] == expected_subjects[other_user]
        print("Sign In with Identity: explicit fresh authentication, library-enforced auth_time and active-session guard passed.", flush=True)

        # Verify the separate alternate route only in this synthetic realm.
        # Existing primary SSO and fresh-authentication checks remain intact.
        app_request("/options", expected=409)
        app_request("/sign-out", data={"csrf_token": logout_token(browser)}, expected=204)
        options, _ = app_request("/options")
        assert options.index(b"Sign in with Identity") < options.index(b"Sign in with email and password")
        form = CsrfForm()
        form.feed(options.decode())
        assert len(form.values) == 2 and form.values[0] == form.values[1] and form.values[0] != csrf
        alternate_csrf = form.values[0]
        route = "/auth/identity/email"
        app_request(route, data={"csrf_token": "invalid"}, expected=403)
        app_request(route, data={"csrf_token": alternate_csrf}, request_origin="https://other.example.invalid", expected=403)
        app_request(route, data={"csrf_token": alternate_csrf}, client=second, expected=409)
        app_request(route, data={"csrf_token": alternate_csrf}, client=anonymous, expected=403)
        app_request(route, data={"csrf_token": alternate_csrf, "password": "synthetic"}, expected=403)
        target = start(browser, alternate_csrf, alternate=True)
        assert urllib.parse.parse_qs(target.query).get("prompt") == ["login"]
        assert urllib.parse.parse_qs(target.query).get("max_age") == ["0"]
        app_request(route, data={"csrf_token": alternate_csrf}, expected=403)
        path = authorize(browser, target, "native@example.invalid", password)
        _, headers = app_request(path, expected=303)
        assert headers["Location"] == "/session"
        assert json.loads(app_request("/session")[0]) == {"issuer": issuer, "sub": expected_subjects[username]}
        assert json.loads(app_request("/session", client=second)[0]) == {"issuer": issuer, "sub": expected_subjects[other_user]}
        app_request(path, expected=403)
        print("Synthetic HTTPS consumer alternate sign-in: Identity-hosted email login, verified subject and independent session continuity passed.", flush=True)

        # A cancelled or failed authorization must not establish a local
        # session, reflect provider details or leave its transaction reusable.
        app_request("/sign-out", data={"csrf_token": logout_token(browser)}, expected=204)
        target = start(browser, begin_form(browser, jar))
        state = urllib.parse.parse_qs(target.query)["state"][0]
        cancelled = "/callback?" + urllib.parse.urlencode({"state": state, "iss": issuer, "error": "access_denied",
                                                           "error_description": "synthetic-untrusted-description"})
        body, _ = app_request(cancelled, expected=400)
        assert body == b"Sign-in did not complete. Start again."
        assert not any(c.name == "consumer_pre" for c in jar)
        app_request("/session", expected=401)
        app_request(cancelled, expected=403)

        target = start(browser, begin_form(browser, jar))
        state = urllib.parse.parse_qs(target.query)["state"][0]
        failed = "/callback?" + urllib.parse.urlencode({"state": state, "iss": issuer, "code": "synthetic-invalid-code"})
        body, _ = app_request(failed, expected=400)
        assert body == b"Sign-in did not complete. Start again."
        assert not any(c.name == "consumer_pre" for c in jar)
        app_request("/session", expected=401)
        app_request(failed, expected=403)

        target = start(browser, begin_form(browser, jar))
        old_state = urllib.parse.parse_qs(target.query)["state"][0]
        old_pre = copy(next(c for c in jar if c.name == "consumer_pre"))
        stale_jar = http.cookiejar.CookieJar()
        stale_jar.set_cookie(old_pre)
        stale_agent = new_opener(urllib.request.HTTPCookieProcessor(stale_jar))
        replacement_csrf = begin_form(browser, jar)
        app_request("/callback?" + urllib.parse.urlencode({"state": old_state, "error": "access_denied"}),
                    client=stale_agent, expected=403)
        target = start(browser, replacement_csrf)
        _, headers = request(target.path + "?" + target.query, client=browser,
                             accept="text/html", expected=302, with_headers=True)
        result = urllib.parse.urlsplit(headers["Location"])
        assert result._replace(query="", fragment="").geturl() == callback and not result.fragment
        _, headers = app_request(result.path + "?" + result.query, expected=303)
        assert headers["Location"] == "/session"
        assert json.loads(app_request("/session")[0])["sub"] == expected_subjects[username]
        assert json.loads(app_request("/session", client=second)[0])["sub"] == expected_subjects[other_user]
        print("Sign In with Identity: cancelled/invalid authorization recovery, stale transaction rejection and fresh SSO retry passed.", flush=True)
    finally:
        if app.poll() is None:
            app.terminate()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()
