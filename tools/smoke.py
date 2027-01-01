#!/usr/bin/env python3
"""Isolated identity server, REST, and native-client protocol qualification."""
import base64
import hashlib
import http.cookiejar
import io
import json
import os
import re
import pathlib
import secrets
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from html.parser import HTMLParser
from sso_fixture import qualify_sso
from consumer_fixture import qualify_consumer
from dynamic_consumer import qualify_dynamic
from dynamic_website import qualify_website
from mariadb_recovery import restore_database
from identity_spaces_fixture import qualify_identity_spaces
from signed_client_fixture import qualify_signed_clients
from access_token_fixture import qualify_access_tokens
from account_security_fixture import qualify_account_security
from assistant_fixture import qualify_assistant
from shield_choices_fixture import qualify_shield_choices
from shield_sign_in_fixture import qualify_shield_sign_in
from open_sync_fixture import qualify_open_sync
from ai_accounts_fixture import qualify_ai_accounts
from dav_devices_fixture import qualify_dav_devices
from support_fixture import qualify_support

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.action = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs.get("action")

def check_oauth_error(body, error):
    value = json.loads(body)
    assert value.get("error") == error and "access_token" not in value, "Unexpected OAuth error contract"

def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")

root = pathlib.Path(__file__).resolve().parents[1]
dist = root / "engines/keycloak/quarkus/dist/target"
archives = list(dist.glob("*.zip"))
assert len(archives) == 1, f"Expected one server ZIP, found {len(archives)}"
with tempfile.TemporaryDirectory(prefix="identity-smoke-") as tmp:
    work = pathlib.Path(tmp)
    with zipfile.ZipFile(archives[0]) as archive:
        names = archive.namelist()
        assert not any("keycloak-admin-ui-" in n or "keycloak-account-ui-" in n for n in names), "Excluded console artifact present"
        vendor_jars = [n for n in names if "keycloak-themes-vendor-" in n and n.endswith(".jar")]
        assert len(vendor_jars) == 1, "Expected exactly one shared theme vendor JAR"
        with zipfile.ZipFile(io.BytesIO(archive.read(vendor_jars[0]))) as vendor:
            assets = vendor.namelist()
            assert not any("/vendor/react/" in n or "/vendor/react-dom/" in n for n in assets), "Unused React console assets retained"
            assert not any("/vendor/web-crypto-shim/" in n for n in assets), "Insecure crypto fallback retained"
            for required in ("vendor/rfc4648/rfc4648.js",
                             "vendor/patternfly-v5/patternfly.min.css"):
                assert any(n.endswith(required) for n in assets), f"Required authentication asset missing: {required}"
        archive.extractall(work)
    launchers = list(work.glob("*/bin/kc.sh"))
    assert len(launchers) == 1
    server = launchers[0]
    port = 18765
    base = f"https://127.0.0.1:{port}"
    callback = "http://127.0.0.1:18766/callback"
    password = secrets.token_urlsafe(32)
    user_password = secrets.token_urlsafe(32)
    env = {k:v for k,v in os.environ.items() if not k.startswith("KC_")}
    env.update(KC_BOOTSTRAP_ADMIN_USERNAME="ci-admin", KC_BOOTSTRAP_ADMIN_PASSWORD=password)
    db_fixture = os.environ.get("IDENTITY_CI_MARIADB_PORT")
    if db_fixture is not None:
        assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        assert re.fullmatch(r"[0-9]{1,5}", db_fixture) and 1 <= int(db_fixture) <= 65535
        db_password = os.environ.pop("IDENTITY_CI_MARIADB_PASSWORD")
        recovery = {name: os.environ.pop("IDENTITY_CI_RECOVERY_" + name)
                    for name in ("SOURCE", "TARGET", "NONCE", "PORT", "PASSWORD")}
        assert len(db_password) >= 32
        env.update(KC_DB="mariadb", KC_DB_URL=f"jdbc:mariadb://127.0.0.1:{db_fixture}/identity_ci?sslMode=disable",
                   KC_DB_USERNAME="identity_ci", KC_DB_PASSWORD=db_password)
        env.pop("IDENTITY_CI_MARIADB_PASSWORD", None)
        for name in tuple(env):
            if name.startswith("IDENTITY_CI_RECOVERY_"):
                env.pop(name)

    # A fresh fixture-only certificate: validate both trust and IP SAN.
    # Never disable certificate checks or relax the server's Secure cookies.
    # It is a server's certificate, not a CA's: strict TLS libraries refuse a
    # CA certificate that a server presents as its own.
    cert, key = work / "tls.crt", work / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(cert))
    def new_opener(*handlers):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context), NoRedirect(), *handlers)
    opener = new_opener()
    def request(path, *, data=None, payload=None, token=None, expected=200, accept="application/json", client=opener, with_headers=False, method=None):
        assert path.startswith("/") and not path.startswith("//")
        headers = {"Accept": accept}
        if token:
            headers["Authorization"] = "Bearer " + token
        if data is not None:
            assert payload is None
            data = urllib.parse.urlencode(data).encode()
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with client.open(req, timeout=10) as response:
                status, body, response_headers = response.status, response.read(), response.headers
        except urllib.error.HTTPError as exc:
            with exc:
                status, body, response_headers = exc.code, exc.read(), exc.headers
        assert status in (expected if isinstance(expected, tuple) else (expected,)), (path.split("?")[0], status, expected)
        return (body, response_headers) if with_headers else body

    log = work / "server.log"
    discovery = "/realms/master/.well-known/openid-configuration"

    def start_server(output):
        return subprocess.Popen(["bash", str(server), "start-dev", "--http-host=127.0.0.1", "--http-enabled=false",
                                 f"--https-port={port}", f"--https-certificate-file={cert}",
                                 f"--https-certificate-key-file={key}"], env=env, stdout=output, stderr=subprocess.STDOUT)

    def stop_server(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.poll() not in (0, 143, -15):
            raise RuntimeError("Identity server did not stop cleanly")

    def wait_for_discovery(process):
        for _ in range(120):
            if process.poll() is not None:
                raise RuntimeError("Server exited before discovery")
            try:
                return json.loads(request(discovery))
            except (OSError, AssertionError):
                time.sleep(2)
        raise RuntimeError("Discovery timeout")

    with log.open("wb") as output:
        process = start_server(output)
        try:
            metadata = wait_for_discovery(process)
            assert metadata["issuer"] == base + "/realms/master"
            assert "S256" in metadata["code_challenge_methods_supported"]
            iframe = request("/realms/master/protocol/openid-connect/login-status-iframe.html", accept="text/html").decode()
            assert "web-crypto-shim" not in iframe and "window.isSecureContext" in iframe
            init_path = "/realms/master/protocol/openid-connect/login-status-iframe.html/init?"
            request(init_path + urllib.parse.urlencode({"client_id":"admin-cli","origin":base}), expected=204)
            request(init_path + urllib.parse.urlencode({"client_id":"admin-cli","origin":"https://untrusted.example.invalid"}), expected=403)
            request("/admin/realms", expected=401)
            request("/admin/master/console/", expected=404, accept="text/html")
            token_path = "/realms/master/protocol/openid-connect/token"
            # Legacy admin CLI direct grant is used only in the disposable fixture.
            credentials = {"grant_type":"password", "client_id":"admin-cli", "username":"ci-admin", "password":"invalid"}
            check_oauth_error(request(token_path, data=credentials, expected=400), "invalid_grant")
            credentials["password"] = password
            token = json.loads(request(token_path, data=credentials))["access_token"]
            realms = json.loads(request("/admin/realms", token=token))
            assert any(r["realm"] == "master" for r in realms)
            master = json.loads(request("/admin/realms/master", token=token))
            brand = master["displayNameHtml"]
            assert brand == '<div class="kc-logo-text"><span>GoreeCloud Identity</span></div>'
            welcome = request("/", accept="text/html").decode()
            assert "<title>Welcome to GoreeCloud Identity</title>" in welcome
            assert '<p class="kc-brand">GoreeCloud Identity</p>' in welcome
            assert "/logo.svg" not in welcome and "/background.svg" not in welcome
            favicon = (root / "engines/keycloak/themes/src/main/resources/theme/keycloak/common/resources/img/favicon.ico").read_bytes()

            def check_tab_icon(page):
                """A page must show the official icon in the browser tab, not the upstream one."""
                link, = re.findall(r'<link rel="(?:shortcut )?icon" href="([^"]+)"', page)
                # The welcome page gives a relative address, the login page an absolute one.
                icon = urllib.parse.urlsplit(urllib.parse.urljoin(base + "/", link)).path
                assert request(icon, accept="*/*") == favicon, ("Unexpected browser tab icon", link)

            check_tab_icon(welcome)
            print("Discovery, admin authentication/denial, console exclusion and text-first welcome branding passed.", flush=True)

            realm = "identity-ci"
            request("/admin/realms", token=token, expected=201, payload={
                "realm": realm, "enabled": True, "displayNameHtml": brand, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
                "loginWithEmailAllowed": True, "duplicateEmailsAllowed": False,
                "clients": [{"clientId": client_id, "enabled": True, "publicClient": True,
                             "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                             "fullScopeAllowed": False, "protocol": "openid-connect",
                             "redirectUris": [callback],
                             "defaultClientScopes": ["profile", "email", "roles"] if client_id == "native-ci" else ["profile", "email"],
                             "optionalClientScopes": [],
                             "attributes": {"pkce.code.challenge.method": "S256"},
                             "protocolMappers": [{"name": "account-api-audience", "protocol": "openid-connect",
                                                  "protocolMapper": "oidc-audience-mapper",
                                                  "config": {"included.client.audience": "account",
                                                             "access.token.claim": "true",
                                                             "introspection.token.claim": "true",
                                                             "id.token.claim": "false"}}] if client_id == "native-ci" else []}
                            for client_id in ("native-ci", "unscoped-ci")],
                "clientScopeMappings": {"account": [{"client": "native-ci", "roles": ["view-profile"]}]},
                "users": [{"username": "native-user", "enabled": True, "email": "native@example.invalid",
                           "emailVerified": True, "firstName": "Native", "lastName": "Fixture",
                           "clientRoles": {"account": ["view-profile"]},
                           "credentials": [{"type": "password", "value": user_password, "temporary": False}]}]
            })
            prefix = f"/realms/{realm}"
            request(prefix + "/account/", expected=401)
            request(prefix + "/account/", expected=404, accept="text/html")
            auth_path = prefix + "/protocol/openid-connect/auth"
            native_token = prefix + "/protocol/openid-connect/token"

            def authorize(client_id="native-ci", *, login_name="native-user"):
                verifier = secrets.token_urlsafe(48)
                state = secrets.token_urlsafe(24)
                jar = http.cookiejar.CookieJar()
                browser = new_opener(urllib.request.HTTPCookieProcessor(jar))
                query = urllib.parse.urlencode({"client_id":client_id, "response_type":"code", "scope":"openid profile email",
                    "redirect_uri":callback, "state":state, "code_challenge":challenge(verifier),
                    "code_challenge_method":"S256"})
                form = LoginForm()
                page = request(auth_path + "?" + query, accept="text/html", client=browser).decode()
                assert "GoreeCloud Identity</span>" in page, "Sanitized product display name missing"
                check_tab_icon(page)
                form.feed(page)
                assert form.action, "Browser login form missing"
                action = urllib.parse.urlsplit(urllib.parse.urljoin(base, form.action))
                assert (action.scheme, action.netloc) == ("https", f"127.0.0.1:{port}")
                assert any(c.name == "AUTH_SESSION_ID" and c.secure for c in jar), "Secure login session cookie missing"
                assert action.path.startswith(prefix + "/login-actions/")
                _, headers = request(action.path + "?" + action.query, accept="text/html", client=browser,
                    data={"username":login_name, "password":user_password}, expected=302, with_headers=True)
                location = urllib.parse.urlsplit(headers["Location"])
                assert location._replace(query="", fragment="").geturl() == callback and not location.fragment
                args = urllib.parse.parse_qs(location.query)
                assert args.get("state") == [state] and len(args.get("code", [])) == 1
                return {"grant_type":"authorization_code", "client_id":client_id, "redirect_uri":callback,
                        "code":args["code"][0], "code_verifier":verifier}

            invalid = authorize()
            invalid["code_verifier"] = secrets.token_urlsafe(48)
            check_oauth_error(request(native_token, data=invalid, expected=400), "invalid_grant")
            valid = authorize()
            tokens = json.loads(request(native_token, data=valid))
            assert tokens.get("access_token") and tokens.get("refresh_token") and tokens.get("id_token")
            user = json.loads(request(prefix + "/protocol/openid-connect/userinfo", token=tokens["access_token"]))
            assert user.get("preferred_username") == "native-user"
            # Exercise email as the login identifier through the real provider
            # form, never by passing credentials to a relying-party endpoint.
            settings = json.loads(request("/admin/realms/" + realm, token=token))
            assert settings["loginWithEmailAllowed"] is True and settings["duplicateEmailsAllowed"] is False
            by_email = json.loads(request(native_token, data=authorize(login_name="native@example.invalid")))
            email_user = json.loads(request(prefix + "/protocol/openid-connect/userinfo", token=by_email["access_token"]))
            assert email_user["sub"] == user["sub"] and email_user["preferred_username"] == "native-user"
            print("Identity-hosted email/password form login resolved the same synthetic account.", flush=True)
            # A successful login alone does not authorize this resource.
            unscoped = json.loads(request(native_token, data=authorize("unscoped-ci")))
            request(prefix + "/account/", token=unscoped["access_token"], expected=401)
            account = json.loads(request(prefix + "/account/", token=tokens["access_token"]))
            assert account.get("username") == "native-user"
            request("/admin/realms", token=tokens["access_token"], expected=401)
            refreshed = json.loads(request(native_token, data={"grant_type":"refresh_token","client_id":"native-ci","refresh_token":tokens["refresh_token"]}))
            assert refreshed.get("access_token") and refreshed.get("refresh_token")
            assert refreshed["refresh_token"] != tokens["refresh_token"], "Refresh token must rotate"
            # A legitimate second rotation must succeed; replay of the original token must fail.
            rotated = json.loads(request(native_token, data={"grant_type":"refresh_token",
                "client_id":"native-ci","refresh_token":refreshed["refresh_token"]}))
            assert rotated.get("refresh_token") and rotated["refresh_token"] != refreshed["refresh_token"]
            check_oauth_error(request(native_token, data={"grant_type":"refresh_token","client_id":"native-ci",
                "refresh_token":tokens["refresh_token"]}, expected=400), "invalid_grant")
            check_oauth_error(request(native_token, data=valid, expected=400), "invalid_grant")

            # Exercise the public-client RFC 7009 endpoint with a fresh independent session.
            revocable = json.loads(request(native_token, data=authorize()))
            revoke_path = prefix + "/protocol/openid-connect/revoke"
            revoke_data = {"client_id":"native-ci","token":revocable["refresh_token"],"token_type_hint":"refresh_token"}
            request(revoke_path, data=revoke_data)
            check_oauth_error(request(native_token, data={"grant_type":"refresh_token","client_id":"native-ci",
                "refresh_token":revocable["refresh_token"]}, expected=400), "invalid_grant")
            request(revoke_path, data=revoke_data)

            qualify_sso(request, new_opener, LoginForm, challenge, base, realm, token, "native-user", user_password)
            qualify_consumer(request, new_opener, LoginForm, base, realm, token, "native-user", user_password, cert, key)
            qualify_dynamic(request, new_opener, LoginForm, base, realm, token, "native-user", user_password, cert)
            qualify_website(request, new_opener, LoginForm, base, realm, token, "native-user", user_password, cert, key)
            qualify_identity_spaces(request, new_opener, LoginForm, challenge, base, token)
            # Default admin tokens last one minute, so longer stages request their own.
            fresh_token = lambda: json.loads(request(token_path, data=credentials))["access_token"]
            qualify_account_security(request, base, challenge, fresh_token, cert)
            qualify_assistant(request, base, challenge, fresh_token, cert)
            qualify_signed_clients(request, base, fresh_token, cert)
            qualify_access_tokens(request, new_opener, LoginForm, challenge, base, fresh_token, cert)
            qualify_shield_choices(request, new_opener, LoginForm, challenge, base, fresh_token, cert)
            qualify_shield_sign_in(request, new_opener, LoginForm, base, fresh_token, cert, key)
            qualify_open_sync(request, new_opener, LoginForm, challenge, base, fresh_token, cert, key)
            qualify_dav_devices(request, new_opener, LoginForm, challenge, base, fresh_token, cert)
            qualify_ai_accounts(request, new_opener, LoginForm, challenge, base, fresh_token, cert)
            qualify_support(request, new_opener, LoginForm, challenge, base, fresh_token, cert)
            token = fresh_token()

            # Administrative logout must revoke all of the user's server-side sessions,
            # not merely clear a single browser cookie.
            session_a = json.loads(request(native_token, data=authorize()))
            session_b = json.loads(request(native_token, data=authorize()))
            users = json.loads(request("/admin/realms/" + realm + "/users?username=native-user&exact=true", token=token))
            assert len(users) == 1 and users[0]["username"] == "native-user"
            logout_path = "/admin/realms/" + realm + "/users/" + urllib.parse.quote(users[0]["id"], safe="") + "/logout"
            request(logout_path, token=token, data={}, expected=204)
            for revoked in (session_a, session_b):
                check_oauth_error(request(native_token, data={"grant_type":"refresh_token","client_id":"native-ci",
                    "refresh_token":revoked["refresh_token"]}, expected=400), "invalid_grant")
                request(prefix + "/protocol/openid-connect/userinfo", token=revoked["access_token"], expected=401)
            # JWT-only relying parties need their own expiry/revocation enforcement;
            # this verifies online Identity endpoints, not instant global JWT invalidation.
            print("Refresh rotation and replay denial, RFC 7009 revocation, and administrative multi-session logout passed.", flush=True)
            print("Browser login, PKCE S256, wrong verifier and code replay denial, userinfo, account REST with explicit audience/role, missing-audience denial, refresh and admin isolation passed.", flush=True)
            if db_fixture is not None:
                # Restart the same distribution against the isolated relational database.
                # Existing realm, users and client configuration must survive a clean stop.
                stop_server(process)
                env.pop("KC_BOOTSTRAP_ADMIN_USERNAME", None)
                env.pop("KC_BOOTSTRAP_ADMIN_PASSWORD", None)
                process = start_server(output)
                assert wait_for_discovery(process)["issuer"] == base + "/realms/master"
                fresh_admin = json.loads(request(token_path, data=credentials))["access_token"]
                persisted = json.loads(request("/admin/realms/" + realm, token=fresh_admin))
                assert persisted["realm"] == realm and persisted["enabled"]
                fresh_tokens = json.loads(request(native_token, data=authorize()))
                assert fresh_tokens.get("access_token")
                persisted_account = json.loads(request(prefix + "/account/", token=fresh_tokens["access_token"]))
                assert persisted_account["username"] == "native-user"
                print("MariaDB realm, native user, client and account access persisted across Identity restart.", flush=True)

                # Capture nonsecret identity and signing-key evidence before a
                # clean stop. Restore into a distinct, empty synthetic DB.
                def recovery_state(admin):
                    realm_record = json.loads(request("/admin/realms/" + realm, token=admin))
                    account_records = json.loads(request("/admin/realms/" + realm + "/users?username=native-user&exact=true", token=admin))
                    client_records = json.loads(request("/admin/realms/" + realm + "/clients?clientId=native-ci", token=admin))
                    assert len(account_records) == len(client_records) == 1
                    assert account_records[0]["username"] == "native-user"
                    assert client_records[0]["clientId"] == "native-ci"
                    keys = json.loads(request(prefix + "/protocol/openid-connect/certs"))["keys"]
                    signing = sorted((k["kid"], k["n"], k["e"]) for k in keys if k.get("kty") == "RSA" and k.get("use") == "sig")
                    assert signing
                    return (realm_record["id"], account_records[0]["id"], client_records[0]["id"], signing)

                expected_state = recovery_state(fresh_admin)
                stop_server(process)
                target_port = recovery["PORT"]
                target_password = recovery["PASSWORD"]
                assert re.fullmatch(r"[0-9]{1,5}", target_port) and len(target_password) >= 32
                restore_database(work, recovery["SOURCE"],
                                 recovery["TARGET"], recovery["NONCE"],
                                 db_fixture, target_port)
                env.update(KC_DB_URL=f"jdbc:mariadb://127.0.0.1:{target_port}/identity_ci?sslMode=disable",
                           KC_DB_PASSWORD=target_password)
                process = start_server(output)
                assert wait_for_discovery(process)["issuer"] == base + "/realms/master"
                restored_admin = json.loads(request(token_path, data=credentials))["access_token"]
                assert recovery_state(restored_admin) == expected_state
                recovered = json.loads(request(native_token, data=authorize()))
                recovered_user = json.loads(request(prefix + "/protocol/openid-connect/userinfo", token=recovered["access_token"]))
                assert recovered_user["sub"] == expected_state[1]
                recovered_account = json.loads(request(prefix + "/account/", token=recovered["access_token"]))
                assert recovered_account["username"] == "native-user"
                request(prefix + "/account/", expected=401)
                print("MariaDB logical backup and isolated restore: realm, user, client, signing keys and fresh native account access verified.", flush=True)
        except BaseException:
            # Show what the engine itself reported. It logs no password, token or key.
            output.flush()
            reported = [line[:400] for line in log.read_text(errors="replace").splitlines() if " ERROR " in line or line.startswith("Caused by")]
            print("Engine errors before the failure:", *(reported[-20:] or ["none"]), sep="\n  ", flush=True)
            raise
        finally:
            stop_server(process)
