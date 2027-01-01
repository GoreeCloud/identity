"""Disposable check of an outside assistant that works with one service for its owner, as Claude does with Mesh.

Synthetic people only. Never provisions a live realm, client or account.
"""
import base64
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "integrations/oidc"), str(ROOT / "integrations/accounts"), str(ROOT / "deploy")]
import identity as installer
from access_token_fixture import payload, test_service
from service_access import build_assistant_client, build_permission
from space_security import FORMS, PROOF, build_space

SPACE, CLIENT, CALLBACK, OTHER = "identity-assistant-ci", "mesh-claude", "https://assistant.example.org/callback", "https://assistant.example.org/other"
LABEL = "Outside assistant: "
FORM, CODE, APPROVE = "#kc-form-login", "[name=recoveryCodeInput]", "#kc-oauth"
NEW_PASSWORD, NEW_PASSKEY, NEW_CODES = "#kc-passwd-update-form", "#registerWebAuthn", "#kc-recovery-codes-list"
ONE_CODE = re.compile(r"\b[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b")
PERMISSIONS = {"mesh.read": ("Look things up", "Read what Mesh can reach"), "mesh.act": ("Make changes", "Only what you have already allowed")}


@contextmanager
def mesh_gateway_check(binary, cert, issuer, introspection, secret, subject):
    """Run the exact pinned Gateway on a private socket, against this synthetic Identity."""
    parsed = urllib.parse.urlsplit(issuer)
    assert parsed.scheme == "https" and parsed.hostname in {"localhost", "127.0.0.1"}
    assert introspection == issuer + "/protocol/openid-connect/token/introspect"
    binary = Path(binary).resolve(strict=True)
    cert = Path(cert).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="identity-mesh-") as directory:
        folder = Path(directory)
        sock, credential, config = folder / "mesh.sock", folder / "client.secret", folder / "mesh.json"
        credential.touch(mode=0o600, exist_ok=False)
        credential.write_text(secret + "\n", encoding="utf-8")
        config.touch(mode=0o600, exist_ok=False)
        config.write_text(json.dumps({
            # No real tools or grants. The Gateway can start only this inert local program.
            "services": [{"name": "fixture", "command": ["/bin/false"], "env": [], "tools": {}}],
            "http": {"listen": "unix:" + str(sock), "resource": "https://mesh.example.org/mcp",
                     "issuer": issuer, "introspection_url": introspection, "client_id": CLIENT,
                     "client_secret_file": str(credential), "subject": subject, "scope": "mesh.read",
                     "act_scope": "mesh.act", "require_mfa": True, "mfa_days": 14,
                     "mfa_file": str(folder / "sign-ins.json")},
        }), encoding="utf-8")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(folder), "SSL_CERT_FILE": str(cert),
               "SSL_CERT_DIR": str(folder)}
        process = subprocess.Popen([str(binary), "-config", str(config), "-http"], cwd=folder, env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 12
            while not sock.is_socket():
                assert process.poll() is None, "Mesh Gateway exited before opening its fixture socket"
                assert time.monotonic() < deadline, "Mesh Gateway did not open its fixture socket"
                time.sleep(0.05)

            class LocalHTTP(http.client.HTTPConnection):
                def connect(self):
                    self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.sock.settimeout(self.timeout)
                    self.sock.connect(str(sock))

            def ask(method, path, body=None, headers=None):
                c = LocalHTTP("mesh.example.org", timeout=10)
                try:
                    c.request(method, path, body, headers or {})
                    response = c.getresponse()
                    raw = response.read(65537)
                    assert len(raw) <= 65536, "Oversized fixture reply"
                    return response.status, raw
                finally:
                    c.close()

            status, raw = ask("GET", "/.well-known/oauth-protected-resource/mcp")
            assert status == 200 and json.loads(raw)["authorization_servers"] == [issuer]
            version = "2026-07-28"
            frame = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": version,
                                                     "io.modelcontextprotocol/clientCapabilities": {}}}})
            def answer(token):
                status, raw = ask("POST", "/mcp", frame, {
                    "Authorization": "Bearer " + token, "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version,
                    "Mcp-Method": "tools/list"})
                if status == 200:
                    result = json.loads(raw)
                    assert result.get("id") == 1 and "tools" in result.get("result", {}), "No real tool-list reply"
                return status

            yield answer
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def qualify_assistant(request, base, challenge, fresh_admin, cert, service_check=None, more=None, look=None):
    """service_check(issuer, introspection, secret, subject) yields a function that gives a real service's answer to a token."""
    binary = os.environ.get("IDENTITY_CI_MESH_GATEWAY")
    if binary and service_check is None:
        service_check = lambda issuer, introspection, secret, subject: mesh_gateway_check(binary, cert, issuer, introspection, secret, subject)
    site = base.replace("127.0.0.1", "localhost")
    endpoint = "/realms/" + SPACE + "/protocol/openid-connect/"
    secret = secrets.token_urlsafe(48)

    def admin(path="", **kwargs):
        return request("/admin/realms/" + SPACE + path, token=fresh_admin(), **kwargs)

    # As an installation from before the step that notes a second factor. The upgrade then adds that step.
    wanted = build_space(SPACE, "localhost", "GoreeCloud Identity test")
    older = json.loads(json.dumps(wanted))
    older["authenticationFlows"] = [f for f in older["authenticationFlows"] if f["alias"] != PROOF]
    forms, = [f for f in older["authenticationFlows"] if f["alias"] == FORMS]
    forms["authenticationExecutions"] = [s for s in forms["authenticationExecutions"] if s.get("flowAlias") != PROOF]
    older["authenticatorConfig"] = older["authenticatorConfig"][:1]
    request("/admin/realms", token=fresh_admin(), expected=201, payload={**older, "enabled": True, "attributes": {"frontendUrl": site}, **(more or {})})

    class Upgrade:
        def __call__(self, path, **kwargs):
            return request("/admin/realms" + path, token=fresh_admin(), **kwargs)

        def get(self, path):
            return json.loads(self("/" + SPACE + path))

    with patch.object(installer, "SPACE", SPACE), patch.object(installer, "rules", lambda: wanted):
        noted = [name for name in installer.differences(Upgrade()) if name.startswith("browserFlow")]
        assert noted == ["browserFlow steps", "browserFlow step settings"], noted
        assert installer.note_second_factor(Upgrade(), wanted)
        assert installer.differences(Upgrade()) == [], installer.differences(Upgrade())
        assert not installer.note_second_factor(Upgrade(), wanted), "Added twice"
    print(LABEL + "an upgrade adds the step that notes a second factor, once and exactly as in the rules.", flush=True)
    for place, (name, words) in enumerate(PERMISSIONS.items(), 1):
        admin("/client-scopes", expected=201, payload=build_permission(name, *words, place))
    record = build_assistant_client(CLIENT, CALLBACK, list(PERMISSIONS), 13, "Mesh", "about two weeks")
    admin("/clients", expected=201, payload={**record, "name": "Claude", "enabled": True, "secret": secret})

    def add_person(name, password, temporary=True):
        admin("/users", expected=201, payload={"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
              "firstName": "Assistant", "lastName": "Fixture", "credentials": [{"type": "password", "value": password, "temporary": temporary}]})
        found, = json.loads(admin("/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        return found["id"]

    def token(form, expected=200, word=secret):
        return json.loads(request(endpoint + "token", expected=expected, data={"client_id": CLIENT, "client_secret": word, **form}))

    def ask_about(value):
        return json.loads(request(endpoint + "token/introspect", data={"client_id": CLIENT, "client_secret": secret, "token": value}))

    with test_service(["node", str(ROOT / "tools/sign-in-browser.mjs")], {"callback": CALLBACK}, cert) as service:
        def ask(action, name, **values):
            answer = service.ask({"do": action, "name": name, **values})
            assert "error" not in answer, (action, name, values.get("selector"), answer)
            return answer

        def start(name, scope="mesh.read mesh.act", **more):
            verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
            query = {"client_id": CLIENT, "response_type": "code", "scope": scope, "redirect_uri": CALLBACK, "state": state,
                     "resource": "https://mesh.example.org/mcp", "code_challenge": challenge(verifier), "code_challenge_method": "S256", **more}
            ask("go", name, url=site + endpoint + "auth?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None}))
            return verifier, state

        def returned(name, trip):
            seen = ask("wait", name)
            assert "landed" in seen, seen
            answer = urllib.parse.parse_qs(urllib.parse.urlsplit(seen["landed"]).query)
            assert answer["state"] == [trip[1]], answer
            return answer

        def finish(name, trip, **more):
            return token({"grant_type": "authorization_code", "redirect_uri": CALLBACK, "code": returned(name, trip)["code"][0], "code_verifier": trip[0], **more})

        def on(name, selector):
            seen = ask("wait", name, selector=selector)
            assert "landed" not in seen and "timeout" not in seen, (selector, seen)
            return seen["text"]

        def press(name, selector, fields=None, text=None):
            ask("press", name, selector=selector, fields=fields or {}, **({"text": text} if text else {}))

        def password(name, who, value):
            on(name, FORM)
            press(name, "#kc-login", {"#username": who, "#password": value})

        def approve(name):
            shown = on(name, APPROVE)
            if look:
                look(ask, name)
            press(name, APPROVE + " [name=accept]")
            return shown

        temporary, chosen = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        subject = add_person("alex", temporary)
        # A first sign-in: a password alone, and then the set-up of the rest.
        ask("open", "home", device=True)
        trip = start("home")
        password("home", "alex", temporary)
        on("home", NEW_PASSWORD)
        press("home", NEW_PASSWORD + " [type=submit]", {"[name=password-new]": chosen, "[name=password-confirm]": chosen})
        on("home", NEW_PASSKEY)
        press("home", NEW_PASSKEY)
        codes = ONE_CODE.findall(on("home", NEW_CODES))
        press("home", "#kcRecoveryCodesConfirmationCheck")
        press("home", "#saveRecoveryAuthnCodesBtn")
        shown = approve("home")
        assert all(title in shown and text in shown for title, text in PERMISSIONS.values()) and shown.index("Look things up") < shown.index("Make changes"), shown
        first = finish("home", trip)

        ask("open", "passkey", like="home")
        by_passkey = finish("passkey", start("passkey"))
        ask("open", "borrowed")
        trip = start("borrowed")
        password("borrowed", "alex", chosen)
        on("borrowed", "#try-another-way")
        press("borrowed", "#try-another-way")
        on("borrowed", "#kc-select-credential-form")
        press("borrowed", "[role=button]", text="ecovery")
        number = int(re.search(r"#(\d+)", on("borrowed", CODE))[1])
        press("borrowed", "#kc-recovery-code-login-form [type=submit]", {CODE: codes[number - 1]})
        by_code = finish("borrowed", trip)
        only_read = finish("passkey", start("passkey", scope="mesh.read"))

        # Somebody whose account has a password and nothing else, which the rules do not allow for people.
        weak = secrets.token_urlsafe(24)
        other = add_person("blair", weak, temporary=False)
        person = json.loads(admin("/users/" + other))
        admin("/users/" + other, method="PUT", expected=204, payload={**person, "requiredActions": []})
        ask("open", "weak")
        trip = start("weak")
        password("weak", "blair", weak)
        approve("weak")
        without = finish("weak", trip)

        claims = {name: payload(t["access_token"]) for name, t in
                  (("first", first), ("passkey", by_passkey), ("code", by_code), ("read", only_read), ("without", without))}
        assert {name: c.get("amr") or [] for name, c in claims.items()} == {
            "first": [], "passkey": ["mfa"], "code": ["mfa"], "read": ["mfa"], "without": []}, claims
        for c in claims.values():
            assert c["aud"] == CLIENT and c["client_id"] == CLIENT and c["exp"] - c["iat"] <= 300, c
            assert not {"email", "name", "preferred_username", "realm_access", "resource_access"} & set(c), sorted(c)
        assert "mesh.act" in claims["passkey"]["scope"].split() and "mesh.act" not in claims["read"]["scope"].split()
        known = ask_about(by_passkey["access_token"])
        assert (known["active"], known["sub"], known["aud"], known["client_id"]) == (True, subject, CLIENT, CLIENT) and "amr" not in known, known
        print(LABEL + "a passkey, or a password with a recovery code, is noted as a second factor. A password alone and a first sign-in are not.", flush=True)

        # The approval page can say no, and an answer goes to one address only.
        ask("open", "no", like="home")
        trip = start("no", prompt="consent")
        on("no", APPROVE)
        press("no", APPROVE + " [name=cancel]")
        assert returned("no", trip)["error"] == ["access_denied"]
        for wrong in ({"redirect_uri": OTHER}, {"code_challenge": None, "code_challenge_method": None}):
            ask("open", "wrong" + str(len(wrong)), like="home")
            start("wrong" + str(len(wrong)), **wrong)
            seen = ask("wait", "wrong" + str(len(wrong)), selector="#never", seconds=3)
            assert "code=" not in seen.get("landed", ""), seen
        trip = start("passkey")
        code = returned("passkey", trip)["code"][0]
        form = {"grant_type": "authorization_code", "redirect_uri": CALLBACK, "code": code, "code_verifier": trip[0]}
        token(form, expected=401, word="wrong")
        token({**form, "code_verifier": secrets.token_urlsafe(48)}, expected=400)
        print(LABEL + "saying no, another address, a request without PKCE and a wrong secret give nothing.", flush=True)

        # It stays signed in without the browser, and the proof stays too.
        # The engine usually ends the browser's own session as soon as the assistant is connected.
        admin("/sessions/" + payload(by_passkey["access_token"])["sid"], method="DELETE", expected=(204, 404))
        renewed = token({"grant_type": "refresh_token", "refresh_token": by_passkey["refresh_token"]})
        refreshed = payload(renewed["access_token"])
        assert refreshed["amr"] == ["mfa"] and "mesh.act" in refreshed["scope"].split()
        assert refreshed["aud"] == CLIENT and refreshed["client_id"] == CLIENT and refreshed["exp"] - refreshed["iat"] <= 300, refreshed
        renewed = token({"grant_type": "refresh_token", "refresh_token": renewed["refresh_token"]})
        refreshed = payload(renewed["access_token"])
        assert refreshed["aud"] == CLIENT and refreshed["client_id"] == CLIENT and refreshed["exp"] - refreshed["iat"] <= 300, refreshed
        assert ask_about(renewed["access_token"])["active"]
        # A key that is used twice may be stolen. That ends this sign-in, and no other.
        token({"grant_type": "refresh_token", "refresh_token": by_passkey["refresh_token"]}, expected=400)
        token({"grant_type": "refresh_token", "refresh_token": renewed["refresh_token"]}, expected=400)
        assert not ask_about(renewed["access_token"])["active"]
        renewed = token({"grant_type": "refresh_token", "refresh_token": by_code["refresh_token"]})
        assert payload(renewed["access_token"])["amr"] == ["mfa"]
        print(LABEL + "it stays signed in without the browser. A key to new tokens that is used twice ends that sign-in, and no other.", flush=True)

        if service_check:
            with service_check(site + "/realms/" + SPACE, site + endpoint + "token/introspect", secret, subject) as answers:
                seen = {name: answers(t["access_token"]) for name, t in (("renewed", renewed), ("read", only_read), ("first", first), ("without", without))}
                assert seen == {"renewed": 200, "read": 200, "first": 401, "without": 403}, seen
                assert answers("not.a.token") == 401
                print(LABEL + "the real service accepts the owner with a second factor and refuses everybody else.", flush=True)
                live, = [c for c in json.loads(admin("/clients?clientId=" + CLIENT))]
                # The end of the approved time, brought forward.
                admin("/clients/" + live["id"], method="PUT", expected=204, payload={**live, "attributes": {**live["attributes"], "client.offline.session.max.lifespan": "1"}})
                time.sleep(2)
                ended = token({"grant_type": "refresh_token", "refresh_token": renewed["refresh_token"]}, expected=400)
                assert ended["error"] == "invalid_grant", ended
                assert answers(renewed["access_token"]) == 401
                admin("/clients/" + live["id"], method="PUT", expected=204, payload=live)
                ask("open", "back", like="home")
                again = finish("back", start("back"))
                assert answers(again["access_token"]) == 200
                print(LABEL + "at the end of the approved time it is signed out for good, and one new sign-in works at once.", flush=True)
                # The owner takes the approval back.
                admin("/users/" + subject + "/consents/" + CLIENT, method="DELETE", expected=204)
                token({"grant_type": "refresh_token", "refresh_token": again["refresh_token"]}, expected=400)
                assert answers(again["access_token"]) == 401
                print(LABEL + "taking the approval back ends it on the next request.", flush=True)
                ask("open", "last", like="home")
                trip = start("last")
                approve("last")
                last = finish("last", trip)
                assert answers(last["access_token"]) == 200
                admin("/users/" + subject + "/logout", data={}, expected=204)
                token({"grant_type": "refresh_token", "refresh_token": last["refresh_token"]}, expected=400)
                assert answers(last["access_token"]) == 401
                print(LABEL + "an administrator who signs the person out everywhere also ends it on the next request.", flush=True)
