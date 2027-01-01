import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from service_access import api_id, build_account_page, build_account_phone, build_assistant_client, build_permission, build_api, build_browser_app, build_operator_client, build_person_client, build_phone_app, build_phone_part, build_program_part, build_scope, build_service_client

SCOPE = "mesh.status.read"
CALLBACK = "http://127.0.0.1:18772/callback"
# Public halves of two throwaway keys. The private halves were never saved.
KEYS = [{"alg": "ES256", "crv": "P-256", "kid": "MBre3tAh_HitI8SzUbzA2KISfZuhKzvQ0J4LF_MEbtc", "kty": "EC", "use": "sig", "x": "f3bQEgMwX8vdwKCxG1l-PCERTdKzlQmfxllfrKVTT_c", "y": "E_ZniCQb7w3BPIU3mZr-2HM5zXvCRZ99JWKtDDxLebE"},
        {"alg": "ES256", "crv": "P-256", "kid": "he6p_BJzsQi3Vnc3oXv2ZzTAOcrBC9YcSfOEU2AcoZ4", "kty": "EC", "use": "sig", "x": "2aNsI9G_veJfDTXBoTw-ATACaY28-50iVPe5ZaanWJA", "y": "faIEq0imTsI6qcwROnmM3-OIzI9-8Rf-P4XlQaJuR5Q"}]


class ServiceAccessTests(unittest.TestCase):
    def test_operator_signs_in_only_with_a_key(self):
        operator = build_operator_client("an-operator", {"keys": KEYS[:1]})
        self.assertEqual(operator["clientAuthenticatorType"], "client-jwt")
        self.assertTrue(operator["serviceAccountsEnabled"])
        for key in ("enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled", "implicitFlowEnabled", "fullScopeAllowed"):
            self.assertIs(operator[key], False, key)
        self.assertEqual(operator["redirectUris"], [])
        self.assertIn("kc-admin-api", operator["defaultClientScopes"])
        self.assertEqual(operator["attributes"]["access.token.lifespan"], "300")
        for keys in (None, {"keys": []}, {"keys": [{**KEYS[0], "d": "private"}]}):
            with self.assertRaises(ValueError):
                build_operator_client("an-operator", keys)

    def test_assistant_is_bound_to_one_address_and_a_fixed_time(self):
        good = ("mesh-claude", "https://assistant.example.org/callback", ["mesh.read", "mesh.act"], 30, "Mesh", "30 days")
        client = build_assistant_client(*good)
        for key in ("enabled", "publicClient", "directAccessGrantsEnabled", "implicitFlowEnabled", "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertIs(client[key], False, key)
        self.assertIs(client["consentRequired"], True)
        self.assertEqual((client["redirectUris"], client["webOrigins"], client["clientAuthenticatorType"]), ([good[1]], [], "client-secret"))
        self.assertNotIn("secret", client)
        self.assertEqual((client["defaultClientScopes"], client["optionalClientScopes"]), (["basic", "offline_access"], good[2]))
        attributes = client["attributes"]
        self.assertEqual(attributes["pkce.code.challenge.method"], "S256")
        self.assertEqual(attributes["client.offline.session.max.lifespan"], str(30 * 86400))
        self.assertEqual(attributes["access.token.lifespan"], "300")
        self.assertEqual((attributes["approval.service"], attributes["approval.stays"]), ("Mesh", "30 days"))
        mappers = {m["protocolMapper"]: m["config"] for m in client["protocolMappers"]}
        self.assertEqual(set(mappers), {"oidc-hardcoded-claim-mapper", "oidc-audience-mapper", "oidc-amr-mapper"})
        self.assertEqual(mappers["oidc-audience-mapper"]["included.client.audience"], "mesh-claude")
        for at, bad in ((0, "mesh-api"), (0, "account"), (1, "https://assistant.example.org/*"), (1, "http://assistant.example.org/callback"),
                        (2, []), (2, ["mesh.read"] * 2), (2, ["mesh"]), (2, "mesh.read"), (2, ["offline_access"]),
                        (3, 0), (3, 91), (3, True), (3, None), (3, 1.5), (4, ""), (4, "<b>"), (5, "${x}"), (5, None)):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_assistant_client(*good[:at], bad, *good[at + 1:])

    def test_the_proof_of_a_second_factor_outlasts_every_assistant(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "accounts"))
        from space_security import PROOF_SECONDS
        from service_access import MAX_ASSISTANT_DAYS
        self.assertGreater(PROOF_SECONDS, MAX_ASSISTANT_DAYS * 86400)

    def test_permission_says_what_it_allows(self):
        permission = build_permission("mesh.read", "Look things up", "Read what Mesh can reach")
        self.assertEqual(permission["attributes"]["consent.screen.text"], "Look things up|Read what Mesh can reach")
        self.assertEqual(permission["attributes"]["display.on.consent.screen"], "true")
        for bad in (("mesh", "x", "x"), ("mesh.read.all", "x", "x"), ("Mesh.read", "x", "x"), ("mesh.read", "", "x"), ("mesh.read", "x", "<b>"), ("mesh.read", "x|y", "x"), ("mesh.read", "x", "${x}"), ("mesh.read", "x", None), ("mesh.read", "x", "x", 0), ("mesh.read", "x", "x", True)):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_permission(*bad)

    def test_api_cannot_obtain_tokens(self):
        api = build_api("mesh")
        self.assertEqual(api["clientId"], "mesh-api")
        for key in ("enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled",
                    "implicitFlowEnabled", "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertIs(api[key], False, key)
        self.assertEqual(api["defaultClientScopes"] + api["optionalClientScopes"] + api["redirectUris"], [])

    def test_forwarding_is_opt_in_and_narrow(self):
        plain, api = build_api("mesh"), build_api("mesh", ["wardveil.status.read"])
        self.assertFalse(any("exchange" in key for key in plain["attributes"]))
        self.assertNotIn("protocolMappers", plain)
        for key in ("enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled",
                    "implicitFlowEnabled", "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertIs(api[key], False, key)
        self.assertEqual(api["optionalClientScopes"], ["wardveil.status.read"])
        attributes = api["attributes"]
        self.assertEqual(attributes["standard.token.exchange.enabled"], "true")
        self.assertEqual(attributes["standard.token.exchange.enableRefreshRequestedTokenType"], "NO")
        self.assertEqual(attributes["standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration"], "false")
        self.assertEqual(attributes["access.token.header.type.rfc9068"], "true")
        self.assertEqual(attributes["access.token.lifespan"], "300")
        self.assertEqual(api["protocolMappers"][0]["config"]["claim.value"], "mesh-api")
        for bad in (["mesh.status.read"], ["wardveil.status.read", "mesh.status.read"], ["wardveil.*.read"],
                    ["wardveil.status.write"], ["wardveil.status.read"] * 2, "wardveil.status.read"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_api("mesh", bad)

    def test_scope_names_exactly_its_own_service(self):
        record = build_scope(SCOPE)
        self.assertEqual(len(record["protocolMappers"]), 1)
        config = record["protocolMappers"][0]["config"]
        self.assertEqual(config["included.client.audience"], "mesh-api")
        self.assertEqual(config["id.token.claim"], "false")
        self.assertEqual(record["attributes"]["include.in.token.scope"], "true")

    def test_caller_types_never_overlap(self):
        person = build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE])
        service = build_service_client("relay-worker", [SCOPE])
        self.assertTrue(person["standardFlowEnabled"] and not person["serviceAccountsEnabled"])
        self.assertTrue(service["serviceAccountsEnabled"] and not service["standardFlowEnabled"])
        self.assertFalse(service["publicClient"])
        for client in (person, service):
            self.assertFalse(client["enabled"] or client["fullScopeAllowed"] or client["directAccessGrantsEnabled"]
                             or client["implicitFlowEnabled"])
            self.assertNotIn("secret", client)
            # A scope is granted only when asked for, so a plain sign-in reaches no service.
            self.assertEqual(client["defaultClientScopes"], ["basic"])
            self.assertEqual(client["optionalClientScopes"], [SCOPE])
            self.assertEqual(client["attributes"]["access.token.header.type.rfc9068"], "true")
            self.assertEqual(client["attributes"]["access.token.signed.response.alg"], "RS256")
            self.assertEqual(client["attributes"]["access.token.lifespan"], "300")
        self.assertEqual(person["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(person["protocolMappers"][0]["config"]["claim.value"], "mesh-desktop")

    def test_a_key_replaces_the_shared_secret(self):
        for plain, signed in ((build_api("mesh"), build_api("mesh", public_keys={"keys": KEYS[:1]})),
                              (build_service_client("relay-worker", [SCOPE]),
                               build_service_client("relay-worker", [SCOPE], {"keys": KEYS}))):
            self.assertEqual(plain["clientAuthenticatorType"], "client-secret")
            self.assertFalse(any("jwks" in key or "auth.signing" in key for key in plain["attributes"]))
            self.assertEqual(signed["clientAuthenticatorType"], "client-jwt")
            attributes = signed["attributes"]
            self.assertEqual((attributes["use.jwks.string"], attributes["use.jwks.url"]), ("true", "false"))
            self.assertEqual(attributes["token.endpoint.auth.signing.alg"], "ES256")
            self.assertEqual(attributes["token.endpoint.auth.signing.max.exp"], "60")
            self.assertIn(json.loads(attributes["jwks.string"])["keys"], (KEYS[:1], KEYS))
            # Nothing else about the client changes.
            for field in set(plain) - {"clientAuthenticatorType", "attributes"}:
                self.assertEqual(plain[field], signed[field], field)
            self.assertEqual({k: v for k, v in attributes.items() if k in plain["attributes"]}, plain["attributes"])
            self.assertNotIn("secret", signed)

    def test_only_an_app_with_its_own_server_can_use_a_key(self):
        site = "https://shield.example.invalid/callback"
        plain = build_person_client("shield-web", "web", site, [SCOPE])
        signed = build_person_client("shield-web", "web", site, [SCOPE], public_keys={"keys": KEYS[:1]})
        self.assertEqual((plain["clientAuthenticatorType"], signed["clientAuthenticatorType"]), ("client-secret", "client-jwt"))
        self.assertEqual(json.loads(signed["attributes"]["jwks.string"])["keys"], KEYS[:1])
        self.assertFalse(signed["publicClient"])
        for field in set(plain) - {"clientAuthenticatorType", "attributes"}:
            self.assertEqual(plain[field], signed[field], field)
        self.assertEqual({k: v for k, v in signed["attributes"].items() if k in plain["attributes"]}, plain["attributes"])
        for bad in ("native", "Web", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_person_client("shield-web", bad, CALLBACK, [SCOPE], public_keys={"keys": KEYS[:1]})
        with self.assertRaises(ValueError):
            build_person_client("shield-web", "web", site, [SCOPE], public_keys={"keys": [{**KEYS[0], "d": KEYS[0]["x"]}]})

    def test_only_public_signing_keys_are_registered(self):
        one = KEYS[0]
        without = {k: v for k, v in one.items() if k != "kid"}
        # A wrong coordinate is refused even when the key ID matches it.
        short = {**one, "x": one["x"][:-2]}
        named = '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (short["x"], short["y"])
        short["kid"] = base64.urlsafe_b64encode(hashlib.sha256(named.encode()).digest()).decode().rstrip("=")
        for bad in ({}, [], "", {"keys": []}, {"keys": [one, one]}, {"keys": KEYS + KEYS[:1]}, {"keys": [None]}, {"keys": one},
                    {"keys": [one], "more": 1}, {"keys": [{**one, "d": one["x"]}]}, {"keys": [without]}, {"keys": [short]},
                    *({"keys": [{**one, **change}]} for change in (
                        {"kid": KEYS[1]["kid"]}, {"x": KEYS[1]["x"]}, {"y": one["y"][:-1]}, {"y": 5}, {"alg": "ES384"}, {"alg": "HS256"},
                        {"alg": "none"}, {"kty": "oct"}, {"kty": "RSA"}, {"crv": "P-384"}, {"use": "enc"}))):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_api("mesh", public_keys=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_service_client("relay-worker", [SCOPE], bad)

    def test_account_name_is_opt_in_and_reaches_only_the_app(self):
        plain = build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE])
        named = build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE], account_name=True)
        self.assertNotIn("username", json.dumps(plain))
        extra = named["protocolMappers"].pop()
        self.assertEqual(named, plain)
        config = extra["config"]
        self.assertEqual((config["user.attribute"], config["claim.name"]), ("username", "preferred_username"))
        self.assertEqual({k: v for k, v in config.items() if k.endswith(".token.claim")},
                         {"id.token.claim": "true", "access.token.claim": "false",
                          "introspection.token.claim": "false", "userinfo.token.claim": "false"})
        for bad in ("true", 1, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE], account_name=bad)

    def test_rejects_ambiguous_names(self):
        for value in ("mesh", "mesh.status", "mesh.status.read.all", "Mesh.status.read", "mesh.status.*",
                      "mesh:status:read", "mesh.status.read ", "mesh.status.read\n", "", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                build_scope(value)
        for value in ("Mesh", "mesh-api", "m", "mesh\n", "", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                api_id(value)
        for scopes in ([], [SCOPE, SCOPE], SCOPE, None, ["openid"]):
            with self.assertRaises(ValueError, msg=repr(scopes)):
                build_service_client("relay-worker", scopes)
        for name in ("mesh-api", "admin-cli", "Relay", "", None):
            with self.assertRaises(ValueError, msg=repr(name)):
                build_service_client(name, [SCOPE])
            with self.assertRaises(ValueError, msg=repr(name)):
                build_person_client(name, "native", CALLBACK, [SCOPE])

    def test_command_line_matches_library_and_fails_closed(self):
        tool = str(Path(__file__).with_name("service_access.py"))
        run = lambda *args: subprocess.run([sys.executable, tool, *args], capture_output=True, text=True, timeout=20)
        self.assertEqual(json.loads(run("api", "--service", "mesh").stdout), build_api("mesh"))
        self.assertEqual(json.loads(run("api", "--service", "mesh", "--forwards", "wardveil.status.read").stdout),
                         build_api("mesh", ["wardveil.status.read"]))
        self.assertEqual(json.loads(run("scope", "--scope", SCOPE).stdout), build_scope(SCOPE))
        self.assertEqual(json.loads(run("service-client", "--client-id", "relay-worker", "--scope", SCOPE).stdout),
                         build_service_client("relay-worker", [SCOPE]))
        self.assertEqual(json.loads(run("person-client", "--client-id", "mesh-desktop", "--kind", "native",
                                        "--redirect-uri", CALLBACK, "--scope", SCOPE).stdout),
                         build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE]))
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "public.json")
            file.write_text(json.dumps({"keys": KEYS}))
            self.assertEqual(json.loads(run("api", "--service", "mesh", "--public-keys", str(file)).stdout),
                             build_api("mesh", public_keys={"keys": KEYS}))
            self.assertEqual(json.loads(run("service-client", "--client-id", "relay-worker", "--scope", SCOPE,
                                            "--public-keys", str(file)).stdout),
                             build_service_client("relay-worker", [SCOPE], {"keys": KEYS}))
            site = "https://shield.example.invalid/callback"
            self.assertEqual(json.loads(run("person-client", "--client-id", "shield-web", "--kind", "web", "--redirect-uri", site,
                                            "--scope", SCOPE, "--public-keys", str(file)).stdout),
                             build_person_client("shield-web", "web", site, [SCOPE], public_keys={"keys": KEYS}))
            for content in ("", "{}", "null", "not json"):
                file.write_text(content)
                refused = run("api", "--service", "mesh", "--public-keys", str(file))
                self.assertEqual((refused.returncode, refused.stdout), (2, ""), content)
            self.assertEqual(run("api", "--service", "mesh", "--public-keys", folder + "/absent").returncode, 2)
        self.assertEqual(json.loads(run("person-client", "--client-id", "mesh-desktop", "--kind", "native", "--account-name",
                                        "--redirect-uri", CALLBACK, "--scope", SCOPE).stdout),
                         build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE], account_name=True))
        bad = run("scope", "--scope", "mesh.*.read")
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))


class PhoneApp(unittest.TestCase):
    def test_the_record(self):
        app = build_phone_app("notes-android", "org.example.notes", "/signed-in", ["notes.pages.read"], account_name=True)
        self.assertEqual((app["redirectUris"], app["webOrigins"], app["optionalClientScopes"]), (["org.example.notes:/signed-in"], [], ["notes.pages.read", "offline_access"]))
        self.assertTrue(app["publicClient"] and not app["enabled"] and not app["fullScopeAllowed"])
        self.assertEqual(app["attributes"]["pkce.code.challenge.method"], "S256")

    def test_a_profile_is_opt_in_and_reaches_only_the_app(self):
        plain, more = (build_phone_app("notes-android", "org.example.notes", "/signed-in", ["notes.pages.read"], account_name=True, name_and_email=yes) for yes in (False, True))
        extra = more["protocolMappers"][len(plain["protocolMappers"]):]
        self.assertEqual({**more, "protocolMappers": plain["protocolMappers"]}, plain)
        self.assertEqual([m["name"] for m in extra], ["email-address", "full-name"])
        for mapper in extra:
            self.assertEqual({k: v for k, v in mapper["config"].items() if k.endswith(".token.claim")},
                             {"id.token.claim": "true", "access.token.claim": "false", "introspection.token.claim": "false", "userinfo.token.claim": "false"})

    def test_an_app_can_leave_out_the_long_sign_in(self):
        once = build_phone_app("notes-android", "org.example.notes", "/signed-in", ["notes.pages.read"], stays=False)
        self.assertEqual(once["optionalClientScopes"], ["notes.pages.read"])
        for bad in ("true", 1, None):
            for name in ("stays", "name_and_email"):
                with self.subTest((name, bad)), self.assertRaises(ValueError):
                    build_phone_app("notes-android", "org.example.notes", "/signed-in", ["notes.pages.read"], **{name: bad})

    def test_refusals(self):
        for package, callback in (("https", "/x"), ("org.example", "/signed-in"), ("org.example.*", "/signed-in"), ("Org.Example.Notes", "/signed-in"), ("javascript", "/x"),
                                  ("org.example.notes", "signed-in"), ("org.example.notes", "/*"), ("org.example.notes", "//host/x"), (None, "/signed-in"), ("org.example.notes", None)):
            with self.subTest((package, callback)), self.assertRaises(ValueError):
                build_phone_app("notes-android", package, callback, ["notes.pages.read"])


class PhonePart(unittest.TestCase):
    def test_the_record(self):
        page, phone = build_browser_app("files-app", "https://files.example.org/open.html", ["filesUser"]), build_phone_part("files-android", "org.example.files", "/signed-in", "files-app")
        self.assertEqual((phone["redirectUris"], phone["webOrigins"], phone["optionalClientScopes"], phone["attributes"]["post.logout.redirect.uris"]),
                         (["org.example.files:/signed-in"], [], ["offline_access"], "-"))
        self.assertTrue(phone["publicClient"] and not phone["enabled"] and not phone["fullScopeAllowed"])
        # Same token as the page, except for who asked. Only the phone may stay signed in.
        self.assertEqual(phone["protocolMappers"][1:], page["protocolMappers"][1:])
        self.assertEqual(phone["protocolMappers"][0]["config"]["claim.value"], "files-android")
        self.assertEqual(page["optionalClientScopes"], [])

    def test_refusals(self):
        for package, callback, app in (("https", "/x", "files-app"), ("org.example.files", "//host/x", "files-app"), ("org.example.files", "/signed-in", "files-android"),
                                       ("org.example.files", "/signed-in", None), ("org.example.files", "/signed-in", "Files*")):
            with self.subTest((package, callback, app)), self.assertRaises(ValueError):
                build_phone_part("files-android", package, callback, app)


class ProgramPart(unittest.TestCase):
    def test_the_record(self):
        page, program = build_browser_app("files-app", "https://files.example.org/open.html", ["filesUser"]), build_program_part("files-programs", "files-app", "Files Programs", {"keys": KEYS[:1]})
        self.assertEqual((program["clientAuthenticatorType"], program["serviceAccountsEnabled"], program["defaultClientScopes"], program["optionalClientScopes"], program["redirectUris"], program["webOrigins"]),
                         ("client-jwt", True, ["basic"], [], [], []))
        for name in ("enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled", "implicitFlowEnabled", "fullScopeAllowed"):
            self.assertIs(program[name], False, name)
        self.assertEqual((program["attributes"]["client_credentials.use_refresh_token"], program["attributes"]["access.token.lifespan"]), ("false", "300"))
        # The app sees the same audience and roles as from its page, and only for itself a fixed name.
        same = [m for m in page["protocolMappers"] if m["name"] in ("own-audience", "own-roles")]
        self.assertEqual(program["protocolMappers"][:-1], same)
        self.assertEqual({k: v for k, v in program["protocolMappers"][-1]["config"].items() if v != "false"}, {"claim.name": "name", "claim.value": "Files Programs", "jsonType.label": "String", "userinfo.token.claim": "true"})

    def test_refusals(self):
        good = ("files-programs", "files-app", "Files Programs", {"keys": KEYS[:1]})
        for at, bad in ((0, "files-api"), (0, "account"), (1, "files-programs"), (1, None), (1, "Files*"), (2, "alex"), (2, "A" * 90), (2, "Alex <b>"), (2, None), (3, None), (3, {"keys": []}), (3, {"keys": [{**KEYS[0], "d": "x"}]})):
            with self.subTest((at, bad)), self.assertRaises(ValueError):
                build_program_part(*[bad if n == at else v for n, v in enumerate(good)])


class BrowserApp(unittest.TestCase):
    def test_the_record(self):
        app = build_browser_app("files-app", "https://files.example.org/open.html", ["filesUser"])
        self.assertTrue(app["publicClient"] and not app["fullScopeAllowed"] and not app["enabled"])
        self.assertEqual((app["redirectUris"], app["webOrigins"], app["attributes"]["post.logout.redirect.uris"]),
                         (["https://files.example.org/open.html"], ["https://files.example.org"], "https://files.example.org/open.html"))
        self.assertEqual((app["defaultClientScopes"], app["optionalClientScopes"], app["attributes"]["pkce.code.challenge.method"], app["attributes"]["access.token.lifespan"]),
                         (["basic"], [], "S256", "300"))
        # Whoever holds the access token learns the roles, but neither a name nor an email address.
        self.assertEqual({m["name"] for m in app["protocolMappers"] if m["config"].get("access.token.claim") == "true"}, {"client-id", "own-audience", "own-roles"})

    def test_refusals(self):
        for address in ("http://127.0.0.1:8080/x", "http://files.example.org/x", "https://*.example.org/x", "https://files.example.org", None):
            with self.subTest(address), self.assertRaises(ValueError):
                build_browser_app("files-app", address, ["filesUser"])
        for roles in ([], ["filesUser"] * 2, ["files user"], "filesUser", [None], ["*"]):
            with self.subTest(roles), self.assertRaises(ValueError):
                build_browser_app("files-app", "https://files.example.org/open.html", roles)


class AccountPage(unittest.TestCase):
    def test_the_record(self):
        page = build_account_page("identity-account", "identity.example.org")
        self.assertTrue(page["publicClient"] and not page["fullScopeAllowed"] and not page["enabled"] and not page["directAccessGrantsEnabled"])
        self.assertEqual((page["redirectUris"], page["webOrigins"], page["attributes"]["post.logout.redirect.uris"]),
                         (["https://identity.example.org/account/"], ["https://identity.example.org"], "https://identity.example.org/signed-out"))
        self.assertEqual((page["defaultClientScopes"], page["optionalClientScopes"], page["attributes"]["pkce.code.challenge.method"], page["attributes"]["access.token.lifespan"]),
                         (["basic"], [], "S256", "300"))
        # The page asks Identity for the name and the email address. No token holds them.
        self.assertEqual([m["name"] for m in page["protocolMappers"]], ["client-id", "account-audience", "roles", "sign-in-level"])
        self.assertEqual({m["config"].get("id.token.claim") for m in page["protocolMappers"]}, {"false"})

    def test_the_same_on_a_phone(self):
        page, phone = build_account_page("identity-account", "identity.example.org"), build_account_phone("identity-android", "org.example.identity", "/signed-in")
        self.assertTrue(phone["publicClient"] and not phone["fullScopeAllowed"] and not phone["enabled"] and not phone["directAccessGrantsEnabled"])
        self.assertEqual((phone["redirectUris"], phone["webOrigins"], phone["optionalClientScopes"], phone["attributes"]["pkce.code.challenge.method"]),
                         (["org.example.identity:/signed-in"], [], ["offline_access"], "S256"))
        # Its token says the same as the page's, apart from its own name.
        self.assertEqual([m for m in phone["protocolMappers"] if m["name"] != "client-id"], [m for m in page["protocolMappers"] if m["name"] != "client-id"])
        self.assertEqual(phone["attributes"]["access.token.lifespan"], page["attributes"]["access.token.lifespan"])
        for package, callback in (("identity", "/signed-in"), ("org.example.identity", "signed-in"), ("https://example.org", "/x"), (None, "/x"), ("org.example.identity", "/*")):
            with self.subTest(package), self.assertRaises(ValueError):
                build_account_phone("identity-android", package, callback)


if __name__ == "__main__":
    unittest.main()
