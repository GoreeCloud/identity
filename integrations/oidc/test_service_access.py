import json
from pathlib import Path
import subprocess
import sys
import unittest
from service_access import api_id, build_api, build_person_client, build_scope, build_service_client

SCOPE = "mesh.status.read"
CALLBACK = "http://127.0.0.1:18772/callback"


class ServiceAccessTests(unittest.TestCase):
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
        self.assertEqual(json.loads(run("person-client", "--client-id", "mesh-desktop", "--kind", "native", "--account-name",
                                        "--redirect-uri", CALLBACK, "--scope", SCOPE).stdout),
                         build_person_client("mesh-desktop", "native", CALLBACK, [SCOPE], account_name=True))
        bad = run("scope", "--scope", "mesh.*.read")
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
