import json
from pathlib import Path
import subprocess
import sys
import unittest
from client_registration import build_client, exact_callback


class RegistrationTests(unittest.TestCase):
    def test_native_disabled_and_minimal(self):
        client = build_client("calendar-desktop", "native", "http://127.0.0.1:18768/callback")
        self.assertTrue(client["publicClient"])
        self.assertFalse(client["enabled"])
        self.assertTrue(client["standardFlowEnabled"])
        self.assertEqual(client["defaultClientScopes"], ["basic"])
        self.assertEqual(client["optionalClientScopes"], [])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(client["attributes"]["post.logout.redirect.uris"], "-")
        self.assertNotIn("secret", client)
        for key in ("directAccessGrantsEnabled", "implicitFlowEnabled", "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertFalse(client[key])

    def test_confidential_explicit_profile_and_logout(self):
        client = build_client("calendar-web", "web", "https://calendar.example.invalid/callback",
                              "https://calendar.example.invalid/signed-out", True)
        self.assertFalse(client["publicClient"])
        self.assertFalse(client["enabled"])
        self.assertEqual(client["clientAuthenticatorType"], "client-secret")
        self.assertEqual(client["defaultClientScopes"], ["basic", "profile"])
        self.assertNotIn("secret", client)
        self.assertEqual(client["attributes"]["post.logout.redirect.uris"], "https://calendar.example.invalid/signed-out")

    def test_unsafe_callbacks(self):
        for uri in ("https://example.invalid/*", "https://example.invalid/cb?next=x",
                    "https://example.invalid/cb#x", "https://example.invalid/%2e%2e/cb",
                    "https://example.invalid/a/../cb", "https://example.invalid//cb",
                    "https://user@example.invalid/cb", "https://example.invalid:0/cb",
                    "https://example.invalid:99999/cb", "https://Example.invalid/cb",
                    "https://example.invalid/cb\n", "https://localhost/cb",
                    "https://example.invalid\\evil/cb", "http://example.invalid/cb",
                    "http://127.0.0.1/cb", "http://127.0.0.2:8080/cb",
                    "https://example.invalid", "custom:/cb", "https://example.invalid/cb%00",
                    "https://0177.0.0.1/cb", "https://0x7f.0.0.1/cb", "https://127.0.0.01/cb"):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                exact_callback(uri, "native")

    def test_web_cannot_use_http_loopback(self):
        with self.assertRaises(ValueError):
            build_client("calendar-web", "web", "http://127.0.0.1:18768/callback")

    def test_reserved_ids_and_invalid_options(self):
        for name in ("admin-cli", "account", "a", "calendar/web", "Calendar", "realm-management"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                build_client(name, "native", "https://example.invalid/cb")
        with self.assertRaises(ValueError):
            build_client("calendar-web", "service", "https://example.invalid/cb")
        with self.assertRaises(ValueError):
            build_client("calendar-web", "web", "https://example.invalid/cb", profile="true")

    def test_invalid_logout_not_silently_accepted(self):
        with self.assertRaises(ValueError):
            build_client("calendar-web", "web", "https://example.invalid/cb", "https://example.invalid/*")

    def test_cli_outputs_disabled_json_only(self):
        path = Path(__file__).with_name("client_registration.py")
        p = subprocess.run([sys.executable, str(path), "--client-id", "calendar-web", "--kind", "web",
                            "--redirect-uri", "https://calendar.example.invalid/callback"], capture_output=True, text=True, check=True)
        self.assertFalse(json.loads(p.stdout)["enabled"])
        self.assertEqual(p.stderr, "")


if __name__ == "__main__":
    unittest.main()
