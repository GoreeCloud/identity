from html.parser import HTMLParser
import hashlib
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest
from sign_in import render_sign_in_form, render_sign_in_options, render_identity_space_options
from verify_gc_ui import verify_checkout

TOKEN = "synthetic-csrf-fixture-1234"


class FormParser(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.text = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, text):
        self.text.append(text)


class SignInTests(unittest.TestCase):
    def test_native_submit(self):
        p = FormParser(render_sign_in_form("/auth/identity/start", TOKEN))
        self.assertEqual(p.tags, [
            ("form", {"method": "post", "action": "/auth/identity/start"}),
            ("input", {"type": "hidden", "name": "csrf_token", "value": TOKEN}),
            ("button", {"class": "gc-button gc-button--lg", "type": "submit"}),
        ])
        self.assertEqual(p.text, ["Sign In with Identity"])

    def test_unavailable(self):
        p = FormParser(render_sign_in_form("/auth/start", TOKEN, available=False))
        self.assertIn("disabled", p.tags[2][1])
        self.assertEqual(p.tags[3], ("p", {"class": "gc-support", "role": "status"}))
        self.assertIn("Identity sign-in is unavailable.", p.text)

    def test_reject_nonlocal_or_ambiguous_action(self):
        for path in ("//evil.invalid/login", "https://evil.invalid/login", "/a/../login",
                     "/a//login", "/a?redirect=x", "/a#x", "/a%2fb", "/a\\b",
                     "/a\n", '/a" onclick="x', "relative", "/"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                render_sign_in_form(path, TOKEN)

    def test_reject_invalid_csrf_and_state(self):
        for token in ("", "short", '" autofocus="true', "<script>alert(1)</script>", "a"*513, None):
            with self.subTest(token=token), self.assertRaises(ValueError):
                render_sign_in_form("/auth/start", token)
        with self.assertRaises(ValueError):
            render_sign_in_form("/auth/start", TOKEN, available="false")

    def test_no_external_asset_or_script(self):
        html = render_sign_in_form("/auth/start", TOKEN)
        self.assertNotIn("http", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("password", html)


class SignInOptionsTests(unittest.TestCase):
    def render(self, **kwargs):
        return render_sign_in_options("/auth/identity/start", TOKEN, **kwargs)

    def test_primary_only_by_default(self):
        parsed = FormParser(self.render())
        self.assertEqual(parsed.text, ["Sign in with Identity"])
        self.assertEqual(len([a for t,a in parsed.tags if t == "form"]), 1)

    def test_qualified_secondary_follows_primary(self):
        parsed = FormParser(self.render(email_password_action="/auth/identity/email",
                                        email_password_qualified=True))
        self.assertEqual(parsed.text, ["Sign in with Identity", "Sign in with email and password"])
        self.assertEqual([a for t,a in parsed.tags if t == "form"], [
            {"method":"post","action":"/auth/identity/start"},
            {"method":"post","action":"/auth/identity/email"}])
        self.assertEqual([a for t,a in parsed.tags if t == "input"],
                         [{"type":"hidden","name":"csrf_token","value":TOKEN}]*2)
        self.assertTrue(all(t in ("div","form","input","button") for t,a in parsed.tags))

    def test_unavailable_disables_both(self):
        parsed = FormParser(self.render(available=False, email_password_action="/auth/identity/email",
                                        email_password_qualified=True))
        self.assertEqual(len([a for t,a in parsed.tags if t == "button" and "disabled" in a]), 2)
        self.assertIn("Identity sign-in is unavailable.", parsed.text)

    def test_secondary_requires_verified_policy_and_distinct_local_route(self):
        for options in (
            {"email_password_action":"/auth/identity/email"},
            {"email_password_qualified":True},
            {"email_password_action":"/auth/identity/email","email_password_qualified":"true"},
            {"email_password_action":"/auth/identity/start","email_password_qualified":True},
            {"email_password_action":"https://example.invalid/login","email_password_qualified":True},
            {"email_password_action":"/auth/../login","email_password_qualified":True},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.render(**options)


class IdentitySpaceTests(unittest.TestCase):
    spaces = (("Personal", "/auth/identity/personal"),
              ("Administration", "/auth/identity/administration"))

    def test_explicit_native_post_selection(self):
        parsed = FormParser(render_identity_space_options(self.spaces, TOKEN))
        self.assertEqual(parsed.text, ["Choose your Identity Space", "Personal", "Administration"])
        self.assertEqual([a for t, a in parsed.tags if t == "form"], [
            {"method": "post", "action": route} for label, route in self.spaces])
        self.assertEqual([a for t, a in parsed.tags if t == "input"],
                         [{"type": "hidden", "name": "csrf_token", "value": TOKEN}]*2)

    def test_unavailable(self):
        parsed = FormParser(render_identity_space_options(self.spaces, TOKEN, available=False))
        self.assertEqual(len([a for t,a in parsed.tags if t == "button" and "disabled" in a]), 2)
        self.assertIn("Identity sign-in is unavailable.", parsed.text)

    def test_escaped_labels(self):
        html = render_identity_space_options((("<Private & Family>", "/a"), ("Other", "/b")), TOKEN)
        self.assertIn("&lt;Private &amp; Family&gt;", html)
        self.assertNotIn("<Private", html)

    def test_reject_invalid_configuration(self):
        for spaces in (None, (), (("Only", "/a"),),
                       (("A", "/a"), ("a", "/b")),
                       (("A", "/a"), ("B", "/a")),
                       (("A", "/a"), ("B", "//external.invalid")),
                       (("A", "/a"), ("B", "/a/../b")),
                       (("A", "/a"), ("B\n", "/b")),
                       (("A", "/a"), ("x"*65, "/b")),
                       (("A", "/a"), ("B", None)),
                       (("A", "/a"), "bad"),
                       tuple((str(n), "/p"+str(n)) for n in range(9))):
            with self.subTest(spaces=spaces), self.assertRaises(ValueError):
                render_identity_space_options(spaces, TOKEN)
        with self.assertRaises(ValueError):
            render_identity_space_options(self.spaces, "bad")
        with self.assertRaises(ValueError):
            render_identity_space_options(self.spaces, TOKEN, available="false")


class SourcePinTests(unittest.TestCase):
    def test_exact_pin_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / "tokens.css"
            data = b"synthetic css fixture"
            file.write_bytes(data)
            ref = "a" * 40
            pin = {"commit": ref, "files": {"tokens.css": {
                "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest()}}}
            with patch("verify_gc_ui.subprocess.check_output", return_value=ref + "\n"):
                self.assertEqual(verify_checkout(root, pin), ref)
                file.write_bytes(data + b"changed")
                with self.assertRaisesRegex(ValueError, "source mismatch"):
                    verify_checkout(root, pin)
                file.unlink()
                with self.assertRaisesRegex(ValueError, "Invalid GC UI file"):
                    verify_checkout(root, pin)
            with patch("verify_gc_ui.subprocess.check_output", return_value="b" * 40):
                with self.assertRaisesRegex(ValueError, "reviewed commit"):
                    verify_checkout(root, pin)


if __name__ == "__main__":
    unittest.main()
