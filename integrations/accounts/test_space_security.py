import json
from pathlib import Path
import subprocess
import sys
import unittest
from space_security import FORMS, NO_GRANT, PROOF, PROOF_SECONDS, SECOND, SIGN_IN, build_space

GOOD = ("personal", "identity.example.org", "GoreeCloud Identity")


class SpaceSecurityTests(unittest.TestCase):
    def setUp(self):
        self.space = build_space(*GOOD)
        self.flows = {f["alias"]: f["authenticationExecutions"] for f in self.space["authenticationFlows"]}

    def steps(self, flow):
        return [(s.get("authenticator") or s["flowAlias"], s["requirement"]) for s in self.flows[flow]]

    def test_nothing_is_live_or_private(self):
        self.assertIs(self.space["enabled"], False)
        text = json.dumps(self.space).lower()
        for word in ("secret", "privatekey", '"users"', '"clients"', "smtp"):
            self.assertNotIn(word, text)

    def test_accounts_open_and_recover_only_through_an_administrator(self):
        for name in ("registrationAllowed", "resetPasswordAllowed", "editUsernameAllowed", "duplicateEmailsAllowed", "rememberMe"):
            self.assertIs(self.space[name], False, name)
        self.assertEqual(self.space["sslRequired"], "all")

    def test_there_is_time_to_write_down_the_codes(self):
        self.assertEqual(self.space["accessCodeLifespanUserAction"], 1800)

    def test_passkey_counts_as_a_second_step(self):
        self.assertEqual(self.space["browserFlow"], SIGN_IN)
        self.assertEqual(self.steps(SIGN_IN), [("auth-cookie", "ALTERNATIVE"), (FORMS, "ALTERNATIVE")])
        self.assertEqual(self.steps(FORMS), [("auth-username-password-form", "REQUIRED"), (SECOND, "CONDITIONAL"), (PROOF, "CONDITIONAL")])
        self.assertEqual(self.steps(SECOND), [
            ("conditional-user-configured", "REQUIRED"), ("conditional-credential", "REQUIRED"),
            ("webauthn-authenticator-passwordless", "ALTERNATIVE"), ("auth-recovery-authn-code-form", "ALTERNATIVE")])
        config = {c["alias"]: c["config"] for c in self.space["authenticatorConfig"]}
        self.assertEqual(config[self.flows[SECOND][1]["authenticatorConfig"]], {"credentials": "webauthn-passwordless", "included": "false"})

    def test_only_a_passkey_or_a_recovery_code_counts_as_proof(self):
        self.assertEqual(self.steps(PROOF), [("conditional-credential", "REQUIRED"), ("allow-access-authenticator", "REQUIRED")])
        config = {c["alias"]: c["config"] for c in self.space["authenticatorConfig"]}
        used, proven = (config[step["authenticatorConfig"]] for step in self.flows[PROOF])
        self.assertEqual((set(used["credentials"].split("##")), used["included"]), ({"webauthn-passwordless", "recovery-authn-codes"}, "true"))
        self.assertEqual(proven, {"default.reference.value": "mfa", "default.reference.maxAge": str(PROOF_SECONDS)})
        # No other step may claim it, above all not the one with the password.
        marked = [(f, s["authenticator"]) for f, steps in self.flows.items() for s in steps
                  if "default.reference.value" in config.get(s.get("authenticatorConfig"), {})]
        self.assertEqual(marked, [(PROOF, "allow-access-authenticator")])

    def test_password_grant_is_refused(self):
        self.assertEqual(self.space["directGrantFlow"], NO_GRANT)
        self.assertEqual(self.steps(NO_GRANT), [("deny-access-authenticator", "REQUIRED")])

    def test_first_sign_in_sets_up_a_passkey_then_codes(self):
        actions = self.space["requiredActions"]
        self.assertEqual([a["alias"] for a in actions if a["defaultAction"]], ["webauthn-register-passwordless", "CONFIGURE_RECOVERY_AUTHN_CODES"])
        self.assertEqual(sorted(a["priority"] for a in actions), [a["priority"] for a in actions])
        for left_out in ("CONFIGURE_TOTP", "delete_credential", "delete_account"):
            self.assertNotIn(left_out, [a["alias"] for a in actions])

    def test_passkeys_verify_the_person_and_do_not_identify_the_device(self):
        policy = {k.removeprefix("webAuthnPolicyPasswordless"): v for k, v in self.space.items() if k.startswith("webAuthnPolicyPasswordless")}
        self.assertEqual((policy["RpId"], policy["PasskeysEnabled"], policy["UserVerificationRequirement"], policy["ResidentKey"],
                          policy["AttestationConveyancePreference"]), (GOOD[1], True, "required", "required", "none"))

    def test_lockout_is_temporary(self):
        self.assertIs(self.space["bruteForceProtected"], True)
        self.assertIs(self.space["permanentLockout"], False)
        self.assertEqual((self.space["maxTemporaryLockouts"], self.space["maxSecondaryAuthFailures"]), (0, 0))
        self.assertEqual((self.space["failureFactor"], self.space["maxFailureWaitSeconds"]), (10, 900))
        self.assertIn("length(15)", self.space["passwordPolicy"])

    def test_events_expire_and_leave_out_details(self):
        self.assertEqual(self.space["eventsExpiration"], 30 * 86400)
        self.assertIs(self.space["adminEventsDetailsEnabled"], False)
        self.assertIn("LOGIN_ERROR", self.space["enabledEventTypes"])

    def test_rejects_unclear_names(self):
        for space in ("master", "Personal", "p", "-ab", "ab-", "a b", "a/b", "x" * 41, "", None, "personal\n"):
            with self.assertRaises(ValueError, msg=repr(space)):
                build_space(space, *GOOD[1:])
        for host in ("https://identity.example.org", "identity.example.org:8443", "identity.example.org/", "Identity.example.org", "192.0.2.1",
                     "identity", "identity..org", "-a.org", ".org", "", None, "a." * 130 + "org", "identity.example.org\n", "*.example.org"):
            with self.assertRaises(ValueError, msg=repr(host)):
                build_space(GOOD[0], host, GOOD[2])
        for title in ("", "  ", "<b>x</b>", "${x}", "a\nb", "x" * 61, None):
            with self.assertRaises(ValueError, msg=repr(title)):
                build_space(*GOOD[:2], title)
        self.assertEqual(build_space("personal", "localhost", "Test")["webAuthnPolicyPasswordlessRpId"], "localhost")

    def test_command_line_matches_library_and_fails_closed(self):
        tool = str(Path(__file__).with_name("space_security.py"))
        run = lambda *args: subprocess.run([sys.executable, tool, *args], capture_output=True, text=True, timeout=20)
        self.assertEqual(json.loads(run("--space", GOOD[0], "--host", GOOD[1], "--title", GOOD[2]).stdout), self.space)
        bad = run("--space", "master", "--host", GOOD[1], "--title", GOOD[2])
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
