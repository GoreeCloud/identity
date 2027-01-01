#!/usr/bin/env python3
"""Offline generator for the account rules in docs/ACCOUNT-SECURITY.md.

It prints the review record of one Identity Space. It contacts no server, holds
no secret or person, and leaves the Space disabled.
"""
import argparse
import json
import re

SPACE = re.compile(r"[a-z][a-z0-9-]{1,38}[a-z0-9]\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
RESERVED = frozenset({"master"})
PASSKEY = "webauthn-passwordless"
MIN_PASSWORD = 15
RECOVERY_CODE = "recovery-authn-codes"
SIGN_IN, FORMS, SECOND, NO_GRANT = "identity sign-in", "identity sign-in forms", "identity second step", "identity no password grant"
PROOF, USED, PROVEN = "identity second factor used", "after a passkey or a recovery code", "second factor"
# A service can ask for proof of a second factor. The proof lasts as long as the longest sign-in of any
# app may last. The app's own limit ends its sign-in earlier, so the proof never runs out first.
PROOF_SECONDS = 400 * 86400
EVENT_DAYS = 30
# For each set-up step. In the engine's 5 minutes, few people can write down 12 codes. Afterwards it shows
# a new list, and the one on paper is worthless. This is as long as a whole sign-in may take.
STEP_SECONDS = 1800
EVENTS = ("LOGIN", "LOGIN_ERROR", "LOGOUT", "UPDATE_CREDENTIAL", "UPDATE_CREDENTIAL_ERROR", "REMOVE_CREDENTIAL", "REMOVE_CREDENTIAL_ERROR",
          "UPDATE_EMAIL", "USER_DISABLED_BY_TEMPORARY_LOCKOUT", "REFRESH_TOKEN_ERROR", "CLIENT_LOGIN_ERROR")


def _step(authenticator, requirement, priority, config=None):
    step = {"authenticator": authenticator, "authenticatorFlow": False, "requirement": requirement,
            "priority": priority, "userSetupAllowed": False}
    return {**step, "authenticatorConfig": config} if config else step


def _inner(flow, requirement, priority):
    return {"flowAlias": flow, "authenticatorFlow": True, "requirement": requirement, "priority": priority, "userSetupAllowed": False}


def _flow(alias, description, top, *steps):
    return {"alias": alias, "description": description, "providerId": "basic-flow", "topLevel": top, "builtIn": False,
            "authenticationExecutions": list(steps)}


def _flows():
    return [
        _flow(SIGN_IN, "An open session, or the sign-in form", True,
              _step("auth-cookie", "ALTERNATIVE", 10), _inner(FORMS, "ALTERNATIVE", 20)),
        # The form also accepts a passkey, which needs no second step.
        _flow(FORMS, "A passkey, or a password and a second step", False,
              _step("auth-username-password-form", "REQUIRED", 10), _inner(SECOND, "CONDITIONAL", 20), _inner(PROOF, "CONDITIONAL", 30)),
        # The engine's own flow does not count a passkey here. A stolen password
        # would then open an account whose owner uses a passkey.
        _flow(SECOND, "After a password: a passkey or a recovery code, if the person has either", False,
              _step("conditional-user-configured", "REQUIRED", 10),
              _step("conditional-credential", "REQUIRED", 20, "not after a passkey"),
              _step("webauthn-authenticator-passwordless", "ALTERNATIVE", 30),
              _step("auth-recovery-authn-code-form", "ALTERNATIVE", 40)),
        # The engine files a passkey under the step of the password form. So neither that step nor the second
        # one says whether there was a second factor. This step runs only if there was one, and notes it.
        _flow(PROOF, "Notes that a passkey or a recovery code was used", False,
              _step("conditional-credential", "REQUIRED", 10, USED),
              _step("allow-access-authenticator", "REQUIRED", 20, PROVEN)),
        # Built-in clients such as admin-cli may ask for a password directly, which skips the second step.
        _flow(NO_GRANT, "Refuses every password grant", True, _step("deny-access-authenticator", "REQUIRED", 10)),
    ]


def _action(alias, name, priority, first_sign_in=False):
    return {"alias": alias, "name": name, "providerId": alias, "enabled": True, "defaultAction": first_sign_in, "priority": priority, "config": {}}


def build_space(space, host, title):
    if not isinstance(space, str) or not SPACE.fullmatch(space) or space in RESERVED:
        raise ValueError("Invalid or reserved Space name")
    # A passkey works only for this exact name, so it must be a real host name.
    labels = host.split(".") if isinstance(host, str) and len(host) <= 253 else [""]
    if not all(LABEL.fullmatch(part) for part in labels) or labels[-1].isdigit() or len(labels) < 2 and host != "localhost":
        raise ValueError("Name the host only, such as identity.example.org")
    if not isinstance(title, str) or not title.strip() or len(title) > 60 or not title.isprintable() or set(title) & set("<>&$"):
        raise ValueError("Invalid title")
    return {
        "realm": space, "enabled": False, "displayName": title, "sslRequired": "all",
        # Only an administrator creates accounts.
        "registrationAllowed": False, "editUsernameAllowed": False, "duplicateEmailsAllowed": False, "loginWithEmailAllowed": True,
        # Reading someone's mail is not enough to take over the account.
        "resetPasswordAllowed": False,
        "accessCodeLifespanUserAction": STEP_SECONDS,
        "rememberMe": False, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
        "passwordPolicy": f"length({MIN_PASSWORD}) and maxLength(128) and notUsername(undefined) and notEmail(undefined)",
        # A pause, never a permanent lock, so that a stranger cannot shut someone out for good.
        "bruteForceProtected": True, "permanentLockout": False, "maxTemporaryLockouts": 0, "maxSecondaryAuthFailures": 0,
        "bruteForceStrategy": "MULTIPLE", "failureFactor": 10, "waitIncrementSeconds": 60, "maxFailureWaitSeconds": 900,
        "quickLoginCheckMilliSeconds": 1000, "minimumQuickLoginWaitSeconds": 60, "maxDeltaTimeSeconds": 43200,
        "webAuthnPolicyPasswordlessRpEntityName": title, "webAuthnPolicyPasswordlessRpId": host,
        "webAuthnPolicyPasswordlessPasskeysEnabled": True,
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        "webAuthnPolicyPasswordlessResidentKey": "required",
        # Do not ask which make of device it is.
        "webAuthnPolicyPasswordlessAttestationConveyancePreference": "none",
        # Windows Hello may offer only RS256.
        "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256", "RS256"],
        "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister": True,
        "webAuthnPolicyPasswordlessCreateTimeout": 300,
        "authenticationFlows": _flows(), "browserFlow": SIGN_IN, "directGrantFlow": NO_GRANT,
        "authenticatorConfig": [
            {"alias": "not after a passkey", "config": {"credentials": PASSKEY, "included": "false"}},
            {"alias": USED, "config": {"credentials": f"{PASSKEY}##{RECOVERY_CODE}", "included": "true"}},
            {"alias": PROVEN, "config": {"default.reference.value": "mfa", "default.reference.maxAge": str(PROOF_SECONDS)}}],
        # People cannot remove a sign-in method themselves. Without the last one, a password alone would work again.
        "requiredActions": [
            _action("UPDATE_PASSWORD", "Choose a password", 10),
            _action("webauthn-register-passwordless", "Create a passkey", 20, first_sign_in=True),
            _action("CONFIGURE_RECOVERY_AUTHN_CODES", "Save recovery codes", 30, first_sign_in=True),
            _action("VERIFY_PROFILE", "Check the profile", 40)],
        # Enough to notice and explain a problem. Entries hold network addresses, so they expire.
        "eventsEnabled": True, "eventsExpiration": EVENT_DAYS * 86400, "enabledEventTypes": list(EVENTS),
        "adminEventsEnabled": True, "adminEventsDetailsEnabled": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--space", required=True, help="short name, such as personal")
    parser.add_argument("--host", required=True, help="permanent host name of Identity; changing it ends every passkey")
    parser.add_argument("--title", required=True, help="name that people see")
    args = parser.parse_args()
    try:
        print(json.dumps(build_space(args.space, args.host, args.title), indent=2))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
