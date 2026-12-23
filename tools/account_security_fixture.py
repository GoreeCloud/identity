"""Disposable check of docs/ACCOUNT-SECURITY.md in a real browser with a simulated passkey device.

Synthetic people only. Never provisions a live realm, client or account.
"""
from collections import Counter
import json
from pathlib import Path
import re
import secrets
import sys
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "integrations/oidc"), str(ROOT / "integrations/accounts")]
from access_token_fixture import payload, test_service
from client_registration import build_client
from space_security import build_space

SPACE, CLIENT, CALLBACK = "identity-accounts-ci", "account-ci", "http://127.0.0.1:18774/callback"
LABEL = "Account security: "
FORM, PASSKEY_BUTTON, CODE = "#kc-form-login", "#authenticateWebAuthnButton", "[name=recoveryCodeInput]"
NEW_PASSWORD, NEW_PASSKEY, NEW_CODES = "#kc-passwd-update-form", "#registerWebAuthn", "#kc-recovery-codes-list"
ONE_CODE = re.compile(r"\b[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b")


def qualify_account_security(request, base, challenge, fresh_admin, cert):
    # Passkeys need a host name. The certificate also covers this one.
    site = base.replace("127.0.0.1", "localhost")
    endpoint = "/realms/" + SPACE + "/protocol/openid-connect/"

    def admin(path="", **kwargs):
        return request("/admin/realms/" + SPACE + path, token=fresh_admin(), **kwargs)

    record = build_space(SPACE, "localhost", "GoreeCloud Identity test")
    request("/admin/realms", token=fresh_admin(), expected=201,
            payload={**record, "enabled": True, "attributes": {"frontendUrl": site}})
    admin("/clients", expected=201, payload={**build_client(CLIENT, "native", CALLBACK), "enabled": True})
    admin("/clients", expected=201, payload={**build_client("password-ci", "native", CALLBACK), "enabled": True, "directAccessGrantsEnabled": True})
    stored = json.loads(admin())
    changed = {name for name, value in record.items() if name in stored and name not in ("enabled", "requiredActions", "authenticationFlows", "authenticatorConfig")
               and (sorted(value) if isinstance(value, list) else value) != (sorted(stored[name]) if isinstance(value, list) else stored[name])}
    assert not changed, sorted(changed)

    def add_person(name, password):
        admin("/users", expected=201, payload={"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
              "firstName": "Account", "lastName": "Fixture", "credentials": [{"type": "password", "value": password, "temporary": True}]})
        found = json.loads(admin("/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        assert len(found) == 1
        return "/users/" + urllib.parse.quote(found[0]["id"], safe="")

    command = ["node", str(ROOT / "tools/sign-in-browser.mjs")]
    with test_service(command, {"callback": CALLBACK}, cert) as service:
        def ask(action, name, **values):
            answer = service.ask({"do": action, "name": name, **values})
            assert "error" not in answer, (action, name, values.get("selector"), answer)
            return answer

        def start(name, **more):
            """Open the sign-in page of an app. Returns what the app needs afterwards."""
            verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
            ask("go", name, url=site + endpoint + "auth?" + urllib.parse.urlencode({
                "client_id": CLIENT, "response_type": "code", "scope": "openid", "redirect_uri": CALLBACK, "state": state,
                "code_challenge": challenge(verifier), "code_challenge_method": "S256", **more}))
            return verifier, state

        def finish(name, trip):
            """The browser returned to the app. Exchange its code."""
            verifier, state = trip
            seen = ask("wait", name)
            assert "landed" in seen, seen
            answer = urllib.parse.parse_qs(urllib.parse.urlsplit(seen["landed"]).query)
            assert answer["state"] == [state] and len(answer["code"]) == 1
            return payload(json.loads(request(endpoint + "token", data={"grant_type": "authorization_code", "client_id": CLIENT,
                           "redirect_uri": CALLBACK, "code": answer["code"][0], "code_verifier": verifier}))["access_token"])["sub"]

        def on(name, selector):
            seen = ask("wait", name, selector=selector)
            assert "landed" not in seen and "timeout" not in seen, (selector, seen)
            return seen["text"]

        def press(name, selector, fields=None, text=None):
            ask("press", name, selector=selector, fields=fields or {}, **({"text": text} if text else {}))

        def password(name, who, value):
            on(name, FORM)
            press(name, "#kc-login", {"#username": who, "#password": value})

        def again(name, *args):
            """Send the password form and return the message on the next page."""
            password(name, *args)
            seen = ask("fresh", name)
            assert "landed" not in seen, "Signed in"
            return seen["text"]

        def enroll(name, who, temporary, chosen):
            trip = start(name)
            password(name, who, temporary)
            on(name, NEW_PASSWORD)
            for weak in (chosen[:14], who + "@example.invalid"):
                press(name, NEW_PASSWORD + " [type=submit]", {"[name=password-new]": weak, "[name=password-confirm]": weak})
                assert "landed" not in ask("fresh", name)
                on(name, NEW_PASSWORD)
            press(name, NEW_PASSWORD + " [type=submit]", {"[name=password-new]": chosen, "[name=password-confirm]": chosen})
            on(name, NEW_PASSKEY)
            press(name, NEW_PASSKEY)
            codes = ONE_CODE.findall(on(name, NEW_CODES))
            assert len(set(codes)) == 12, len(codes)
            press(name, "#kcRecoveryCodesConfirmationCheck")
            press(name, "#saveRecoveryAuthnCodesBtn")
            return finish(name, trip), codes

        def second_step(name):
            """From the passkey request to the recovery code form. Returns the number of the wanted code."""
            # The first page has a passkey button too, so wait for what only this one has.
            on(name, "#try-another-way")
            assert ask("has", name, selector=PASSKEY_BUTTON)["found"] and not ask("has", name, selector=FORM)["found"]
            press(name, "#try-another-way")
            on(name, "#kc-select-credential-form")
            press(name, "[role=button]", text="ecovery")
            return int(re.search(r"#(\d+)", on(name, CODE))[1])

        temporary, chosen = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        alex = add_person("alex", temporary)
        ask("open", "home", device=True)
        subject, codes = enroll("home", "alex", temporary, chosen)
        assert ask("passkeys", "home")["count"] == 1
        print(LABEL + "the first sign-in requires a new password, a passkey and recovery codes before the app gets anything.", flush=True)

        # A new browser on the same device, without a session.
        ask("open", "later", like="home")
        assert finish("later", start("later")) == subject
        # The control shows that the altered browser's answer is valid apart from that.
        ask("open", "verified", like="home", altered="verified")
        trip = start("verified")
        on("verified", FORM)
        press("verified", PASSKEY_BUTTON)
        assert finish("verified", trip) == subject
        for wrong, reason in (("present", "User verification is required"), ("copied", "Passkey authentication result is invalid")):
            ask("open", wrong, like="home", altered=wrong)
            start(wrong)
            on(wrong, FORM)
            press(wrong, PASSKEY_BUTTON)
            seen = ask("fresh", wrong)
            assert "landed" not in seen, "Signed in with a passkey that was only " + wrong
            assert reason in seen["text"], seen
        print(LABEL + "a passkey signs in alone. The server refuses one without a fingerprint, face or PIN, and an outdated copy.", flush=True)

        # Someone else knows the password but has no passkey.
        ask("open", "thief")
        start("thief")
        password("thief", "alex", chosen)
        second_step("thief")
        press("thief", "#kc-recovery-code-login-form [type=submit]", {CODE: "AAAA-BBBB-CCCC"})
        assert "landed" not in ask("fresh", "thief")
        for client in ("admin-cli", "password-ci"):
            answer = json.loads(request(endpoint + "token", expected=(400, 401), data={
                "grant_type": "password", "client_id": client, "username": "alex", "password": chosen}))
            assert answer == {"error": "Access denied"}, (client, answer)
        assert not ask("has", "thief", selector="a[href*=reset-credentials]")["found"]
        request("/realms/" + SPACE + "/login-actions/reset-credentials?client_id=" + CLIENT, accept="text/html", expected=(400, 403, 404))
        print(LABEL + "a stolen password alone opens nothing: not in a browser, not through a password grant, not by a reset.", flush=True)

        # The owner has lost the device. Each code works once.
        ask("open", "borrowed")
        trip = start("borrowed")
        password("borrowed", "alex", chosen)
        used = codes[second_step("borrowed") - 1]
        press("borrowed", "#kc-recovery-code-login-form [type=submit]", {CODE: used})
        assert finish("borrowed", trip) == subject
        ask("open", "replay")
        start("replay")
        password("replay", "alex", chosen)
        assert codes[second_step("replay") - 1] != used
        press("replay", "#kc-recovery-code-login-form [type=submit]", {CODE: used})
        assert "landed" not in ask("fresh", "replay"), "A recovery code worked twice"
        ask("open", "tablet", device=True)
        trip = start("tablet", kc_action="webauthn-register-passwordless")
        password("tablet", "alex", chosen)
        press("tablet", "#kc-recovery-code-login-form [type=submit]", {CODE: codes[second_step("tablet") - 1]})
        on("tablet", NEW_PASSKEY)
        press("tablet", NEW_PASSKEY)
        assert finish("tablet", trip) == subject and ask("passkeys", "tablet")["count"] == 1
        for device in ("tablet", "home"):
            ask("open", device + " again", like=device)
            assert finish(device + " again", start(device + " again")) == subject
        print(LABEL + "a password and a recovery code sign in once per code, and can add a second device.", flush=True)

        # Ten wrong passwords pause one account, and so do two within a second. Nobody can see which accounts exist or are paused.
        ask("open", "guesser")
        start("guesser")
        secret = secrets.token_urlsafe(24)
        blair, casey = add_person("blair", secret), add_person("casey", secret)

        def failures(person):
            state = json.loads(admin("/attack-detection/brute-force" + person))
            return state["numFailures"], state["disabled"]

        unknown, wrong = again("guesser", "nobody", secret), []
        for count in range(1, 11):
            time.sleep(1.1)
            wrong.append(again("guesser", "blair", secrets.token_urlsafe(24)))
            assert failures(blair) == (count, count == 10), (count, failures(blair))
        paused = again("guesser", "blair", secret)
        wrong += [again("guesser", "casey", secrets.token_urlsafe(24)) for _ in range(3)]
        assert failures(casey)[1], "Rapid guesses did not pause the account"
        assert {unknown, paused, *wrong} == {unknown}, ("The page tells accounts apart", unknown, wrong, paused)
        lock = "/attack-detection/brute-force" + blair
        person = json.loads(admin(blair))
        assert person["enabled"] is True, "The account must not be disabled for good"
        ask("open", "bystander", like="home")
        assert finish("bystander", start("bystander")) == subject
        admin(lock, method="DELETE", expected=204)
        password("guesser", "blair", secret)
        on("guesser", NEW_PASSWORD)
        print(LABEL + "wrong passwords pause only that account, the page never says so, and an administrator can lift it.", flush=True)

        # Everything is lost. An administrator starts the account over.
        for item in json.loads(admin(alex + "/credentials")):
            admin(alex + "/credentials/" + urllib.parse.quote(item["id"], safe=""), method="DELETE", expected=204)
        renewed, final = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        admin(alex + "/reset-password", method="PUT", expected=204, payload={"type": "password", "value": renewed, "temporary": True})
        person = json.loads(admin(alex))
        admin(alex, method="PUT", expected=204, payload={**person, "requiredActions": [
            "UPDATE_PASSWORD", *(a["alias"] for a in record["requiredActions"] if a["defaultAction"])]})
        admin(alex + "/logout", data={}, expected=204)
        for name in ("home", "later"):  # Their sessions and their passkey no longer work.
            start(name)
            on(name, FORM)
            assert "landed" not in ask("wait", name, selector="#never", seconds=2)
        ask("open", "new device", device=True)
        assert enroll("new device", "alex", renewed, final)[0] == subject
        ask("open", "new later", like="new device")
        assert finish("new later", start("new later")) == subject
        print(LABEL + "after an administrator starts an account over, old sessions and the old passkey are refused and the same person enrolls again.", flush=True)

        # The engine records a pause from a background task. One hosted run never showed that record, for an
        # unknown reason. Allow for a delay, but fail with the counts if a record stays missing.
        wanted = {"LOGIN", "LOGIN_ERROR", "USER_DISABLED_BY_TEMPORARY_LOCKOUT"}
        for _ in range(20):
            kinds = Counter(event["type"] for event in json.loads(admin("/events?max=1000")))
            if wanted <= set(kinds):
                break
            time.sleep(0.5)
        assert wanted <= set(kinds), ("A sign-in record is missing", dict(kinds))
        assert set(kinds) <= set(record["enabledEventTypes"]), dict(kinds)
        for secret_value in (chosen, renewed, final, *codes):
            assert secret_value not in json.dumps(json.loads(admin("/events?max=1000"))), "An event holds a secret"
        print(LABEL + "sign-in events are recorded without passwords or codes.", flush=True)
