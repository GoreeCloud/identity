# Account security

| Document control | Value |
| --- | --- |
| Internal document revision | rev.9 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-25T22:20:00+00:00 |
| Status | Approved by the founder on December 22, 2026; one installation with a test account; not a release |
| Owning source | GoreeCloud/identity/docs/ACCOUNT-SECURITY.md |

These rules say how people sign in to an Identity Space, what happens when someone guesses a password, and how a person gets back in. [Sign In with Identity](SIGN-IN-WITH-IDENTITY.md) covers the app's side.

They only configure features the engine already has. They add no engine code, protocol or cryptography.

## The rules

| Topic | Rule |
| --- | --- |
| Accounts | Only an administrator creates them. There is no public registration. |
| First password | Temporary. It opens nothing except the step that replaces it, and ends after 3 days if nobody uses it. The engine cannot do that by itself, so the installation package does. |
| First sign-in | The person replaces the temporary password, creates a passkey and saves 12 recovery codes. The app gets nothing until all three are done. Each step may take 30 minutes, so that there is time to write down the codes. |
| Passkey | The normal way to sign in. The device must check a fingerprint, face or PIN each time. A passkey needs no second step. |
| Password | At least 15 characters, and not the username or email address. It always needs a second step: a passkey or a recovery code. |
| Recovery code | Works once, and only together with the password. |
| Authenticator apps and SMS | Not offered. A fake website can ask for such a code and use it at once. |
| Password given to an app | Refused for every client. |
| Forgotten password | No reset by email. Reading someone's mail is not enough to take over the account. |
| Wrong passwords | After 10, sign-in to that account pauses for one minute. Each further 10 adds a minute, up to 15. Two within a second, as a program would do, also pause it for a minute. The page gives the same answer for a wrong password, a paused account and a name that does not exist. |
| Permanent lock | Never automatic. Otherwise a stranger could shut someone out for good. |
| Device privacy | Identity does not ask which make or model holds a passkey. |
| Sign-in records | Kept for 30 days, because they include network addresses. They never include a password or code. |

## Why the engine's defaults are not enough

- **The sign-in steps.** In the engine's own flow, a passkey does not count as a second step. If a person uses a passkey but still has a password, that password alone opens the account. These rules count the passkey, so the password alone is not enough.
- **Password grants.** Every realm has a built-in `admin-cli` client that accepts a username and password directly. That skips the passkey. These rules refuse all such requests.

## Creating a Space

The generator prints a review record. It contacts no server, contains no secret or person, and leaves the Space disabled:

```sh
python3 integrations/accounts/space_security.py --space personal --host identity.example.org --title "GoreeCloud Identity"
```

**Choose the host name for good.** A passkey works only for that exact name. Changing it later makes every passkey useless. GoreeCloud's is `identity.goreecloud.com`, approved by the founder on December 23, 2026.

The [installation package](../deploy/README.md) applies this record and has commands for everything below. An administrator then creates each account with a temporary password and gives it to the person directly, not by email. New accounts get the set-up steps automatically.

## Adding another device

With the installation package, open `/add-device` on Identity's address. An app can also start this by adding `kc_action=webauthn-register-passwordless` to its normal sign-in address. On the new device, the person signs in with the password and a recovery code, or with a passkey from a phone, and then creates a passkey there. Each passkey needs its own name, such as "Alex's phone".

Everyone should have passkeys on two devices.

## Getting back in

| Lost | What to do |
| --- | --- |
| One device | Sign in with another passkey, or with the password and a recovery code. An administrator removes the lost device's passkey. |
| The password | Sign in with a passkey. An administrator sets a temporary password. |
| All devices, but not the password and codes | Sign in with the password and a recovery code, then add a passkey. |
| Everything | An administrator starts the account over. |

To start an account over, first make sure that you are talking to the right person: in person, or on a call you started. Then run `start-over` from the installation package. Without that package:

1. Delete all of the account's sign-in methods.
2. Set a temporary password.
3. Require these actions: `UPDATE_PASSWORD`, `webauthn-register-passwordless` and `CONFIGURE_RECOVERY_AUTHN_CODES`.
4. End all of the account's sessions.

**Do not skip step 3.** The engine adds these actions only to new accounts. Without them, a password alone would be enough. For the same reason, people can remove a passkey only on the page My account of the [installation package](../deploy/README.md#my-account), which keeps the last way in. Without that page, leave the engine's action `delete_credential` off.

Two people should be able to do this, so that a family is not locked out when the only administrator loses everything.

## Tests

`integrations/accounts/test_space_security.py` checks the generated record.

`tools/account_security_fixture.py` applies the record to the built engine, with the embedded database and MariaDB, and signs synthetic people in with a real Chromium browser and a simulated passkey device. It covers:

- first sign-in, weak passwords, and nothing reaching the app before set-up is complete
- signing in with only a passkey, and the server refusing it without a fingerprint, face or PIN, even from an altered browser
- refusing a copied passkey whose use counter is behind; passkeys that sync between devices have no such counter
- a stolen password in a browser, in a password grant and as a reset
- a recovery code used once, then again
- adding a second device
- a paused account, an unaffected account, and identical answers for unknown, wrong and paused
- starting an account over, including refusal of the old passkey and old sessions
- sign-in records without passwords or codes

`tools/assistant_fixture.py` checks the note about a second factor, and an outside assistant that relies on it. A step of its own notes when a passkey or a recovery code was used, because the engine files a passkey under the step of the password form. A service can then refuse a sign-in without one.

The browser trusts only the key of that run's own server. All other certificate checks stay on.

## Not covered yet

- **A missing record.** In one of about 50 test runs, the sign-in history did not show that an account had been paused, although the pause worked. The cause is unknown. Do not rely on that record as the only warning.
- **Real devices.** Phones, security keys, screen readers and languages other than English are untested.
- **Common passwords.** The engine can refuse passwords from a list, but no list has been chosen.
- **Targeted lockout.** Someone who knows a username can keep that account paused, passkey included. The [installation package](../deploy/README.md) allows one internet address only 8 password tries and then one every 10 minutes, so this takes patience or many addresses.
- **Administrators who are people.** The installation package has none: a key on the server looks after accounts, and nobody can sign in to the engine's own `master` realm.
- **An account page** where people see their devices and sessions.
- **Asking again** before a sensitive action, and warnings by message when a sign-in method changes.

Roll back by reverting the change. Nothing uses these rules yet.
