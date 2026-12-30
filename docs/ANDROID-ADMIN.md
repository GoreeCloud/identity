# GoreeCloud Identity Admin for Android

| Document control | Value |
| --- | --- |
| Internal document revision | rev.2 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-30T17:30:52+00:00 |
| Owning source | GoreeCloud/identity/docs/ANDROID-ADMIN.md |

State: Development. It is not in any store. The founder approved its drawings on December 27, 2026.

The app does what [the admin app in the browser](../deploy/README.md#the-admin-app) does: it lets family and friends in, looks after them and shows every change to an account. Source: `apps/android/admin`. Kotlin and Jetpack Compose, with the pinned GoreeCloud UI in `third_party/gc-ui`. What it shares with the Identity app is in `apps/android/common`.

## How it signs in

- **With the passkey of an administrator, and without a browser.** The app walks the same way as the web page: the admin server sends it to Identity's sign-in page, the app reads the question there, Android asks for the fingerprint, face or PIN, and the app hands over the signed answer. No page from the web is shown, and no password is typed.
- **Android decides whether this app may use the passkey.** For that, Identity names the app and the key that signed it in a public file, `/.well-known/assetlinks.json`. Identity itself then accepts an answer from this one app beside its own page. Both are off until somebody runs `identity.py admin-phone FINGERPRINT`, see [the deployment guide](../deploy/README.md#the-admin-app-on-a-phone).
- **It asks only for the page that asked, and answers only there.** A sign-in page that names another site, or wants the answer sent elsewhere, ends the sign-in.
- The open sign-in is only in memory. It ends after 30 minutes without use and after 8 hours; the server decides that, too. Adding a person, starting over and the like need a passkey of the last 10 minutes. The app then asks for it and goes on by itself.
- Only the private network reaches the admin server. Without it, the app says so.

## What stays on the phone

Encrypted, with a key that Android's key store does not give out: the first name of the administrator, a key for news, and the last news. Nothing is part of a backup. "Sign out" removes all of it.

**The key for news can only ask whether something is new** (`/api/news`). It sees first names, how complete each account is, which changes nobody has looked at, and if the server is in order. It sees no email address, username or network address, and it changes nothing. The server keeps its fingerprint, not the key. It ends when its owner is no administrator any more, when the account is started over, at "Sign out", and after 60 days without use. Restoring an older backup also ends these keys, so a key revoked after the backup cannot return. Only an uninterrupted planned update keeps them.

## A first password

It is on the screen once, in memory only, and never in a screenshot, whatever the settings say. Copying it marks the clipboard entry as sensitive. Give it directly to the new person and clear the clipboard afterwards. The way back does not close that page by accident.

## Alerts and widgets

The phone asks about every 15 minutes while it reaches the private network. Android decides the exact minute and can wait much longer. **An alert is therefore not immediate.** The lock screen and the widgets say that something is new, never who, until the person allows names.

Three widgets: At the door (small and wide), People, and Health.

## Permissions

`INTERNET` and `ACCESS_NETWORK_STATE` (ask Identity), `RECEIVE_BOOT_COMPLETED` (look again after a restart), `POST_NOTIFICATIONS` (asked for when alerts are turned on). A part of Android's own library for passkeys adds `USE_BIOMETRIC` and `USE_FINGERPRINT`. Check the merged manifest before distributing a build.

It needs Android 14. From that version on, Android itself asks for passkeys, and the app needs no part from Google.

## Build and look

```
gradle -p apps/android :admin:testDebugUnitTest :admin:assembleDebug -PidentityAdmin=identity-admin.example.org
adb shell am start -n com.goreecloud.identity.admin/com.goreecloud.identity.FixtureActivity --es scene busy --es place changes
```

`identityAdmin` is the address that the first page suggests; without it people type it. Only the debug build contains `FixtureActivity`, which shows every page with invented people and without a server. Scenes: `well`, `busy`, `paused`, `new`, `setup`, `locked`, `away`, `stranger`. `--ez widgets true` shows the widgets, `--ez names true` allows names in them.

## Not there yet

- Alerts through GoreeCloud Notify, so that they arrive at once.
- A test with a screen reader, and other languages.
