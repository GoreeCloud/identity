# GoreeCloud Identity for Android

State: Development. It is not signed for release and not in any store. The founder approved its drawings on December 25, 2026.

The app shows a person how the own account is protected, which devices are signed in and what has changed. It asks about new changes: "It was me" or "Not me". Source: `apps/android`. Kotlin and Jetpack Compose, with the pinned GoreeCloud UI in `third_party/gc-ui`.

## How it signs in

- In the person's own browser, with OpenID Connect and PKCE, as the client `identity-android` (`integrations/oidc/service_access.py`). The app never sees a password, a passkey or a recovery code. It has no window of its own for web pages.
- New password, passkey, new codes and every fresh proof are also Identity's own pages. The app opens them and hears only whether the step was finished.
- It keeps one renewable sign-in, encrypted with a key that Android's key store does not give out. Nothing is part of a backup. Signing out ends it on the server, too.
- An answer counts only once, only for the step that this app began, and only for the same person as before.
- "Not me" and removing a passkey need a sign-in of the last 5 minutes. The server decides that, not the app.

## What it asks the server

Only My account's interface (`/account/api/`): `me`, `changes`, `it-was-me`, `not-me`, `remove-passkey`, `sign-out`, `sign-out-others`, `photo` and `remove-photo`. A change is known only while the admin app keeps the record; without it the app says so.

It looks when it is opened, after each step, and about every 15 minutes while the phone has a connection. Android decides the exact minute and can wait much longer. **An alert is therefore not immediate.**

## Private by default

- The app locks with the phone's fingerprint, face or PIN once it was left for 30 seconds. It is a lock of the screen, not a second secret.
- Screenshots are off until the person allows them, and then only until the app is left.
- The lock screen and the widgets say that something changed, never what, until the person allows details. Many phones show everything on the lock screen. There an alert has no details at all and only opens the app; where the phone hides private things, it names the change after unlocking and offers "It was me" and "Not me".
- No analytics, no advertising, no AI, no other server.

## Profile photo

The person chooses a picture with Android's own chooser, so the app needs no permission and sees no other picture. It places and cuts the picture itself, in memory, and sends only the finished square. The server draws it anew. The app keeps the photo encrypted, like everything else.

## Identity's own movements

After signing in, a line of light goes up the print, its lines light up, and they close into a ring around the person's picture. Then the print comes back. After signing out, the lines go to rest, from the outside in. Both are in `Moves.kt` and need no file from outside. Each plays once. The page below is complete from the start. When Android's animations are off, the finished ring shows for a moment, and the lines simply are at rest.

## GoreeCloud Labs

Settings has a page for ideas that somebody can try before they are finished. There is nothing to try yet, and the page says so. Every idea will be off until the person turns it on, and one press turns all of them off. The phone keeps the choices. Ideas are listed in `Labs.kt`.

## Widgets

Print (small and wide), Changes and Apps. Each has a state for "not signed in", "no connection", "nothing to show" and "needs you".

## Permissions

`INTERNET` and `ACCESS_NETWORK_STATE` (ask Identity), `RECEIVE_BOOT_COMPLETED` (look again after a restart), `POST_NOTIFICATIONS` (asked for when alerts are turned on), `USE_BIOMETRIC` (the lock). The hosted test fails if this list changes.

## Build and look

```
gradle -p apps/android :app:testDebugUnitTest :app:assembleDebug -PidentityServer=identity.example.org
adb shell am start -n com.goreecloud.identity/.FixtureActivity --es scene new --es place changes
```

`identityServer` is the address that the first page suggests; without it people type it. Only the debug build contains `FixtureActivity`, which shows every page with an invented person and without a server. Scenes: `complete`, `codes`, `new`, `quiet`, `offline`, `setup`. `--ez widgets true` shows the widgets, `--ez ideas true` puts two invented ideas into GoreeCloud Labs.

## Not there yet

- Alerts through GoreeCloud Notify, so that they arrive at once.
- Approving a sign-in on another device. Changing name, bio, username and email address.
- Tests on real phones by the person who uses them, a test with a screen reader, and other languages.
