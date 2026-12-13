# Sign In with Identity

| Document control | Value |
| --- | --- |
| Internal document revision | rev.8 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-13T13:48:33+00:00 |
| Status | Integration contract proposal; isolated conformance fixture; no deployment |

Sign In with Identity is the first-party sign-in capability for participating GoreeCloud applications and services. Identity is the sole account and authentication authority; individual apps retain domain-level authorization. Use OpenID Connect (OIDC) Core and OAuth security best current practice (RFC 9700); native apps use RFC 8252. No proprietary authentication protocol or shared password database.

## Consumer integration

| Setting | Native public client | Confidential server-side web client |
| --- | --- | --- |
| Client identity | Unique per app/platform | Unique per service |
| Client authentication | None; no embedded client secret | Server-held credential; never sent to frontend |
| Flow | Authorization code, PKCE S256 | Authorization code, PKCE S256 |
| Redirect | Platform-claimed HTTPS URI or approved native redirect; desktop loopback where appropriate | Exact HTTPS callback |
| Session | System authentication browser, protected OS token storage | Backend session, Secure/HttpOnly cookies |
| Initial scope | openid; profile only when required | openid; profile only when required |

Register each client through an authorized administrator with precise redirects and least privilege. Disable implicit and resource-owner password grants for consumer clients; no wildcard callbacks or open dynamic registration. Obtain the approved issuer and discover endpoints via its `/.well-known/openid-configuration`. No operational issuer/domain is approved by this document.

On the user-facing Sign In with Identity action, create a transaction-bound random state, nonce and PKCE verifier; launch the authorization endpoint using the discovered issuer. On callback, compare state, enforce the redirect and issuer, exchange the code with the verifier, and validate the signed ID token against the trusted issuer's JWKS, allowed algorithms, issuer, audience/authorized party, nonce and lifetime. Use a maintained platform OIDC library; the test verifier in tools is not a production SDK. Keep access tokens audience-scoped; identity keys are issuer plus subject, not email. Do not use an ID token as an API bearer token. App roles and API authorization are separately enforced.

The first interactive authentication establishes an Identity browser session. Other registered clients may reuse it when policy, consent, session lifetime and the user agent permit. An unauthenticated silent request returns login_required; do not bypass interactive login. Applications can request step-up or reauthentication when appropriate. Logout and revocation use supported OIDC/OAuth endpoints; individual app sessions and offline JWT expiration still require enforcement. Service-to-service credentials are a distinct authorization flow, not a user sign-in button.

## Reviewable client registration

The offline generator emits a disabled Keycloak client representation, with no secret or live issuer:

```sh
python3 integrations/oidc/client_registration.py --client-id calendar-web --kind web --redirect-uri https://calendar.example.invalid/callback --logout-uri https://calendar.example.invalid/signed-out
```

The reserved example domain is illustrative only. Review the resulting JSON before any authorized registration. The tool does not access a server, check domain ownership, enable clients or provision secrets. Default scopes are empty; add `--profile` only when needed. It requires canonical HTTPS callbacks, or an explicit IPv4 loopback HTTP callback for native apps, rejects wildcard and ambiguous URLs, and disables implicit, password and service-account grants. An omitted logout redirect uses Keycloak's explicit no-redirect sentinel rather than its fallback to login redirects. Native loopback ports remain subject to the engine's RFC 8252 behavior. Other native callback schemes and IPv6 loopback are not supported by this conservative initial generator; use separately reviewed registration for those cases. Application ownership, consent, domain authorization, secret provisioning, API roles and activation require separate review. This is a registration helper, not a runtime policy enforcement engine.

Exact ec7345f2f1b7cb86491fc4d70bcc98e4e2a2f839 passed hosted run 49113951350: both generated client records imported disabled, fields and scopes read back, synthetic clients activated and SSO lifecycle checks passed in both database fixtures. The follow-up fixture tests authorization denial before activation for all three clients, verifies activation readback, and adds a third minimal-scope native client. It checks signed identity claims and UserInfo for minimal disclosure, rejects a logout redirect when none was approved, disables the client, checks online authorization/refresh/UserInfo denial, and verifies that other clients remain functional. Exact 2eb6abaa3b8bb6fd572420fe6e1e603bc2e8b2aa passed hosted run 49114815165 in both database fixtures, including the added runtime assertions, seven notices, 509 matching archive files and no reported SBOM vulnerabilities. Disabling an app is not a promise of instant offline JWT invalidation, removal of its local session, or irreversible revocation after reactivation. No live registration is performed. Seven local generator tests passed.

## UI and privacy

Exact visible label: **Sign In with Identity**. Final design uses approved GoreeCloud UI components and official assets; no invented brand mark. Native/system authentication, accessibility, consent, account selection, MFA/passkeys and recovery must be qualified. No app collects the Identity password directly. Limit scopes and disclosures; no advertising or tracking. First-party clients are admitted by authorized registration; external third-party onboarding requires separately approved trust and privacy review.

## Reusable web sign-in control

`integrations/web/sign_in.py` supplies a server-rendered native HTML form with the exact label **Sign In with Identity**, a GC UI large button, a same-origin root-relative POST route and a hidden server-generated CSRF token. It renders unavailable state as a disabled button and visible status, without scripting, external assets or direct credential collection. It is a consumer integration control, not a hosted Identity login page, SDK or production auth backend.

The consuming application must validate CSRF against the authenticated or pre-login session, enforce availability and request limits server-side, initiate OIDC through a maintained library, manage state/nonce/PKCE and session cookies, validate callbacks, and prevent open redirects. Use a trusted document base (CSP `base-uri 'none'` and `form-action 'self'`), avoid caching or logging per-session HTML/CSRF tokens, and do not rely on disabled controls for authorization. Example using trusted server-provided values: `render_sign_in_form("/auth/identity/start", csrf_token)`. The app owns that endpoint; this module does not implement it.

Import the canonical GC UI `tokens.css` followed by `components.css` from the same reviewed local source, with `gc-app` on the document body. The immutable pin in `integrations/web/gc-ui-pin.json` records current protected main bdef9afce94e60ac5845f6378c08eedec18244ca (1.1.0 development source), full file Git blob/SHA-256 values and original MIT license. `python3 integrations/web/verify_gc_ui.py /path/to/reviewed/gc-ui` verifies the checkout before consuming those assets; no mutable runtime fetching. Preserve the upstream license with the assets. No UI CSS or app component is added to the engine distribution. Review and update the pin when GC UI protected main advances. Source-level integration is not Stable 1.1 release acceptance, visual/accessibility or browser/device qualification. Native platform controls require their own approved UI adapters; no invented Identity mark.

## Disposable browser integration qualification

The server-rendered web control and pinned GC UI source passed hosted qualification at 286d521b214aa0c18e3e9ad0dbb52d8fd13d2cc4 (run 49115503806). The follow-up browser regression launches an installed Chromium with a disposable profile and a loopback-only Python fixture endpoint. It exercises the actual rendered control at 900px and 320px CSS viewports, minimum 44px target height, visible keyboard focus, native Enter submission, session-bound CSRF and origin rejection, and unavailable-state rendering and server denial. It serves only the independently verified GC UI CSS from the reviewed checkout and sets no-store, nosniff and restrictive CSP headers. No browser binaries are downloaded by the test and no new runtime dependency is introduced.

Run `GC_CHROME_BIN=/path/to/reviewed/chromium node integrations/web/browser-smoke.mjs /path/to/reviewed/gc-ui` with Node 22+ and an existing reviewed browser. The hosted source-integrity job uses its preinstalled Chromium. The fixture endpoint acknowledges a synthetic sign-in request; it does not contact Identity, authenticate a user, issue a token or establish a real application session. Its single disposable HTTP loopback session is not a production HTTPS session implementation. The browser test is not manual visual signoff, screen-reader, Firefox/WebKit, mobile native-device or live OIDC application acceptance. Consumer backend integration with a maintained OIDC library remains necessary. No fixture files are included in the engine distribution.

## Maintained OIDC consumer-library qualification

Exact 40fda448284665ab1634a00c778746e674d5e32c passed both hosted checks in run 49116273102, including Chromium, both databases and archive security verification. The next fixture connects the reusable sign-in form to a disposable HTTPS relying party and the actual built Identity engine, using openid-client 6.9.1, jose 6.3.1 and oauth4webapi 3.8.9. All three exact registry integrity values are locked; installed MIT license files were checked, npm audit reported no findings at review, and scripts are disabled during CI installation. These dependencies are fixture-only and not distributed with the Identity engine. They are not an approval of all future consumer dependency versions.

The Node fixture performs trusted HTTPS issuer discovery, library-generated PKCE/state/nonce, confidential-client code exchange, JWS signature validation (explicit non-repudiation checks enabled), subject-bound UserInfo and a fresh Secure/HttpOnly application session. The Python protocol driver checks invalid CSRF and foreign origin, missing prelogin cookie, altered state, successful callback and minimal subject-only session, anonymous session denial and callback replay rejection. All credentials and TLS files are disposable, local to the existing smoke run. Secrets enter the fixture through stdin, not arguments or logs. The fixture is single-session, loopback-only, and deliberately not a production application framework, persistent session store or deployable identity SDK. It does not provide native-device/browser OIDC integration, production logout propagation or comprehensive threat-model acceptance.

Exact 9f71fdcab25ca35c3a8fc3d7954bcac2c8cd730a passed both mandatory checks in run 49117071932, including the complete relying-party exchange against embedded and MariaDB databases, seven reviewed notices, 509 matching archive files and zero reported SBOM vulnerabilities. The follow-up fixture replaces the single-session state with a bounded ephemeral store (32 combined entries, 120-second pre-login expiry and 300-second authenticated-session expiry). Library-generated per-browser state, nonce, PKCE and CSRF are independent; callback transactions are consumed once before token exchange. Two disposable accounts and separate cookie jars exercise cross-session CSRF and callback rejection, independent issuer/subject-bound sessions and replay rejection. Two additional local unit tests cover isolation, expiry and capacity; 29 total local regressions passed. Multi-user runtime verification awaits hosted qualification. The ephemeral fixture is not a production session store, session-revocation service or deployment-ready SDK. Consumer applications must still integrate a maintained OIDC library and independently qualify their own sessions, authorization, recovery and UI.

## Qualification

The isolated three-client fixture includes a profile-enabled public native client, a confidential web client and a minimal-scope native client, different exact redirects, shared browser-cookie session, PKCE, nonce, signature verification and per-client ID token audience. Tests include no-session silent denial, invalid redirect rejection, cross-client SSO without entering a password twice, and denial of account/admin access. Both embedded and MariaDB smoke runs exercise it. Exact 5e3c6a3495580e089aa263905825de28ab2a3df2 passed hosted run 49112472149 including the initial shared-session test, signed ID tokens, seven reviewed notices, 509 matching archive files and no reported SBOM vulnerabilities. Follow-up fixture checks missing and incorrect confidential client credentials, cross-client authorization code and refresh-token rejection, legitimate refresh rotation, exact registered RP-initiated logout callback and state, denial of unregistered logout redirect, online token/userinfo denial after logout and silent sign-in denial for both clients. These lifecycle assertions passed on 80b83fb in run 49113484526 attempt 2 and the subsequent qualified revisions; they do not guarantee that independent applications clear their own sessions or invalidate offline JWTs immediately. The fixture does not represent actual deployed apps, physical browser/native-device compatibility, MFA, consent UI or production session enforcement. Existing protected branches, MIPS and release gates remain unchanged.

References: https://openid.net/specs/openid-connect-core-1_0.html ; https://www.rfc-editor.org/rfc/rfc8252 ; https://www.rfc-editor.org/rfc/rfc9700 .
