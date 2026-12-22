# Identity Spaces

Internal document revision: rev.2
External document version: 0.1 (development draft)
Last edited: 2026-12-14T15:38:33+00:00
Status: founder-approved feature; initial development slice, no live deployment.

Identity Spaces allows a person to choose an independently enrolled identity before authentication. Distinct principals may have the same email across separately configured realms; email is never the subject key or a credential-routing mechanism. Use ordinary roles and workspaces for organizational access unless identity separation is required.

The reusable web renderer accepts a reviewed list of two to eight labels and distinct same-origin POST routes, with server-generated CSRF. It does not discover accounts or collect credentials. The application must enforce route availability, CSRF, a fixed trusted issuer per route, OIDC transaction validation, and authorization. Existing sign-in controls remain unchanged. Never infer a privilege from the label or the selected route.

The isolated runtime fixture creates two synthetic realms with the same email and different random passwords. It exercises interactive authorization code plus S256 PKCE, signed issuer/audience/nonce validation, independent subjects, wrong-space password denial, no silent cross-space session, wrong-realm online token rejection, and isolated administrative logout. It uses the existing disposable server and its trusted loopback TLS fixture. The exact initial signed revision 02801ba54c2ac308e016e2eabda7169bce2e6e6e passed the hosted embedded and MariaDB smoke stages in run 49323086278; final distribution qualification was still running at observation.

Remaining acceptance: maintained relying-party library and actual route integration, browser/native switching and accessibility, separate recovery and phishing-resistant privileged MFA, consumer data authorization, independent backup/restore, security and privacy integrations, release rights and exact-revision checks. No automatic account linking, provisioning from email, production realm migration or credential copying. No production routes, accounts or services changed. Roll back with a reviewed revert before any release; existing sign-in remains unchanged.

See [Sign In with Identity](SIGN-IN-WITH-IDENTITY.md) and [Engineering gates](ENGINEERING.md).

## Browser qualification

The extended loopback browser fixture uses the existing reviewed GC UI pin bdef9afce94e60ac5845f6378c08eedec18244ca and tests both Personal and Restricted controls at 900 and 320 CSS pixels, at least 44-pixel targets, accessible fieldset legend, keyboard focus, and native Enter submission to distinct configured endpoints. It verifies denial for bad CSRF, missing session, foreign origin, unconfigured routes, credential fields, issuer fields, unavailable authority and an accepted-page mismatch. The existing single and dual-method assertions are retained.

All 14 local renderer tests and Python/JavaScript syntax checks passed. Actual local Chromium 159.0.8154.6 completed the extended browser fixture successfully. This is a disposable single-session HTTP loopback control fixture, not a production relying party, real browser OIDC authentication, complete accessibility audit or a native client. No engine configuration or production code is changed by this test follow-up. Hosted exact-revision checks remain required.
