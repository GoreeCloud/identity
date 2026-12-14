# Identity Spaces

Internal document revision: rev.1
External document version: 0.1 (development draft)
Last edited: 2026-12-14T15:32:09+00:00
Status: founder-approved feature; initial development slice, no live deployment.

Identity Spaces allows a person to choose an independently enrolled identity before authentication. Distinct principals may have the same email across separately configured realms; email is never the subject key or a credential-routing mechanism. Use ordinary roles and workspaces for organizational access unless identity separation is required.

The reusable web renderer accepts a reviewed list of two to eight labels and distinct same-origin POST routes, with server-generated CSRF. It does not discover accounts or collect credentials. The application must enforce route availability, CSRF, a fixed trusted issuer per route, OIDC transaction validation, and authorization. Existing sign-in controls remain unchanged. Never infer a privilege from the label or the selected route.

The isolated runtime fixture creates two synthetic realms with the same email and different random passwords. It exercises interactive authorization code plus S256 PKCE, signed issuer/audience/nonce validation, independent subjects, wrong-space password denial, no silent cross-space session, wrong-realm online token rejection, and isolated administrative logout. It uses the existing disposable server and its trusted loopback TLS fixture. Hosted engine acceptance is pending; syntax and local renderer unit tests alone do not establish authentication isolation.

Remaining acceptance: maintained relying-party library and actual route integration, browser/native switching and accessibility, separate recovery and phishing-resistant privileged MFA, consumer data authorization, independent backup/restore, security and privacy integrations, release rights and exact-revision checks. No automatic account linking, provisioning from email, production realm migration or credential copying. No production routes, accounts or services changed. Roll back with a reviewed revert before any release; existing sign-in remains unchanged.

See [Sign In with Identity](SIGN-IN-WITH-IDENTITY.md) and [Engineering gates](ENGINEERING.md).
