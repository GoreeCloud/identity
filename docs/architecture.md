# Architecture decision 001 — independent core
A Go modular monolith is the initial backend, with React web console and Kotlin/Jetpack Compose Android companion. PostgreSQL is the proposed durable account, grant, session and audit store. Do not publish credentials or implement cryptographic primitives. Evaluate and pin ZITADEL OIDC or Ory Fosite after review of licensing, transitive dependencies, security advisories, storage semantics and conformance; neither library is integrated yet.

Trust boundaries: browser/Android clients are untrusted; only validated identities, server-owned policy and explicit least-privilege grants may authorize access. Administrative API must require step-up authentication and immutable audit evidence. The current offline evaluator accepts synthetic input only; caller-supplied grants are never trusted in production.

MIPS: GC UI provides shared components/tokens; Identity issues and verifies identities; Mesh coordinates scoped integrations; GoreeShield owns privacy/consent and retention; Wardveil owns threat detection and incident response. No MIPS production integration is claimed.

Planned Android features: account overview, application launcher, session revocation, approval requests with explicit transaction binding, platform passkeys, recovery guidance. No password or token stored in this initial preview. Use external browser authorization code + PKCE, verified HTTPS App Links, Android Keystore and revocable tokens. Web uses server-side session/BFF, not browser localStorage tokens.

Deployment: private staged test instance only after functional provider and security gates. No change to existing Authentik authority, DNS, proxy or applications before explicit acceptance.

Initial security primitives: strict exact redirect registration checks (HTTPS; explicit IP loopback HTTP only), and versioned Argon2id password records. No credential persistence, account creation, authentication endpoint or token issuance is wired. OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html .
