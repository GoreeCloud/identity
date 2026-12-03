# Release gates (all open unless recorded with exact evidence)
1. Persistent users/groups, explicit RBAC, administrator bootstrap without default credentials, recovery and account lifecycle.
2. OIDC library admission, strict registered redirects, PKCE, discovery/JWKS, token issuance/revocation and real client interoperability; independent OpenID conformance.
3. Passkeys, MFA/recovery, session management, lockout/rate limits, privacy-safe security logs; independent abuse and security assessment.
4. Web and Android real authentication, accessibility, native device tests, signing and reproducible artifact publication.
5. Database migration, encrypted backups, isolated restore, key rotation, operational runbook, measured resource usage.
6. MIPS qualified integration and test application migration; rollback to Authentik; owner acceptance before production.
7. SAML/LDAP/SCIM/proxy capabilities as needed for actual ecosystem parity.
No Stable release, real user sign-in, signed Android release, live deployment or replacement is authorized by these initial source files.
