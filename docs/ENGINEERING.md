# Engineering gates

- Preserve protocol correctness and upstream security patches.
- Build source server; verify no account/admin UI jars in distribution.
- Exercise OIDC discovery, auth code + PKCE, login, logout, token refresh, admin/account APIs, MFA/passkeys and denial cases with disposable realms.
- Keep independent UI, Mesh, Open Sync, Wardveil and GoreeShield integrations unqualified until tested. Identity owns authentication and authorization; do not invent cryptography.
- Confirm license inventory and dependency/security scans; verify exact revision in CI before review or merge.
- Rollback: do not merge the draft until acceptance; no existing runtime is modified.
