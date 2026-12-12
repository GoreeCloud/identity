# Engineering gates

- Preserve protocol correctness and upstream security patches.
- Build source server; verify no account/admin UI jars in distribution.
- Exercise OIDC discovery, auth code + PKCE, login, logout, token refresh, admin/account APIs, MFA/passkeys and denial cases with disposable realms.
- Keep independent UI, Mesh, Open Sync, Wardveil and GoreeShield integrations unqualified until tested. Identity owns authentication and authorization; do not invent cryptography.
- Confirm license inventory and dependency/security scans; verify exact revision in CI before review or merge.
- Rollback: do not merge the draft until acceptance; no existing runtime is modified.

The runtime qualification harness creates a disposable realm and public native client with S256 PKCE; it verifies login form submission, state, correct and wrong verifier, code replay denial, token refresh, userinfo, account REST, and admin denial. The legacy admin CLI password grant is used only to bootstrap the isolated fixture, not as a recommended native login flow.

The disposable smoke server uses loopback HTTPS and a freshly generated certificate trusted only by its Python client, with normal certificate and IP verification. Secure session cookies must remain enabled. Native callback uses an unserved loopback HTTP URI and the harness checks its location without following it.

Hosted run 49032731596 passed both required checks on bf54889140625e0111e7f6cd1fbe10292c77ceca, including 158 common tests (1 skipped) and the complete native PKCE/REST fixture. The subsequent vendor reduction has its own required qualification; the distribution test inspects the actual nested vendor JAR for excluded React assets and retained login dependencies.
