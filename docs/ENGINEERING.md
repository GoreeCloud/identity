# Engineering gates

| Document control | Value |
| --- | --- |
| Internal document revision | rev.4 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-14T14:47:15+00:00 |
| Status | Development candidate; not release-qualified |
| Owning source | GoreeCloud/identity/docs/ENGINEERING.md |

## Current qualification and release boundary

Exact development revision `e9725a4497e40b72ec43640dd2d3105500507ab4` passed both mandatory hosted checks in [run 49119298683](https://github.com/GoreeCloud/identity/actions/runs/49119298683), including embedded and MariaDB authentication, consumer OIDC sessions, Chromium and distribution qualification. This is historical exact-revision evidence, not proof that a later documentation or source commit has passed CI.

Fresh authentication and retry handling: Passed in both database fixtures at the exact qualified baseline. The historical engineering entries below retain their original checkpoint status; later exact evidence supersedes historical pending statements, not the acceptance gates. See [feature inventory](FEATURES.md), [roadmap](ROADMAP.md) and [integration contract](SIGN-IN-WITH-IDENTITY.md) for current scope.

## Isolated relational database recovery qualification

The preceding neutral-background revision df684c11fd4407193a06edd8194f54bd5b8133dd passed both mandatory hosted checks in [run 49127059193](https://github.com/GoreeCloud/identity/actions/runs/49127059193). The background-artwork exclusion candidate 6a7dcf195ffccc88a2c10f9b1ff9c0e9c056e603 passed source integrity and engine build in [run 49127682814](https://github.com/GoreeCloud/identity/actions/runs/49127682814); runtime and distribution acceptance were pending at preparation. The recovery follow-up is independent of UI changes and retains all prior protocol, security and distribution gates.

Restart persistence does not establish recovery into new storage. The new MariaDB test provisions two disposable containers from the existing pinned image, with distinct random credentials, owner-local temporary environment files, invocation-specific labels, random loopback ports and separate anonymous volumes. Both are restricted to GitHub-hosted CI. Only exact newly created fixture container IDs are cleaned up. No host mount, live data or production credential is admitted. The recovery helper checks image, ID, labels, role, loopback port and anonymous-volume identity and refuses shared container, port or storage. It revalidates the target after the backup.

After the existing restart checks, the harness captures synthetic realm/user/client identifiers and the public RSA signing-key set, stops Identity cleanly, and creates a logical backup using the fixture database user. It rejects empty or unexpectedly large dumps (32 MiB acceptance limit), requires an empty target schema, disables generated DROP TABLE statements, and restores only into that separate fixture database. The temporary dump is created with mode 0600 and removed in finally; it is not uploaded, printed or retained as a qualification artifact. Secrets stay scoped to fixture processes; recovery database credentials are removed from the smoke environment before launching unrelated consumer subprocesses. The restored Identity instance starts without bootstrap credentials, must authenticate the original synthetic admin and native account, preserve exact realm/user/client IDs and public signing keys, return the original subject and authorized account data, and deny anonymous account access. This is logical single-database recovery at a quiescent checkpoint, not a claim of encrypted production backup, point-in-time restore, cross-version upgrade, session invalidation, cluster or disaster recovery readiness.

All 43 local regression tests passed, including nine offline recovery admission/cleanup tests (positive simulated transfer; wrong identity/storage/ports; non-hosted execution; shared target/volume; nonempty or changed destination; empty dump). Source, syntax and diff checks passed. No local Docker or database operations were performed. Actual backup/restore, startup and continuity assertions await hosted CI on the exact follow-up revision. No new runtime dependency or production configuration. Preserve the preceding qualified baseline; rollback through a reviewed revert of the test-only changes. The CI recovery test does not authorize production recovery or removal of existing backups.

## Accepted isolated recovery result

Exact 6828789244b0b0dcf793872b01bc7f84831939a6 passed both mandatory checks in [run 49310970156](https://github.com/GoreeCloud/identity/actions/runs/49310970156). The actual MariaDB stage logged successful logical backup and isolated restore at 2026-12-14T14:40:19.2748112Z. The recovered engine verified original realm, user and client IDs, public RSA signing keys, fresh native authentication, original subject and account access, anonymous denial and fixture cleanup. All 43 local tests were rerun successfully. The exact distribution report and scan summary agree on ZIP SHA-256 832a77523348660186df1a79893b070ecd854d9fd70e5d878793f316b28d3bce; 993 SBOM entries, seven reviewed notices, 509 matching archive files, no reported vulnerability findings. This is quiescent, single-database synthetic recovery, not production backup encryption, cluster, point-in-time or cross-version recovery acceptance.

## Historical engineering evidence

- Preserve protocol correctness and upstream security patches.
- Build source server; verify no account/admin UI jars in distribution.
- Exercise OIDC discovery, auth code + PKCE, login, logout, token refresh, admin/account APIs, MFA/passkeys and denial cases with disposable realms.
- Keep independent UI, Mesh, Open Sync, Wardveil and GoreeShield integrations unqualified until tested. Identity owns authentication and authorization; do not invent cryptography.
- Confirm license inventory and dependency/security scans; verify exact revision in CI before review or merge.
- Rollback: do not merge the draft until acceptance; no existing runtime is modified.

The runtime qualification harness creates a disposable realm and public native client with S256 PKCE; it verifies login form submission, state, correct and wrong verifier, code replay denial, token refresh, userinfo, account REST, and admin denial. The legacy admin CLI password grant is used only to bootstrap the isolated fixture, not as a recommended native login flow.

The disposable smoke server uses loopback HTTPS and a freshly generated certificate trusted only by its Python client, with normal certificate and IP verification. Secure session cookies must remain enabled. Native callback uses an unserved loopback HTTP URI and the harness checks its location without following it.

Hosted run 49032731596 passed both required checks on bf54889140625e0111e7f6cd1fbe10292c77ceca, including 158 common tests (1 skipped) and the complete native PKCE/REST fixture. The subsequent vendor reduction has its own required qualification; the distribution test inspects the actual nested vendor JAR for excluded React assets and retained login dependencies.

## Session monitoring security remediation

Baseline c1e0852 passed hosted build and runtime checks (run 49033117723). Source review found the compatibility shim exposed browser crypto emulation, while the retained iframe requires only digest support. In addition, client/origin matching occurred after the no-cookie branch. No exploitation or production impact was demonstrated. The candidate requires native secure-context Web Crypto, checks the initialized client/origin before reading the session cookie, handles errors explicitly, and removes the shim and unused bundler. Six local Node VM regression tests pass; the packaged server smoke adds iframe content and origin-admission checks. These tests do not replace real-browser interoperability or a release security assessment. The asset lock has seven resolutions; retained resolution integrity is unchanged. Rollback is a reviewed revert, never re-enable insecure compatibility without review.

## Packaged distribution evidence

The hardened 230c782 baseline passed required hosted source and runtime checks (49107589909). The previous source Trivy scan was blocked by Maven HTTP 429, so qualification now inventories the actual server ZIP and nested JARs, verifies executable vendor asset boundaries, and creates a CycloneDX SBOM using checksum-pinned Syft. Checksum-pinned Trivy analyzes the SBOM offline with respect to dependency metadata, but requires a current vulnerability database. CI retains only inventory, SBOM and aggregate scan results for seven days; no runtime binary, raw advisory report, fixture credentials, or production data is uploaded. High/critical findings fail the required engine check; all findings and license attribution remain subject to review. No release or complete reachability claim is implied. Exact PR head is checked out in CI; strict synchronization with main remains required. Rollback is a reviewed revert, never a waiver of security findings.

## Packaged dependency maintenance

Run 49108165096 passed full build and TLS runtime but correctly failed the new vulnerability gate. The retained distribution inventory confirmed 481 JARs and exactly one executable shared vendor JS file; CycloneDX listed 993 components. An independent offline scan of that SBOM reproduced the aggregate findings. The maintenance candidate explicitly manages reviewed Guava JRE 33.8.0 and MariaDB Connector/J 3.5.11 at the parent dependency-management boundary. These releases are published stable versions on the respective maintained upstream lines, not changes to database server or protocol versions. Full build, distribution inventory, SBOM exact package identity checks and vulnerability gate must pass before acceptance. MariaDB-specific integration testing, full license review and browser interoperability remain outstanding. Rollback is a reviewed revert with the security gate retained; no live database was touched.

## Relational database qualification

The MariaDB-specific smoke path uses the same built ZIP and complete native protocol fixture against the official MariaDB 11.8 Linux amd64 image pinned by manifest digest 2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8. It is restricted to disposable GitHub-hosted runners, binds only a random loopback port, generates fixture-only credentials, mounts no shared or production data, and removes the exact container and anonymous volume after testing. A clean Identity restart verifies realm, user and client persistence and fresh authenticated account access. JDBC TLS is disabled only for this isolated local fixture; production TLS, storage and backup/recovery remain separate acceptance gates. Full MariaDB hosted verification is pending.

Exact e201d8d4047c4011a6efec30be4705bb3264c0b8 passed both required hosted checks in run 49108556262. Retained evidence and independent offline Trivy rescan confirm no reported vulnerabilities across the 993-component SBOM, including all five previous findings cleared. Actual packaged Guava and MariaDB JAR versions matched the reviewed pins. This is not complete license, reachability, real database or release clearance.

## Session lifecycle qualification

Exact 8a033985c34b97c1cb4be7a237bf46bd4c0e7ef4 passed both mandatory checks in run 49108918502, including MariaDB authentication and restart persistence. The next candidate explicitly configures refresh rotation and zero reuse in its disposable realm, verifies two successful rotations, denies reuse of an original refresh token, tests RFC 7009 revocation and idempotent repeat, and verifies administrative logout invalidates two independent sessions at the online token and userinfo endpoints. Both embedded and MariaDB fixtures use these checks. This does not change production realm defaults or assert instant invalidation of offline-validated JWTs at independent relying parties. Full hosted qualification pending.
