# Upstream provenance

- Classification: Rebranded Import.
- Source: https://github.com/keycloak/keycloak
- Tag: 26.8.4
- Commit: 25276dfef2cd63ca74882346ba44a4d90cf31488
- First import: 26.8.2, commit e514445f9dcdabc5bdcf67cab56c1e49655de067
- License: Apache-2.0; retained components keep their original terms.
- Imported using a Git archive of the exact commit, not a submodule or fork dependency.

Excluded from this candidate: upstream automation and agent configuration, IDE settings, Kubernetes operator, account/admin browser applications, and their UI-specific JavaScript client/shared libraries. Source tests, documentation, authentication templates and shared theme assets remain to preserve maintenance and secure browser-based authentication. The upstream JS lockfile is retained pending dependency closure validation. No upstream workflow is activated.

Changes: remove UI Maven artifacts and JavaScript build entries; disable unavailable console features; preserve account/admin REST APIs and generated OpenAPI resources. Keep upstream Java namespace and Maven coordinates for compatibility. Do not publish artifacts to upstream coordinates.

Review upstream security fixes against the pinned source and integrate via scoped reviewed commits. Reassess dependency and asset notices before any distribution.

Runtime product display name and distribution archive prefix are GoreeCloud Identity; upstream package names, theme names, protocol identifiers, source attribution and build launcher stay compatible. The upstream browser tab icon is replaced by the official Identity icon. Some other upstream authentication visuals remain until native replacement.

Account REST routing is independent of console theme initialization; removed console routes fail closed. The base account/admin localization theme remains available for API messages. Build display metadata uses GoreeCloud Identity.

The console-free vendor build excludes React, React DOM, the associated Rollup replacement plugin, and unused console-era root JavaScript development dependencies. The refreshed pnpm 11.1.1 lockfile contains 101 package resolutions (previously 1,004); no new resolutions or changed retained resolution integrity were observed. PatternFly variants, rfc4648 and the existing upstream OIDC iframe crypto shim remain because retained authentication resources reference them. Independent security review of the iframe fallback is outstanding.

GoreeCloud Identity no longer emulates Web Crypto for nonsecure contexts in the OIDC session-status iframe. Session monitoring requires browser-native secure-context digest support and returns an error on unavailable storage/network/cryptography or mismatched client/origin. The upstream iframe compatibility shim and its bundler were removed; secure login/passkey assets remain. No changes to server token signing or encryption algorithms.

Access per person is a local addition to the OpenID Connect code. `PersonAccess` reads one client attribute, `goreecloud.person-access`; a client without it behaves as upstream. With it, `OIDCLoginProtocol`, `AuthorizationCodeGrantType`, `TokenManager` and `AccessTokenIntrospectionProvider` each ask it once and refuse a person who does not directly hold the client's own role `identityUse`. No token format, signature or protocol message is changed. Check these four places again after every engine update. At the sign-in, `OIDCLoginProtocol` shows the theme's `no-app.ftl`, whose button carries the usual `access_denied` answer to the app; without that page in the theme, with `prompt=none`, and for an answer that is not an address, the app gets the answer at once.

`PersonAccess` also reads one attribute of an account, `access-ends`, with the moment after which somebody no longer has a client. It can only take access away, and it counts for every client, also one without the mark above. `UserInfoEndpoint` is the fifth place that asks `PersonAccess`.

The account interface has one route of its own: `DELETE sessions/apps/{client}` in `SessionResource` ends one person's sessions, online and offline, of one client and leaves every other client signed in. It needs the same `manage-account` role as the routes beside it and uses the engine's own logout code. The administration interface has the same as `POST users/{id}/logout/{client}`, for an administrator who may manage that person.

## Security update to 26.8.4

Upstream 26.8.3 (December 15, 2026) and 26.8.4 (December 21, 2026) fix a large set of published vulnerabilities in the 26.8.2 code this repository imported. See the [26.8.3](https://github.com/keycloak/keycloak/releases/tag/26.8.3) and [26.8.4](https://github.com/keycloak/keycloak/releases/tag/26.8.4) release notes.

The update copies every upstream change between the two exact commits, except in the parts excluded from the import. Six files that also carry local changes merged without conflict. Four needed a decision:

- `pom.xml`: kept the reviewed Guava override. Upstream now uses the MariaDB driver version that was already applied here.
- `js/package.json`, `js/themes-vendor/package.json` and `js/pnpm-lock.yaml`: kept the local console-free versions. Upstream changed only build tools that are not used here. All seven locked packages are identical in 26.8.4.

An automated scan of the 26.8.2 distribution reported no findings while these fixes were already public. Check upstream releases directly as well; a clean scan is not evidence that the engine is current.

A daily workflow now runs `tools/check-upstream-release.py` and fails when upstream has published a newer release.

Identity access-token lifetime correction: calculate a finite access-token expiry from the already recorded issuance timestamp (or an earlier current-clock value), retaining the existing session-expiration cap and session-bound lifetime mode. This prevents a second-boundary crossing during token construction from granting a longer-than-configured token. Upstream source attribution, protocols and cryptography are unchanged.
