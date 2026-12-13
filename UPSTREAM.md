# Upstream provenance

- Classification: Rebranded Import.
- Source: https://github.com/keycloak/keycloak
- Tag: 26.8.2
- Commit: e514445f9dcdabc5bdcf67cab56c1e49655de067
- License: Apache-2.0; retained components keep their original terms.
- Imported using a Git archive of the exact commit, not a submodule or fork dependency.

Excluded from this candidate: upstream automation and agent configuration, IDE settings, Kubernetes operator, account/admin browser applications, and their UI-specific JavaScript client/shared libraries. Source tests, documentation, authentication templates and shared theme assets remain to preserve maintenance and secure browser-based authentication. The upstream JS lockfile is retained pending dependency closure validation. No upstream workflow is activated.

Changes: remove UI Maven artifacts and JavaScript build entries; disable unavailable console features; preserve account/admin REST APIs and generated OpenAPI resources. Keep upstream Java namespace and Maven coordinates for compatibility. Do not publish artifacts to upstream coordinates.

Review upstream security fixes against the pinned source and integrate via scoped reviewed commits. Reassess dependency and asset notices before any distribution.

Runtime product display name and distribution archive prefix are GoreeCloud Identity; upstream package names, theme names, protocol identifiers, source attribution and build launcher stay compatible. Some upstream authentication visuals remain until native replacement.

Account REST routing is independent of console theme initialization; removed console routes fail closed. The base account/admin localization theme remains available for API messages. Build display metadata uses GoreeCloud Identity.

The console-free vendor build excludes React, React DOM, the associated Rollup replacement plugin, and unused console-era root JavaScript development dependencies. The refreshed pnpm 11.1.1 lockfile contains 101 package resolutions (previously 1,004); no new resolutions or changed retained resolution integrity were observed. PatternFly variants, rfc4648 and the existing upstream OIDC iframe crypto shim remain because retained authentication resources reference them. Independent security review of the iframe fallback is outstanding.

GoreeCloud Identity no longer emulates Web Crypto for nonsecure contexts in the OIDC session-status iframe. Session monitoring requires browser-native secure-context digest support and returns an error on unavailable storage/network/cryptography or mismatched client/origin. The upstream iframe compatibility shim and its bundler were removed; secure login/passkey assets remain. No changes to server token signing or encryption algorithms.
