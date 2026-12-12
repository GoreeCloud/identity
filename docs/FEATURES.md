# GoreeCloud Identity — features

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-12T22:10:45Z |
| Status | Development candidate; not release-qualified |

| Capability | Evidence / status |
| --- | --- |
| Independent Keycloak-derived source engine | Imported on draft branch; hosted Linux JDK 21 distribution builds passed |
| Account and administration web console exclusion | Artifact absence and route denial checked in disposable runtime |
| OIDC discovery and administrative authentication | Disposable runtime passed |
| Browser login, S256 authorization code exchange, wrong verifier denial and userinfo | Reached expected results on prior TLS fixture |
| Authenticated account API, refresh, replay denial and missing-audience denial | Expanded qualification pending |
| SAML, MFA/passkeys, federation and storage | Imported engine capabilities; not independently qualified for this product |
| Native clients, additional engines, original features and MIPS integration | Not implemented or not qualified |

No feature is represented as Stable or Anchor. See [provenance](../UPSTREAM.md) and [engineering gates](ENGINEERING.md).
