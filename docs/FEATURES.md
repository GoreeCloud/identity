# GoreeCloud Identity — features

| Document control | Value |
| --- | --- |
| Internal document revision | rev.3 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-13T12:07:40+00:00 |
| Status | Development candidate; not release-qualified |

| Capability | Evidence / status |
| --- | --- |
| Independent Keycloak-derived source engine | Imported on draft branch; hosted Linux JDK 21 distribution builds passed |
| Account and administration web console exclusion | Artifact absence and route denial checked in disposable runtime |
| OIDC discovery and administrative authentication | Disposable runtime passed |
| Browser login, S256 authorization code exchange, wrong verifier denial and userinfo | Reached expected results on prior TLS fixture |
| Authenticated account API, refresh, replay denial and missing-audience denial | Passed at exact head bf54889140625e0111e7f6cd1fbe10292c77ceca, hosted run 49032731596; passed again at c1e0852; secure iframe revision requalification pending |
| SAML, MFA/passkeys, federation and storage | Imported engine capabilities; not independently qualified for this product |
| Native clients, additional engines, original features and MIPS integration | Not implemented or not qualified |

React and React DOM were removed from the candidate vendor build; hosted build and full packaged runtime passed at c1e0852 (run 49033117723). Subsequent asset-only vendor reduction and secure iframe changes await full requalification.

No feature is represented as Stable or Anchor. See [provenance](../UPSTREAM.md) and [engineering gates](ENGINEERING.md).
