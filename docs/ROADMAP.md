# GoreeCloud Identity — roadmap

| Document control | Value |
| --- | --- |
| Internal document revision | rev.8 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-23T07:00:00+00:00 |
| Status | Development candidate; not release-qualified |
| Owning source | GoreeCloud/identity/docs/ROADMAP.md |

## Qualified foundation

Exact development revision `e9725a4497e40b72ec43640dd2d3105500507ab4` passed both mandatory hosted checks in [run 49119298683](https://github.com/GoreeCloud/identity/actions/runs/49119298683), including embedded and MariaDB authentication, consumer OIDC sessions, Chromium and distribution qualification. This is historical exact-revision evidence, not proof that a later documentation or source commit has passed CI.

The backend source import, isolated authentication/session lifecycle, registration generator, and web control have development qualification evidence. Fresh authentication and retry handling: Passed in both database fixtures at the exact qualified baseline. These results do not constitute deployment or release approval.

## Next engineering milestones and acceptance gates

| Milestone | Required evidence |
| --- | --- |
| Complete candidate qualification | Both exact-revision required checks; failed and skipped tests resolved without weakening safeguards |
| First real consumer integration | An approved app owner and issuer, reviewed disabled registration, callback and domain ownership, maintained platform OIDC library, protected app session/token storage, subject-based authorization, positive/negative login/logout tests and recovery; no fixture deployment |
| Native product experience | Approved GC UI, system browser, OS credential storage, platform redirect and physical-device acceptance; official branding and accessibility verification |
| Account security | Rules [approved on December 22, 2026](ACCOUNT-SECURITY.md); permanent host name approved on December 23; still needed: real devices, reauthentication and an account page |
| Release rights and supply chain | Complete third-party notices, source-delivery and asset-rights review, current dependency and vulnerability qualification, signed artifacts/commits and review gates; see [distribution rights and branding gates](DISTRIBUTION-RIGHTS.md) |
| Independent self-hosting | An [installation package](../deploy/README.md) is rehearsed but not deployed. Reviewed deployment, TLS, least privilege, backup and verified restore, upgrade/rollback and storage architecture; maintain existing service continuity. Disposable MariaDB logical recovery passed at 6828789 in hosted run 49310970156; production backup/restore and migration remain unqualified; see [engineering gates](ENGINEERING.md). |
| Original features and engines | Requirements, provenance, license review, interoperability and independent acceptance before additional imports |

## Mandatory integrated platform systems

| System | Current development boundary |
| --- | --- |
| GoreeCloud UI | Pinned web control source and Chromium tests; full login UI, native adapters, accessibility and product acceptance outstanding |
| GoreeCloud Mesh | Applicable integration authority; authenticated operational interface not qualified |
| GoreeCloud Identity | Owning authority; isolated engine and consumer protocol tests, not production acceptance |
| Open Sync | Not applicable to current authoritative credential/database storage; broader app-state integration must be assessed for native products; credentials must not be duplicated into sync |
| Wardveil | Applicable; isolated security tests are not a verified operational cybersecurity integration |
| GoreeShield | Applicable; minimal claims tests are not a verified operational privacy integration |

Unqualified or undetermined applicable integration blocks Anchor eligibility. No delivery dates, release status or production commitments are asserted. See [engineering gates](ENGINEERING.md), [features](FEATURES.md) and [integration contract](SIGN-IN-WITH-IDENTITY.md).
