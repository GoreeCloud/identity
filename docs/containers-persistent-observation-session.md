# Persistent observation session metadata — staged integration

Development-only stacked proposal for Identity #2, #3, #6 and Containers
#6/#226. Base is the exact storage/protocol draft #3 head d13cb05; the
reviewed policy-only #6 commit 11bb8d3 is included verbatim by cherry-pick
0e23df6 for integration testing. Do not independently promote duplicate
policy changes or assume either prerequisite has merged.

The private store operation consumes an existing one-time, exact-client,
exact-redirect S256 PKCE code and inserts a five-minute observation
session metadata row in the same PostgreSQL transaction. Account and
client row share locks serialize account disable with session insertion.
The code digest, not the raw code, is queried. A session reference is
not a token, cookie, authentication proof or enrollment credential.
No public route or protocol handler calls this private method.

The read operation requires independently verified session context
(subject, session, issuer, audience, client and validity interval) and
trusted server configuration. An exact database statement reloads
session validity/revocation, account and client status, and both
allow/deny effects for the derived host or native-resource read grant.
The existing policy evaluator rejects missing or conflicting grants,
wrong binding, expiry and inactive/revoked records. An earlier valid
decision is not cached. Account disable revokes the subject's stored
observation sessions in the same transaction. Internal exact-session
revocation does not authorize a caller or expose a logout endpoint.

The table addition is confined to the existing unreleased development
schema; no production migration performed. Metadata only, no raw tokens,
passwords, receipts or workload data added. Before actual integration:
qualified OIDC verifier and issuance flow, dedicated client enrollment
and intended audience/scope, durable tenant/session trust and revocation
(including permanent revocation on client disable before any supported
reactivation), expiry cleanup/retention policy, decision-to-disclosure
fencing, source authorization and independent recovery tests. An internal
struct is not verified authentication. No arbitrary client-selected
issuer/audience, real sessions, refresh tokens, or alternative login
path is introduced.

Local offline store/policy build and 14 test/subtest passes under the
previously reviewed patched toolchain. The existing PostgreSQL test
skipped because no isolated database fixture was configured locally.
New database cases are wired into that existing fixture and test exact
code binding, eight concurrent redemptions, old/new path replay,
persisted grant checks across store connections, wrong target or
session claims, revocation, client disable, expiry, deny precedence
and account-disable revocation. Hosted PostgreSQL acceptance remains
required. No new dependencies and no production changes.

## Client lifecycle hardening

The prior d7cf157 head passed all six hosted checks across runs
47500738638 and 47500758220, including the configured disposable
PostgreSQL race suite. The new private disableClient operation updates
the client and permanently revokes its observation sessions and deletes
its outstanding authorization codes in one transaction. IssueCode and
legacy RedeemCode now acquire the same active account/client row share
locks used by the observation-session redemption path. This serializes
the supported disable operation with code issuance and redemption;
the losing transaction must refuse or its issued metadata is invalidated
by disable. Indexes bound the client-specific lookups. No public
administrative route or reactivation API is added. A future trusted
administrator must be independently authorized; direct out-of-band SQL
updates are not a supported lifecycle operation.

The existing disposable PostgreSQL suite now verifies refusal after
fixture-only reactivation, refusal of old codes through both redemption
paths, newly issued session behavior, concurrent disable/issuance/
redemption and unrelated client isolation. CI requires its database
fixture and verbose output, rather than accepting a skipped database
test. Local offline compilation and 14 policy/configuration test and
subtest passes were repeated. Local PostgreSQL fixture remains absent;
new-head real database and hosted acceptance remain pending. No changes
to production accounts, tokens, Authentik, or deployed services.

## Bounded expiry maintenance

The exact prior 91c425c head passed six hosted checks, including explicit
PASS markers for PostgreSQL persistent observation sessions and concurrent
disable-versus-issuance-and-redemption (47501483798, job 145616285480).
The new private maintenance method removes only expired observation
session metadata for one exact configured client/issuer/audience tuple,
using database time and at most 64 rows per invocation. It preserves
unexpired revoked rows, skips locked rows, rechecks scope and expiry at
deletion, and returns only an aggregate deletion count after commit.
There is no scheduled worker, public endpoint, caller-selected cutoff,
production data deletion or authorization-code cleanup. The two-second
context is cooperative; ambiguous commit outcomes require reconciliation.
This is a proposed development retention boundary, not an approved
production retention schedule, audit erasure rule or backup policy.

Local offline build and 15 policy/store test and subtest passes; database
fixture unavailable locally. Hosted mandatory PostgreSQL regression now
covers bounded batches, locked rows, foreign client/issuer/audience,
unexpired revocation preservation, repeat empty cleanup, and refusal of
a missing session reference. New-head hosted qualification is required.
The existing OIDC dependency provides PKCE; provider endpoints and
verified access-token/session binding still require separate review.

## Signed observation-token verification (isolated development)

The exact prior 1ba526f head passed all six hosted checks, including
the explicit PostgreSQL observation-retention test (47504729642,
job 145626324940). This increment adds a private read authorization
boundary using the already pinned Zitadel OIDC v3.53.2 parsing and
signature-validation primitives and existing go-jose v4.1.9 signature
verification. No custom cryptographic algorithm or dependency version
change. A trusted constructor copies one configured RSA public key and
requires an exact key ID and RS256. No token-controlled key location or
network lookup. The deliberately narrow development token profile
requires at+jwt, exact supported header and claims schema, one audience,
configured issuer/client, exact containers.read scope, UUID subject,
session and token ID, integer time claims and at most five minutes of
validity. Duplicate, missing, unexpected or null fields refuse. All
claims used for decisions are checked after signature verification.
The strict subset is not an assertion of general OIDC interoperability.
A successful verification is followed by current persistent session
and exact grant verification; token verification alone cannot allow a
read. No token or raw error is returned to callers or logged.

The existing local offline build and 16 store/policy test and subtest
passes include actual signatures generated with ephemeral fixture keys,
invalid issuer/audience/client/scope/time/identifier rejection,
duplicate claims, altered signatures, wrong key and cancellation.
The mandatory PostgreSQL suite now includes a signed fixture with an
actual persisted session, exact host grant and subsequent revocation.
Local PostgreSQL unavailable; new hosted database qualification
pending. Key custody, rotation and admitted issuer, authentication and
consent flow, protocol conformance, tenant trust, transport, replay
policy and atomic decision/disclosure fencing remain open. No issuer,
login, listener, public route, production credential or deployment is
introduced. All fixture keys are ephemeral and generated only in tests.

## Public-key overlap and retirement verification

The exact a96e093 head passed all six hosted checks, including
TestObservationSignedToken and the explicit PostgreSQL
signed-observation-session subtest (47505667187 job 145629251760).
The new private verification snapshot admits one or two independently
configured, copied RSA public keys with unique IDs and moduli. Each
has a second-aligned half-open issuance window and a verification
retirement deadline no more than five minutes beyond issuance close.
The signed issue time must fall within the authorized issuance window,
and token expiry and current verification time must satisfy retirement.
Only an exact configured key ID can select a key; no network lookup,
unknown-key fallback or caller-controlled trust is admitted. Removing
the old key from the snapshot refuses its previously valid signatures.
This is immutable public-key verification configuration, not persistent
rotation, configuration freshness enforcement, key generation,
private-key custody or token issuance. A compromised key must be
removed immediately rather than relying on its issuance timestamp:
a holder of that key could backdate a signature during overlap.

The rotating verifier reuses current persisted session/grant checks.
The mandatory PostgreSQL fixture now verifies overlapping signatures,
old-key removal and denial of a revoked session under the new key.
Local offline build and 18 test/subtest passes (including two new
rotation tests); PostgreSQL was unavailable locally. Latest hosted
qualification is pending. No private production key or real account
was accessed. Purpose-bound authenticated consent and a dedicated code
flow must precede issuance; the existing generic code/fixture paths
are not an approved issuance authority. The next increment must bind
authorization code purpose, intended audience and consent at issuance,
enforce one-time redemption and independently approved signer custody.
Durable key-policy revision/freshness, compromise response, discovery,
OIDC conformance and actual remote acceptance remain open.

## Purpose-bound approval and code isolation

Prior 192c077 passed six hosted checks including PostgreSQL signed-session
and key-overlap tests (47509406147 job 145640985772). The new private
development store path consumes a one-use durable approval record for
the exact Containers read purpose, subject, client, issuer, audience,
redirect, S256 challenge and bounded approval lifetime. Only test code
creates synthetic approval records; no authenticated consent producer
or token issuance is exposed. Code issuance consumes the approval
and records the digest plus its purpose binding in one transaction.
Generic code redemption excludes purpose-bound codes and Containers
redemption excludes generic codes, mismatched or withdrawn approvals.
Session creation links the same approval transactionally; subsequent
authorization requires the binding and current unwithdrawn approval
in addition to existing current grant and revocation checks. Old
unbound session records are not authorized. Account/client disable
withdraws outstanding approvals; exact approval withdrawal deletes
unused associated codes and revokes associated observation sessions.
These are local store operations, not a public consent endpoint.

Local offline build and 19 test/subtest passes; the local PostgreSQL
fixture is unavailable. Mandatory hosted database tests now cover
one-use concurrency, issuer/audience/subject/redirect/challenge mismatch,
generic/purpose redemption separation, missing/expired/withdrawn
approval, persistent withdrawal and unbound session refusal. The
existing retention and signed-token tests use synthetic approvals.
New schema tables are confined to the unreleased development schema;
no production migration, login change or credentials accessed.
Retention for expired approval metadata, real consent and authenticated
approval creation, signer custody, release fencing and protocol
acceptance remain open. A database row is not independently verified
consent. The dependent CLI Library draft #8 requires its own distinct
purpose-bound approval integration before merging with this revision;
do not reuse Containers approval for catalog access or silently
promote dependent changes.

## Independent consent evidence and approval retention

Prior d4e1c1a passed all six hosted checks, including explicit PostgreSQL
observation-purpose-approval (47510083723 job 145643120102).
New private approval creation requires separate server-owned authentication
and consent adapters, exact flow/subject/client/issuer/audience/purpose/
redirect/challenge binding, affirmative fresh evidence and the earlier
absolute evidence expiry. Active account and client rows are checked in
the insert transaction. One flow ID creates at most one approval while
its record is retained. No live adapter is implemented; synthetic tests
exercise the boundary. A caller assertion is not verified consent.
GoreeShield #49 is synthetic and cannot be substituted for a real
authenticated consent provider. The eventual provider must prevent
renewed/replayed flow evidence after cleanup, establish tenant isolation,
and enforce withdrawal/disclosure fencing. A cooperative context is not
a hard deadline. Ambiguous commit results require reconciliation.

Private expiry maintenance removes only expired purpose-bound codes and
expired unreferenced approvals for the exact configured client, issuer
and audience. A shared 64-row maximum budget covers both types, using
database time and SKIP LOCKED. Preserve approval references to all
remaining sessions (including revoked sessions) and generic codes.
Existing session cleanup must remove expired sessions first where needed.
No automatic worker, production retention approval, audit or backup
erasure, public endpoint or production migration. Local offline compile
and 21 test/subtest passes; the isolated PostgreSQL fixture is absent
locally. Mandatory hosted tests cover dual-evidence refusals, concurrency,
absolute expiry, replay, consent-bound redemption/withdrawal, bounded
retention, locked rows, linked sessions and foreign/generic isolation.
Latest hosted database qualification remains required.
Dependent CLI Library #8 remains on its own reviewed draft; no
Containers-purpose reuse for catalog access.
