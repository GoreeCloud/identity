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
