# Containers read-only consumer policy (development proposal)

Tracks Identity issue #2 and Containers issue #6 / draft PR #226.
Reuse the existing exact-grant policy evaluator. No credential or token
is issued, verified or persisted by this increment. All inputs to the
policy primitive must come from trusted server-owned state and the
future independently qualified authentication layer, never decoded
client claims or caller-supplied grants.

`EvaluateContainersRead` checks the server-configured expected issuer,
audience and client; active nonrevoked session, validity interval,
request correlation, and exact subject/resource/action grant. Only the
`containers.read` action is admitted. `ContainersResource` distinguishes
host inventory and individual native sessions using a domain-separated
SHA256 of the exact delimiter-safe host/kind/resource tuple. This
keeps the existing identifier length bound and avoids ambiguous
concatenation. The hash is not anonymization, authentication or proof
of enrollment. Identifiers remain private server-owned mappings.
Explicit denial and default denial remain in force. Invalid, absent,
expired, revoked and unmatched inputs return a minimized denial.

The session reference and request are correlation fields, not
credentials. The trusted provider must load durable session status and
grants on every authorization, verify audience/issuer/client from the
admitted protocol implementation, bind the exact enrolled host and
resource, and enforce revocation/expiry/decision-to-disclosure races
before releasing any data. A client cannot select its own trusted
configuration. Policy alone is insufficient for authentication.

The separate storage/PKCE and client readiness draft PRs #3 and #4
remain dependencies. This narrow source increment is independent of
their code and makes no change to authentication, persistence or
deployment. No custom crypto or new dependencies; standard SHA256 for
a grant key only. Mesh, GoreeShield, Wardveil and actual browser/Android
login and remote acceptance remain mandatory. Do not deploy or replace
Authentik using this code.

## Validation

Exact staged policy sources tested offline with the previously reviewed
patched Go toolchain on VPS Mesh; two focused tests (including 17
denial mutations and resource separation), existing evaluator and all
ten subtests passed. Hosted full suite, integration and independent
security assessment remain open. No release gate is closed by this
test. No production configuration or user data accessed.
