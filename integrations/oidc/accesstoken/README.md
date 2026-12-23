# Access-token check for Go services

Checks GoreeCloud Identity access tokens in a receiving service, under the [service access-token profile](../../../docs/SERVICE-ACCESS-TOKENS.md). Services share this module instead of keeping their own copy of the checks. Development only: no real issuer or caller uses it.

- `Connect` reads one issuer's metadata and returns a verifier. The service supplies the issuer, its own client ID and credential, and every client it accepts. None of it may come from a token.
- `Verify` checks a token offline. A revoked token can still pass until it expires.
- `VerifyOnline` also asks Identity whether the token is still live. Use it for writes, administration, and personal or family data.
- `LoadClientKey` reads the key this service signs in with. Set it as `Config.Key`. `Config.Secret` still accepts a shared secret, but never both.
- `ClientKey.SignIn` adds the same proof to a request that this module does not make, such as an app's sign-in, renewal or sign-out.
- `Exchange` swaps a caller's token for one that names an owning service, for reads only.

Requests to Identity are limited, so that one caller cannot use it up for everyone. Each caller gets a burst of 60 requests, then 20 each second. A service has at most 32 open at once. Beyond that, the call is refused as `temporarily_unavailable` with the reason `busy`. Only callers with a properly signed token are counted. The limits apply to each running service separately.

List a client as `Person`, `Service` or `Intermediary`. An intermediary, such as Mesh, calls for someone else. The verified `Principal` then names the real caller in `Subject` and sets `Intermediary`.

`SignedInAt` is when that person last signed in. Renewing a token does not change it, so a service can require a new sign-in before a risky action: refuse an old time, and let the app sign the person in again with `prompt=login`.

`cmd/client-key` makes a key file and prints its public half for registration. See [signing in with a key](../../../docs/SERVICE-ACCESS-TOKENS.md#signing-in-with-a-key).

A verified token is not permission. The service must still decide whether that caller may do this.

`go-jose` performs all signature work and is the only dependency. From this folder, run `go vet ./...` and `go test -race ./...`. The tests use a stand-in for Identity.

Mesh and Wardveil both use this module. Identity's CI runs their pinned versions of it with the real engine. It also tests signing in with a key there: an online check, a revoked token and an exchange.
