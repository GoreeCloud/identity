# Access-token check for Go services

Checks GoreeCloud Identity access tokens in a receiving service, under the [service access-token profile](../../../docs/SERVICE-ACCESS-TOKENS.md). Services share this module instead of keeping their own copy of the checks. Development only: no real issuer or caller uses it.

- `Connect` reads one issuer's metadata and returns a verifier. The service supplies the issuer, its own client ID and credential, and every client it accepts. None of it may come from a token.
- `Verify` checks a token offline. A revoked token can still pass until it expires.
- `VerifyOnline` also asks Identity whether the token is still live. Use it for writes, administration, and personal or family data.
- `LoadClientKey` reads the key this service signs in with. Set it as `Config.Key`. `Config.Secret` still accepts a shared secret, but never both.
- `ClientKey.SignIn` adds the same proof to a request that this module does not make, such as an app's sign-in, renewal or sign-out.
- `Exchange` swaps a caller's token for one that names an owning service, for reads only.

List a client as `Person`, `Service` or `Intermediary`. An intermediary, such as Mesh, calls for someone else. The verified `Principal` then names the real caller in `Subject` and sets `Intermediary`.

`cmd/client-key` makes a key file and prints its public half for registration. See [signing in with a key](../../../docs/SERVICE-ACCESS-TOKENS.md#signing-in-with-a-key).

A verified token is not permission. The service must still decide whether that caller may do this.

`go-jose` performs all signature work and is the only dependency. From this folder, run `go vet ./...` and `go test -race ./...`. The tests use a stand-in for Identity.

The code comes from Mesh's verifier at GoreeCloud/mesh `07d5fc2c25d4d04bb63da1769d1d5439948cb87f`, which Identity's CI tests with the real engine. This module itself is tested with the real engine only when it signs in with a key: an online check, a revoked token and an exchange. Mesh still uses its own copy.
