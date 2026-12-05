# GoreeCloud Identity

Independent, open-source, self-hosted identity and access management for personal and family infrastructure. Greenfield development, not a fork or rebrand of Authentik or Keycloak.

**0.1.0-dev — non-production foundation.** The policy evaluator, redirect validation, isolated Argon2id password-record primitive and capability status service are implemented; no login, credential storage, token issuance, SAML, federation, or production authentication yet. Never place this service in front of protected resources.

## Develop
- `go test ./...` and `go vet ./...`
- `go run ./cmd/identity serve` (loopback status endpoint only; port 8087)
- `go run ./cmd/identity evaluate < fixtures/policy.json` (synthetic offline policy decision; not a trusted authorization endpoint)
- `cd web && npm ci --ignore-scripts && npm run build` (React web status console)
- Android: open `android/` with Android Studio, JDK 17+, platform 37.1; `gradle :app:assembleDebug` using Gradle 9.4.1. No signing key in source.
- `docker compose up --build` (local status-only service; no production deployment)

See [architecture](docs/architecture.md), [security](SECURITY.md), [research](docs/research.md), [acceptance](docs/acceptance.md), and [third-party notices](THIRD_PARTY.md).

## License

GoreeCloud-owned source is covered by the [Apache License 2.0](LICENSE). Existing third-party terms and notices remain applicable; see [third-party notices](THIRD_PARTY.md).
