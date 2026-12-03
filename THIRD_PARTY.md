# Third-party and shared components
Original project code is licensed Apache-2.0. Shared GoreeCloud UI source is pinned at 25b873c121c72d0352136d245e5cb66863ba0be1 and its original license is retained in third_party/gc-ui/LICENSE. Only selected source is imported; preserve attribution and review source updates. Web dependencies are separately locked. Android uses Gradle-resolved AndroidX/Compose libraries; dependency verification and full license/SBOM admission are remaining gates. Protocol SDKs in the research document are candidates, not included dependencies.

Password records use official Go x/crypto Argon2id v0.59.0 with random 128-bit salts, 64 MiB memory, three iterations and one lane. This is an isolated credential primitive, not production authentication. License: third_party/go-crypto/LICENSE. Transitive modules are pinned in go.sum; full SBOM and vulnerability review remain open.

ZITADEL OIDC v3.53.2 (Apache-2.0), used for S256 PKCE; pgx v5.13.0 (MIT), used for staged PostgreSQL storage. Original licenses are in third_party/. Full dependency admission remains open.
