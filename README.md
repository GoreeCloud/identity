# GoreeCloud Identity

Independent identity and access management.

GoreeCloud Identity is a **Rebranded Import** of Keycloak 26.8.2, independently maintained by GoreeCloud. The imported engine lives in `engines/keycloak/`; it is not a runtime dependency on a GoreeCloud-hosted service or a Git submodule.

## Development status

Unqualified source import candidate. The upstream account/admin web consoles are excluded; their REST APIs, server-side authentication flows, browser login templates, and required shared theme resources are retained. Native front ends and original GoreeCloud features are not implemented. No Stable/Anchor claim or production deployment.

## Build from source

Requires JDK 21, Git, network access for pinned Maven and JavaScript dependencies, and adequate storage. Use an isolated workspace with no production credentials.

```sh
cd engines/keycloak
./mvnw -B -pl quarkus/deployment,quarkus/dist -am clean install -DskipTests
```

The server distribution is produced in `quarkus/dist/target`. Compilation alone does not qualify runtime functionality. See [upstream build guide](engines/keycloak/docs/building.md) and [provenance](UPSTREAM.md).

## Native integration

Use standard OIDC authorization code flow with PKCE and an external user agent, not embedded passwords or client secrets in native apps. Use the retained REST APIs through authorized clients. Future engine adapters must preserve issuer, token, session and authorization semantics. All six MIPS integrations remain unqualified; Identity itself is the owning authentication system. No private GoreeCloud endpoints or credentials are required or supplied.

## Project documentation

[Roadmap](docs/ROADMAP.md) · [Features](docs/FEATURES.md) · [Objectives](docs/OBJECTIVES.md) · [Engineering gates](docs/ENGINEERING.md)

Independent deployments must use their own infrastructure, accounts, storage, TLS certificates and credentials. Linux/JDK 21 is the observed hosted build target; other operating systems and production installations are unqualified.

## License

Apache-2.0; see [LICENSE](LICENSE), [NOTICE](NOTICE) and [upstream provenance](UPSTREAM.md). Imported code retains its attribution. No endorsement by upstream is implied.
