<img src="deploy/icon.svg" alt="" width="96" height="96">

# GoreeCloud Identity

| Document control | Value |
| --- | --- |
| Internal document revision | rev.6 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-23T12:00:00+00:00 |
| Status | Development candidate; not release-qualified |
| Owning source | GoreeCloud/identity/README.md |

Independent identity and access management.

GoreeCloud Identity is a **Rebranded Import** of Keycloak 26.8.4, independently maintained by GoreeCloud. The imported engine lives in `engines/keycloak/`; it is not a Git submodule or a dependency on GoreeCloud-hosted infrastructure. The account/admin web consoles are excluded; their REST APIs, authentication flows, browser login templates and required theme resources remain.

## Development status

Exact development revision `e9725a4497e40b72ec43640dd2d3105500507ab4` passed both mandatory hosted checks in [run 49119298683](https://github.com/GoreeCloud/identity/actions/runs/49119298683), including embedded and MariaDB authentication, consumer OIDC sessions, Chromium and distribution qualification. This is historical exact-revision evidence, not proof that a later documentation or source commit has passed CI.

The development candidate supports protocol-qualified Sign In with Identity: native public and confidential web clients, shared SSO, independent users, application registration, least-privilege scopes, and local versus centralized sign-out. Actual production consumers and native platform UI adapters are not yet implemented or accepted. No Stable/Anchor claim, release or production deployment is made.

## Build from source

Requires JDK 21, Git, network access for pinned dependencies and adequate storage. Use an isolated workspace with no production credentials.

```sh
python3 tools/check-source.py
cd engines/keycloak
./mvnw -B -pl quarkus/deployment,quarkus/dist -am clean install -DskipTests
```

The server distribution is produced in `quarkus/dist/target`. Compilation alone does not qualify runtime functionality. See [upstream build guide](engines/keycloak/docs/building.md) and [provenance](UPSTREAM.md).

## Sign In with Identity

Start with the [consumer integration contract](docs/SIGN-IN-WITH-IDENTITY.md). A reviewable client configuration can be generated without accessing a server:

```sh
python3 integrations/oidc/client_registration.py --client-id calendar-web --kind web --redirect-uri https://calendar.example.invalid/callback
```

The example uses a reserved domain and produces a disabled registration without a client secret. Register and activate only after separate authorization and ownership review. Use a maintained OIDC library, authorization code with PKCE, exact redirects and a trusted issuer. Native clients use an external user agent and OS-protected token storage, not embedded passwords or secrets. Web clients keep secrets server-side. Do not use ID tokens as API access tokens.

The reusable web sign-in control and disposable consumer/browser fixtures are in `integrations/`. They are not part of the server distribution, are not a deployable SDK or production session store, and must not be deployed as applications. The [feature inventory](docs/FEATURES.md) distinguishes qualified behavior from pending work.

## Project documentation

[Roadmap](docs/ROADMAP.md) · [Features](docs/FEATURES.md) · [Objectives](docs/OBJECTIVES.md) · [Engineering gates](docs/ENGINEERING.md) · [Sign In with Identity](docs/SIGN-IN-WITH-IDENTITY.md) · [Access tokens for services](docs/SERVICE-ACCESS-TOKENS.md) · [Account security](docs/ACCOUNT-SECURITY.md) · [Run it on your own server](deploy/README.md)

Independent deployments must use their own infrastructure, accounts, storage, TLS certificates and credentials. Linux/JDK 21 is the observed hosted build target; other operating systems and production installations are unqualified. All applicable MIPS and release gates remain open; see the roadmap.

## License

Apache-2.0 for the owning source, subject to retained third-party licenses and notices; see [LICENSE](LICENSE), [NOTICE](NOTICE) and [upstream provenance](UPSTREAM.md). Imported code retains its attribution. Complete third-party redistribution and asset-rights review remains outstanding. No endorsement by upstream is implied.
