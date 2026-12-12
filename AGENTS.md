# GoreeCloud Identity — engineering guidance

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-12T22:10:45Z |
| Status | Development candidate; not release-qualified |

This public repository contains the independently maintained Keycloak engine under `engines/keycloak/`. Preserve upstream attribution and standard protocols; do not introduce custom cryptography or relax authorization, audience, cookie or certificate controls to pass tests.

Use JDK 21 and the pinned Maven wrapper. Run `python3 tools/check-source.py`, then from `engines/keycloak` run `./mvnw -B -pl common -am test` and `./mvnw -B -pl quarkus/deployment,quarkus/dist -am clean install -DskipTests`. Run `python3 tools/smoke.py` from the root in an isolated development environment. Never use live credentials or data.

Use reviewable branches and protected pull requests, preserve existing work, document exact test evidence and unresolved risks. See [engineering gates](docs/ENGINEERING.md) and [upstream provenance](UPSTREAM.md). The project owner retains release authority. No private operational configuration belongs here.
