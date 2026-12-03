#!/bin/sh
# Owner-local disposable synthetic integration; no production services or volumes.
set -eu
cd "$(dirname "$0")/.."
umask 077
image=docker.io/library/postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
podman image exists "$image" || { printf '%s\n' 'Pull the reviewed pinned image first.' >&2; exit 1; }
tmp=$(mktemp -d)
name="identity-test-$(date +%s)-$$"
created=0
cleanup(){ if [ "$created" = 1 ]; then podman rm -f "$name" >/dev/null 2>&1 || printf '%s\n' 'Fixture cleanup requires review' >&2; fi; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
pw=$(python3 -c 'import secrets;print(secrets.token_hex(24))')
printf 'POSTGRES_USER=identity_fixture\nPOSTGRES_DB=identity_test\nPOSTGRES_PASSWORD=%s\n' "$pw" > "$tmp/pg.env"
podman run -d --name "$name" --pull=never --env-file "$tmp/pg.env" --publish 127.0.0.1::5432 --memory 256m --pids-limit 128 --security-opt=no-new-privileges "$image" >/dev/null
created=1
ready=0
for i in $(seq 1 40); do if podman exec "$name" pg_isready -U identity_fixture -d identity_test >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done
test "$ready" = 1
port=$(podman port "$name" 5432/tcp | sed 's/.*://')
IDENTITY_TEST_DATABASE_URL="postgres://identity_fixture:$pw@127.0.0.1:$port/identity_test?sslmode=disable" go test -race -count=1 -v ./internal/store
