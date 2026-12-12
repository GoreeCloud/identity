#!/usr/bin/env python3
"""Isolated runtime check of a built GoreeCloud Identity distribution."""
import json
import os
import pathlib
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
dist = root / "engines/keycloak/quarkus/dist/target"
archives = list(dist.glob("*.zip"))
assert len(archives) == 1, f"Expected one server ZIP, found {len(archives)}"
with tempfile.TemporaryDirectory(prefix="identity-smoke-") as tmp:
    work = pathlib.Path(tmp)
    with zipfile.ZipFile(archives[0]) as archive:
        names = archive.namelist()
        assert not any("keycloak-admin-ui-" in n or "keycloak-account-ui-" in n for n in names), "Excluded console artifact present"
        archive.extractall(work)
    launchers = list(work.glob("*/bin/kc.sh"))
    assert len(launchers) == 1
    server = launchers[0]
    # Dedicated CI runner; no real service, data, or credential is used.
    port = 18765
    base = f"http://127.0.0.1:{port}"
    password = secrets.token_urlsafe(32)
    env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME="ci-admin", KC_BOOTSTRAP_ADMIN_PASSWORD=password)
    def request(path, *, data=None, token=None, expected=200):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if data is not None:
            data = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(base + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                assert response.status == expected, (path, response.status)
                return response.read()
        except urllib.error.HTTPError as exc:
            assert exc.code == expected, (path, exc.code)
            return b""
    log = work / "server.log"
    with log.open("wb") as output:
        process = subprocess.Popen(["bash", str(server), "start-dev", "--http-host=127.0.0.1", f"--http-port={port}"], env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            discovery = "/realms/master/.well-known/openid-configuration"
            for _ in range(120):
                if process.poll() is not None:
                    raise RuntimeError("Server exited before discovery")
                try:
                    metadata = json.loads(request(discovery))
                    break
                except (OSError, AssertionError):
                    time.sleep(2)
            else:
                raise RuntimeError("Discovery timeout")
            assert metadata["issuer"] == base + "/realms/master"
            assert "S256" in metadata["code_challenge_methods_supported"]
            request("/admin/realms", expected=401)
            token_path = "/realms/master/protocol/openid-connect/token"
            request(token_path, data={"grant_type":"password", "client_id":"admin-cli", "username":"ci-admin", "password":"invalid"}, expected=401)
            token = json.loads(request(token_path, data={"grant_type":"password", "client_id":"admin-cli", "username":"ci-admin", "password":password}))["access_token"]
            realms = json.loads(request("/admin/realms", token=token))
            assert any(r["realm"] == "master" for r in realms)
            print("Discovery, S256, authentication denial, authenticated admin REST and console artifact absence passed.")
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
