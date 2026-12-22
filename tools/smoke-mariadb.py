#!/usr/bin/env python3
"""Run the complete protocol fixture against a disposable MariaDB on hosted CI."""
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

IMAGE = "mariadb@sha256:18a884978dccdcf201eafc7a38d0ca86fec6d37000abf68da951337e1abb4529"

def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, capture_output=True, timeout=120, **kwargs).stdout.strip()

def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("MariaDB fixture is restricted to disposable GitHub-hosted runners")
    password = secrets.token_urlsafe(36)
    root_password = secrets.token_urlsafe(36)
    with tempfile.TemporaryDirectory(prefix="identity-mariadb-") as tmp:
        path = Path(tmp) / "fixture.env"
        path.write_text("MARIADB_DATABASE=identity_ci\nMARIADB_USER=identity_ci\n"
                        f"MARIADB_PASSWORD={password}\nMARIADB_ROOT_PASSWORD={root_password}\n")
        path.chmod(0o600)
        docker("pull", IMAGE)
        # Random loopback host port; no shared or production storage mounts.
        cid = docker("run", "--detach", "--env-file", str(path), "--publish", "127.0.0.1::3306", IMAGE)
        if not re.fullmatch(r"[0-9a-f]{64}", cid):
            raise RuntimeError("Unexpected fixture container identifier")
        try:
            endpoint = docker("port", cid, "3306/tcp")
            match = re.fullmatch(r"127\.0\.0\.1:([0-9]+)", endpoint)
            if not match:
                raise RuntimeError("Database fixture must be bound to loopback")
            for _ in range(120):
                result = subprocess.run(["docker", "exec", cid, "healthcheck.sh", "--connect", "--innodb_initialized"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise RuntimeError("MariaDB fixture readiness timeout")
            env = dict(os.environ, IDENTITY_CI_MARIADB_PORT=match.group(1), IDENTITY_CI_MARIADB_PASSWORD=password)
            subprocess.run([sys.executable, str(Path(__file__).with_name("smoke.py"))],
                           env=env, check=True, timeout=600)
        finally:
            # Remove only the container created by this invocation and its anonymous volume.
            docker("rm", "--force", "--volumes", cid)

if __name__ == "__main__":
    main()
