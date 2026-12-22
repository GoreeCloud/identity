#!/usr/bin/env python3
"""Run the complete protocol fixture against a disposable MariaDB on hosted CI."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from mariadb_recovery import IMAGE, LABEL, ROLE, hosted, verify_container

def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, capture_output=True, timeout=120, **kwargs).stdout.strip()

@contextmanager
def fixture(path, nonce, role):
    password = secrets.token_urlsafe(36)
    root_password = secrets.token_urlsafe(36)
    path.write_text("MARIADB_DATABASE=identity_ci\nMARIADB_USER=identity_ci\n"
                    f"MARIADB_PASSWORD={password}\nMARIADB_ROOT_PASSWORD={root_password}\n")
    path.chmod(0o600)
    cid = docker("run", "--detach", "--env-file", str(path),
                 "--label", f"{LABEL}={nonce}", "--label", f"{ROLE}={role}",
                 "--publish", "127.0.0.1::3306", IMAGE)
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
        verify_container(cid, nonce, role, match.group(1))
        yield cid, match.group(1), password
    finally:
        # Remove only the exact synthetic container created above.
        docker("rm", "--force", "--volumes", cid)


def main():
    hosted()
    nonce = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="identity-mariadb-") as tmp:
        path = Path(tmp)
        docker("pull", IMAGE)
        with fixture(path / "source.env", nonce, "source") as source, fixture(path / "restore.env", nonce, "restore") as target:
            env = dict(os.environ, IDENTITY_CI_MARIADB_PORT=source[1], IDENTITY_CI_MARIADB_PASSWORD=source[2],
                       IDENTITY_CI_RECOVERY_SOURCE=source[0], IDENTITY_CI_RECOVERY_TARGET=target[0],
                       IDENTITY_CI_RECOVERY_NONCE=nonce, IDENTITY_CI_RECOVERY_PORT=target[1],
                       IDENTITY_CI_RECOVERY_PASSWORD=target[2])
            subprocess.run([sys.executable, str(Path(__file__).with_name("smoke.py"))],
                           env=env, check=True, timeout=900)

if __name__ == "__main__":
    main()
