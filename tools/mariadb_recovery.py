"""Logical restore qualification, exclusively for synthetic hosted CI databases."""
import json
import os
from pathlib import Path
import re
import subprocess

IMAGE = "mariadb@sha256:18a884978dccdcf201eafc7a38d0ca86fec6d37000abf68da951337e1abb4529"
LABEL = "io.goreecloud.identity.fixture"
ROLE = "io.goreecloud.identity.fixture.role"


def hosted():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Recovery fixture requires a disposable GitHub-hosted runner")


def verify_descriptor(cid, nonce, role, port, descriptor):
    """Validate only non-secret inspected fixture identity and storage metadata."""
    if not re.fullmatch(r"[0-9a-f]{64}", cid) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("Invalid fixture identity")
    if role not in ("source", "restore") or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid fixture role or port")
    actual_id, image, labels, mounts, ports = descriptor
    if (actual_id != cid or image != IMAGE or labels.get(LABEL) != nonce
            or labels.get(ROLE) != role
            or ports != {"3306/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}
            or len(mounts) != 1 or mounts[0].get("Type") != "volume"
            or mounts[0].get("Destination") != "/var/lib/mysql"
            or not mounts[0].get("RW")
            or not re.fullmatch(r"[0-9a-f]{64}", mounts[0].get("Name", ""))):
        raise ValueError("Recovery fixture identity or isolation mismatch")
    return mounts[0]["Name"]


def verify_container(cid, nonce, role, port):
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise ValueError("Invalid container identifier")
    # Do not retrieve Config.Env, SQL contents, or credential-bearing metadata.
    fmt = '[{{json .Id}},{{json .Config.Image}},{{json .Config.Labels}},{{json .Mounts}},{{json .NetworkSettings.Ports}}]'
    result = subprocess.run(["docker", "inspect", "--format", fmt, cid], check=True,
                            capture_output=True, text=True, timeout=20)
    return verify_descriptor(cid, nonce, role, port, json.loads(result.stdout))


def restore_database(work, source, target, nonce, source_port, target_port):
    hosted()
    if source == target or source_port == target_port:
        raise ValueError("Recovery requires distinct source and destination")
    source_volume = verify_container(source, nonce, "source", source_port)
    target_volume = verify_container(target, nonce, "restore", target_port)
    if source_volume == target_volume:
        raise ValueError("Recovery requires distinct fixture volumes")
    # Existing fixture database user, not root; credentials stay in the
    # disposable container environment, never in command args or test output.
    # The Identity process must be stopped by the caller before this operation.
    dump = Path(work) / "identity-ci.sql"
    fd = os.open(dump, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            subprocess.run(["docker", "exec", source, "sh", "-c",
                            'export MYSQL_PWD="$MARIADB_PASSWORD"; exec mariadb-dump --user=identity_ci --single-transaction --skip-lock-tables --skip-add-locks --skip-add-drop-table --quick identity_ci'],
                           stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=120)
        if not 0 < dump.stat().st_size <= 32 * 1024 * 1024:
            raise ValueError("Unexpected synthetic database backup size")
        if verify_container(target, nonce, "restore", target_port) != target_volume:
            raise ValueError("Restore target changed")
        # Require an empty, separately initialized fixture schema. Do not
        # overwrite an existing table or database.
        count = subprocess.run(["docker", "exec", target, "sh", "-c",
                                'export MYSQL_PWD="$MARIADB_PASSWORD"; exec mariadb --user=identity_ci --batch --skip-column-names identity_ci -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()"'],
                               capture_output=True, text=True, check=True, timeout=20)
        if count.stdout.strip() != "0":
            raise ValueError("Restore target schema is not empty")
        with dump.open("rb") as data:
            subprocess.run(["docker", "exec", "-i", target, "sh", "-c",
                            'export MYSQL_PWD="$MARIADB_PASSWORD"; exec mariadb --user=identity_ci identity_ci'],
                           stdin=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=120)
    finally:
        dump.unlink(missing_ok=True)
