#!/usr/bin/env python3
"""Inventory the actual clean build, not a source dependency approximation."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "engines/keycloak/quarkus/dist/target"
# Reviewed package versions must be present in the actual distribution, not just the POM.
REVIEWED_JARS = {
    "com.google.guava.guava-": "33.8.0-jre",
    "org.mariadb.jdbc.mariadb-java-client-": "3.5.11",
}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def checked_members(archive):
    names = set()
    for entry in archive.infolist():
        name = entry.filename
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
            raise ValueError("Unsafe archive member")
        if stat.S_ISLNK(entry.external_attr >> 16):
            raise ValueError("Unexpected symbolic link")
        normalized = str(path)
        if normalized in names:
            raise ValueError("Duplicate archive path")
        names.add(normalized)
    return archive.infolist()

def inspect(archive_path, source_commit, extract_to):
    if not re.fullmatch("[0-9a-f]{40}", source_commit):
        raise ValueError("Expected full source commit")
    extract_to.mkdir(parents=True, exist_ok=False)
    jars = []
    vendor_scripts = []
    vendor_count = 0
    with zipfile.ZipFile(archive_path) as archive:
        members = checked_members(archive)
        for entry in members:
            if not entry.filename.endswith(".jar"):
                continue
            data = archive.read(entry)
            jars.append({"path": entry.filename, "bytes": len(data), "sha256": digest(data)})
            if "keycloak-themes-vendor-" not in entry.filename:
                continue
            vendor_count += 1
            with zipfile.ZipFile(io.BytesIO(data)) as vendor:
                assets = [x.filename for x in checked_members(vendor)]
                vendor_scripts.extend(n for n in assets if n.lower().endswith((".js", ".mjs", ".cjs")))
                if any("/vendor/react/" in n or "/vendor/react-dom/" in n or "/vendor/web-crypto-shim/" in n for n in assets):
                    raise ValueError("Excluded vendor code present")
                for required in ("vendor/rfc4648/rfc4648.js", "vendor/patternfly-v5/patternfly.min.css",
                                 "vendor/patternfly-v4/patternfly.min.css", "vendor/patternfly-v3/css/patternfly.min.css"):
                    if not any(n.endswith(required) for n in assets):
                        raise ValueError("Missing retained authentication resource: " + required)
        if vendor_count != 1 or not jars:
            raise ValueError("Missing or duplicate server vendor JAR")
        # Bootstrap/PatternFly 3 JavaScript is intentionally not redistributed.
        if len(vendor_scripts) != 1 or not vendor_scripts[0].endswith("/vendor/rfc4648/rfc4648.js"):
            raise ValueError("Unexpected executable JavaScript in shared vendor JAR")
        for prefix, version in REVIEWED_JARS.items():
            found = [PurePosixPath(j["path"]).name for j in jars
                     if PurePosixPath(j["path"]).name.startswith(prefix)]
            if found != [prefix + version + ".jar"]:
                raise ValueError("Reviewed dependency missing or unexpected version: " + prefix)
        archive.extractall(extract_to)
    return {"schema": 1, "source_commit": source_commit,
            "distribution": {"filename": archive_path.name, "sha256": file_digest(archive_path), "bytes": archive_path.stat().st_size},
            "jars": sorted(jars, key=lambda x: x["path"]),
            "vendor_javascript": sorted(vendor_scripts)}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--extract-to", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    archives = list(DIST.glob("*.zip"))
    if len(archives) != 1:
        raise SystemExit("Expected exactly one built server ZIP")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = inspect(archives[0], source, args.extract_to)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Distribution: {report['distribution']['bytes']} bytes; {len(report['jars'])} JARs; {len(report['vendor_javascript'])} vendor JS file(s)")

if __name__ == "__main__":
    main()
