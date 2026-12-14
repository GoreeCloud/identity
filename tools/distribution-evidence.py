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
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "engines/keycloak/quarkus/dist/target"
# Reviewed package versions must be present in the actual distribution, not just the POM.
REVIEWED_JARS = {
    "com.google.guava.guava-": "33.8.0-jre",
    "org.mariadb.jdbc.mariadb-java-client-": "3.5.11",
}

# Exact obsolete default artwork paths, not a blanket asset or trademark filter.
EXCLUDED_THEME_ARTWORK = frozenset({
    'theme/keycloak.v2/login/resources/img/keycloak-logo-text.svg',
    'theme/keycloak/login/resources/img/keycloak-logo-text.png',
    'theme/keycloak/login/resources/img/keycloak-logo.png',
    'theme/keycloak/welcome/resources/logo.svg',
    'theme/keycloak.v2/login/resources/img/keycloak-bg-darken.svg',
    'theme/keycloak.v2/login/resources/img/keycloak-bg.png',
    'theme/keycloak/login/resources/img/keycloak-bg.png',
    'theme/keycloak/welcome/resources/background.svg',
})

NOTICE_ROOT = ROOT / "engines/keycloak/quarkus/dist/src/main/content/licenses/identity-reviewed"
REVIEWED_NOTICES = {
    'angus-mail-2.0.5-LICENSE.md': 'a8f94fd9e41984cfadc6d26821c21ed047e3bdf48c5af899d735287e7cddd997',
    'angus-mail-2.0.5-NOTICE.md': 'bba43e29c8098aaa07c2130d979f6d44a62f9ad51f8061c96bf6889ff5926819',
    'graal-sdk-25.0.4.1-LICENSE.md': '4a9972e09a394d6a9f693d3e8343d4918e5c0c25863665320a7fd3b6dcac4571',
    'nashorn-15.4-ADDITIONAL_LICENSE_INFO.txt': '69369283a3e40c098832bf4fd4fe38c7b780679a2a58d8f32fa892f639ed8424',
    'nashorn-15.4-LICENSE.txt': '4b9abebc4338048a7c2dc184e9f800deb349366bdf28eb23c2677a77b4c87726',
    'patternfly-3.59.5-and-5.4.2-LICENSE.txt': 'afc12cbdb54b4ee09bc1b9b19feadb4f424e46a47f64860e9941606e18e12703',
    'rfc4648-1.5.4-LICENSE.txt': 'e7436ca39279d267ff69f2e6c75d9258a89771a5a79967101e4132d2a15b4c24',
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

def zip_file_hashes(archive):
    hashes = {}
    for entry in checked_members(archive):
        if entry.is_dir():
            continue
        with archive.open(entry) as stream:
            hashes[entry.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes

def jar_content_evidence(data):
    """Fingerprint named uncompressed file bytes, independently of ZIP metadata.

    This does not verify signatures, permissions, class loading or legal rights.
    Retain the original JAR SHA-256 alongside this secondary fingerprint.
    """
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        hashes = zip_file_hashes(jar)
        if EXCLUDED_THEME_ARTWORK.intersection(hashes):
            raise ValueError("Excluded default artwork present in packaged JAR")
        records = [{"path": name, "sha256": value} for name, value in sorted(hashes.items())]
        notices = [record for record in records if re.match(
            r"^(LICENSE|LICENCE|NOTICE|COPYING|COPYRIGHT|ADDITIONAL_LICENSE_INFO)([._-]|$)",
            PurePosixPath(record["path"]).name, re.IGNORECASE)]
        # SVG can contain image, font or executable markup: record it as a
        # candidate without parsing, rendering or asserting its rights.
        assets = [dict(record, bytes=jar.getinfo(record["path"]).file_size)
                  for record in records
                  if record["path"].startswith("theme/")
                  and PurePosixPath(record["path"]).suffix.lower() in {
                      ".svg", ".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp",
                      ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot"}]
        return {"content_sha256": digest(json.dumps(records, ensure_ascii=True,
                                                    separators=(",", ":")).encode("ascii")),
                "content_files": len(records), "notice_candidates": notices,
                "theme_asset_candidates": assets}


def verify_tar_parity(tar_path, expected):
    """Compare all regular file bytes; never extract or follow TAR links."""
    seen = set()
    files = set()
    with tarfile.open(tar_path, "r|gz") as archive:
        for entry in archive:
            path = PurePosixPath(entry.name)
            name = str(path)
            if not entry.name or name == "." or path.is_absolute() or ".." in path.parts or "\\" in entry.name or ":" in entry.name:
                raise ValueError("Unsafe TAR member")
            if name in seen:
                raise ValueError("Duplicate TAR member")
            seen.add(name)
            if entry.isdir():
                continue
            if not entry.isfile():
                raise ValueError("Unexpected non-regular TAR member")
            if name not in expected:
                raise ValueError("Unexpected TAR file: " + name)
            with archive.extractfile(entry) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != expected[name]:
                raise ValueError("TAR file differs from ZIP: " + name)
            files.add(name)
    if files != set(expected):
        raise ValueError("Missing TAR files")
    return {"filename": tar_path.name, "sha256": file_digest(tar_path),
            "bytes": tar_path.stat().st_size, "matching_files": len(files)}

def inspect(archive_path, source_commit, extract_to, tar_path=None):
    if not re.fullmatch("[0-9a-f]{40}", source_commit):
        raise ValueError("Expected full source commit")
    extract_to.mkdir(parents=True, exist_ok=False)
    jars = []
    vendor_scripts = []
    vendor_fonts = []
    vendor_resources = []
    vendor_count = 0
    with zipfile.ZipFile(archive_path) as archive:
        members = checked_members(archive)
        for entry in members:
            if not entry.filename.endswith(".jar"):
                continue
            data = archive.read(entry)
            jars.append({"path": entry.filename, "bytes": len(data), "sha256": digest(data),
                         **jar_content_evidence(data)})
            if "keycloak-themes-vendor-" not in entry.filename:
                continue
            vendor_count += 1
            with zipfile.ZipFile(io.BytesIO(data)) as vendor:
                assets = [x.filename for x in checked_members(vendor)]
                for name, value in sorted(zip_file_hashes(vendor).items()):
                    if name.startswith("theme/keycloak/common/resources/vendor/"):
                        vendor_resources.append({"path": name, "bytes": vendor.getinfo(name).file_size, "sha256": value})
                for name in assets:
                    if PurePosixPath(name).suffix.lower() in {".woff", ".woff2", ".ttf", ".otf", ".eot"}:
                        data = vendor.read(name)
                        vendor_fonts.append({"path": name, "bytes": len(data), "sha256": digest(data)})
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
        # Each exact reviewed notice must be under the single distribution root.
        roots = {PurePosixPath(j["path"]).parts[0] for j in jars}
        if len(roots) != 1:
            raise ValueError("Expected a single distribution root")
        root = roots.pop()
        prefix = root + "/licenses/identity-reviewed/"
        notices = []
        for name, expected in REVIEWED_NOTICES.items():
            path = prefix + name
            if path not in archive.namelist() or digest(archive.read(path)) != expected:
                raise ValueError("Missing or modified reviewed license notice: " + name)
            notices.append({"path": path, "sha256": expected})
        attribution = []
        for name, source in {"LICENSE.txt": ROOT / "engines/keycloak/LICENSE.txt", "NOTICE": ROOT / "NOTICE"}.items():
            path = root + "/" + name
            expected = file_digest(source)
            if path not in archive.namelist() or digest(archive.read(path)) != expected:
                raise ValueError("Missing or modified distribution attribution: " + name)
            attribution.append({"path": path, "sha256": expected})
        hashes = zip_file_hashes(archive)
        if any(name.partition("/")[2] in EXCLUDED_THEME_ARTWORK for name in hashes):
            raise ValueError("Excluded default artwork present in loose distribution files")
        loose_files = [{"path": name, "bytes": archive.getinfo(name).file_size, "sha256": value}
                       for name, value in sorted(hashes.items()) if not name.endswith(".jar")]
        tar_report = verify_tar_parity(tar_path, hashes) if tar_path is not None else None
        archive.extractall(extract_to)
    return {"schema": 5, "source_commit": source_commit,
            "distribution": {"filename": archive_path.name, "sha256": file_digest(archive_path), "bytes": archive_path.stat().st_size},
            "jars": sorted(jars, key=lambda x: x["path"]),
            "loose_files": loose_files,
            "vendor_javascript": sorted(vendor_scripts),
            "reviewed_license_notices": notices,
            "root_attribution": attribution,
            "vendor_font_inventory": sorted(vendor_fonts, key=lambda x: x["path"]),
            "vendor_resource_inventory": vendor_resources,
            "tar_distribution": tar_report}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--extract-to", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    archives = list(DIST.glob("*.zip"))
    tar_archives = list(DIST.glob("*.tar.gz"))
    if len(archives) != 1 or len(tar_archives) != 1:
        raise SystemExit("Expected exactly one built server ZIP and TAR.GZ")
    if archives[0].name.removesuffix(".zip") != tar_archives[0].name.removesuffix(".tar.gz"):
        raise SystemExit("Built server archive names differ")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = inspect(archives[0], source, args.extract_to, tar_archives[0])
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Distribution: {report['distribution']['bytes']} bytes; {len(report['jars'])} JARs; {len(report['vendor_javascript'])} vendor JS file(s); {len(report['vendor_font_inventory'])} font files; {report['tar_distribution']['matching_files']} matching ZIP/TAR files")

if __name__ == "__main__":
    main()
