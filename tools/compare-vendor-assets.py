#!/usr/bin/env python3
"""Offline byte comparison of packaged theme candidates against a reviewed frozen install."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

PREFIX = "theme/keycloak/common/resources/vendor/"
PACKAGES = {
    "patternfly-v3": ("patternfly", "patternfly", "3.59.5", "dist"),
    "patternfly-v4": ("@patternfly/patternfly", "@patternfly/patternfly", "4.224.5", ""),
    "patternfly-v5": ("@patternfly-v5/patternfly", "@patternfly/patternfly", "5.4.2", ""),
}


# Mirrors the deliberately narrow resource includes in themes-vendor/pom.xml.
RESOURCE_SELECTION = {
    "patternfly-v3": (("css/patternfly.min.css", "css/patternfly-additions.min.css"), ("fonts", "img")),
    "patternfly-v4": (("patternfly.min.css",), ("assets",)),
    "patternfly-v5": (("patternfly.min.css", "patternfly-addons.css"), ("assets",)),
    "rfc4648": (("rfc4648.js",), ()),
}


def selected_paths(group, root):
    files, directories = RESOURCE_SELECTION[group]
    result = set()
    for name in files:
        target = root / name
        if not target.is_file() or target.is_symlink() or not target.resolve().is_relative_to(root):
            raise ValueError("Missing or unsafe selected vendor file")
        result.add(PREFIX + group + "/" + name)
    for name in directories:
        directory = root / name
        if not directory.is_dir() or directory.is_symlink() or not directory.resolve().is_relative_to(root):
            raise ValueError("Missing or unsafe selected vendor directory")
        for target in directory.rglob("*"):
            if target.is_symlink():
                raise ValueError("Unexpected symlink in selected vendor resources")
            if target.is_file():
                if not target.resolve().is_relative_to(root):
                    raise ValueError("Selected resource escapes package")
                result.add(PREFIX + group + "/" + target.relative_to(root).as_posix())
    return result


def relative_path(value):
    path = PurePosixPath(value)
    if (not value or str(path) != value or path.is_absolute()
            or ".." in path.parts or "\\" in value or ":" in value):
        raise ValueError("Invalid relative asset path")
    return path


def compare(report, js_root, expected_source):
    if (report.get("schema") not in (4, 5) or not re.fullmatch("[0-9a-f]{40}", expected_source)
            or report.get("source_commit") != expected_source
            or not re.fullmatch("[0-9a-f]{64}", report["distribution"]["sha256"])):
        raise ValueError("Exact schema-4 or schema-5 evidence revision required")
    js_root = Path(js_root).resolve(strict=True)
    modules = js_root / "themes-vendor/node_modules"
    roots = {}
    counts = {}
    packages = dict(PACKAGES)
    if report["schema"] == 5:
        packages["rfc4648"] = ("rfc4648", "rfc4648", "1.5.4", "lib")
    for group, (path, name, version, subdir) in packages.items():
        package = (modules / path).resolve(strict=True)
        if not package.is_relative_to(js_root):
            raise ValueError("Package escapes reviewed installation")
        manifest = json.loads((package / "package.json").read_text())
        if manifest.get("name") != name or manifest.get("version") != version:
            raise ValueError("Unexpected vendor package identity")
        root = (package / subdir).resolve(strict=True)
        if not root.is_relative_to(package):
            raise ValueError("Asset root escapes reviewed package")
        roots[group] = root
        counts[group] = dict(exact=0, missing=0, different=0)
    records = []
    seen = set()
    inventories = ([report["vendor_resource_inventory"]] if report["schema"] == 5
                   else [jar["theme_asset_candidates"] for jar in report["jars"]])
    for inventory in inventories:
        for asset in inventory:
            path = asset["path"]
            if not path.startswith(PREFIX):
                if report["schema"] == 5:
                    raise ValueError("Unexpected packaged vendor resource path")
                continue
            group, sep, rel = path[len(PREFIX):].partition("/")
            if group not in roots:
                if report["schema"] == 5:
                    raise ValueError("Unexpected packaged vendor group")
                continue
            if not sep or path in seen or not re.fullmatch("[0-9a-f]{64}", asset["sha256"]):
                raise ValueError("Invalid or duplicate vendor candidate")
            seen.add(path)
            target = (roots[group] / relative_path(rel)).resolve()
            if not target.is_relative_to(roots[group]):
                raise ValueError("Asset escapes reviewed package")
            if not target.is_file():
                status = "missing"
            else:
                with target.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                status = "exact" if (digest == asset["sha256"] and target.stat().st_size == asset["bytes"]) else "different"
            counts[group][status] += 1
            records.append({"path": path, "status": status})
    if any(not sum(c.values()) for c in counts.values()):
        raise ValueError("Expected candidates for all reviewed vendor packages")
    if report["schema"] == 5:
        expected = set().union(*(selected_paths(group, root) for group, root in roots.items()))
        for path in sorted(expected - seen):
            records.append({"path": path, "status": "omitted"})
        for path in sorted(seen - expected):
            records.append({"path": path, "status": "unexpected"})
    return {"source_commit": expected_source, "distribution_sha256": report["distribution"]["sha256"],
            "groups": counts, "nonmatching": sorted((r for r in records if r["status"] != "exact"), key=lambda r:r["path"]),
            "scope": ("Exact selected source and packaged vendor path sets plus file sizes and digests; not source-commit provenance or licensing clearance."
                      if report["schema"] == 5 else "Recognized theme image/font candidates only; not source-commit provenance or licensing clearance.")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("reviewed_js_root", type=Path)
    parser.add_argument("--expected-source", required=True)
    args = parser.parse_args()
    result = compare(json.loads(args.report.read_text()), args.reviewed_js_root, args.expected_source)
    print(json.dumps(result, indent=2))
    return int(bool(result["nonmatching"]))


if __name__ == "__main__":
    raise SystemExit(main())
