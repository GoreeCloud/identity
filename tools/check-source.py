#!/usr/bin/env python3
"""Validate the source-import boundaries without fetching dependencies."""
import json
import pathlib
import re
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[1]
engine = root / "engines/keycloak"
assert (root / "LICENSE").read_bytes() == (engine / "LICENSE.txt").read_bytes()
assert "e514445f9dcdabc5bdcf67cab56c1e49655de067" in (root / "UPSTREAM.md").read_text()
for path in ["js/apps", "js/libs/ui-shared", "js/libs/keycloak-admin-client", "operator", ".github"]:
    assert not (engine / path).exists(), path
for path in ["services", "core", "crypto", "authz", "server-spi", "server-spi-private", "model", "quarkus", "themes", "js/themes-vendor"]:
    assert (engine / path).is_dir(), path
ns = {"m": "http://maven.apache.org/POM/4.0.0"}
for path in engine.rglob("pom.xml"):
    if any(part in {"target", "node_modules", ".wireit"} for part in path.relative_to(engine).parts):
        continue
    doc = ET.parse(path)
    for module in doc.findall(".//m:modules/m:module", ns):
        assert (path.parent / module.text.strip() / "pom.xml").is_file(), (path, module.text)
    for dependency in doc.findall(".//m:dependencies/m:dependency", ns):
        aid = dependency.findtext("m:artifactId", namespaces=ns)
        assert aid not in {"keycloak-admin-ui", "keycloak-account-ui"}, (path, aid)
profile = (engine / "common/src/main/java/org/keycloak/common/Profile.java").read_text()
for feature in ("ACCOUNT_V3", "ADMIN_V2"):
    assert re.search(r"\b"+feature+r"\([^\n]+Type\.DISABLED_BY_DEFAULT[^\n]+\(\) -> false", profile)
for feature in ("ACCOUNT_API", "ADMIN_API"):
    assert re.search(r"\b"+feature+r"\([^\n]+Type\.DEFAULT", profile)
print("Source boundaries, Maven modules/dependencies, retained APIs, console gates and license verified.")

# Asset-only vendor package must not reintroduce the removed crypto fallback or UI build.
vendor = engine / "js/themes-vendor"
manifest = json.loads((vendor / "package.json").read_text())
assert set(manifest["dependencies"]) == {"@patternfly-v5/patternfly", "@patternfly/patternfly", "patternfly", "rfc4648"}
assert not manifest.get("devDependencies")
assert not (vendor / "src/main/js/web-crypto-shim.js").exists()
assert not (vendor / "rollup.config.js").exists()
print("Asset-only vendor boundary verified.")
