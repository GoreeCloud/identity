#!/usr/bin/env python3
"""Validate the source-import boundaries without fetching dependencies."""
import hashlib
import json
import pathlib
import re
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[1]
engine = root / "engines/keycloak"
assert (root / "LICENSE").read_bytes() == (engine / "LICENSE.txt").read_bytes()
assert "25276dfef2cd63ca74882346ba44a4d90cf31488" in (root / "UPSTREAM.md").read_text()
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

# Default fallback branding must expose text rather than substitute upstream logos.
theme = engine / "themes/src/main/resources/theme"
for rel in ("keycloak/login/resources/css/login.css", "keycloak.v2/login/resources/css/styles.css"):
    css = (theme / rel).read_text()
    assert "keycloak-logo-text." not in css and "--keycloak-logo-url" not in css, rel
    assert "keycloak-bg" not in css and "background: #1b1b1b;" in css, rel
    assert not re.search(r"div\.kc-logo-text\s+span\s*\{[^}]*display\s*:\s*none", css), rel
welcome = (theme / "keycloak/welcome/index.ftl").read_text()
assert '<p class="kc-brand">${productName}</p>' in welcome and '/logo.svg"' not in welcome
assert "/background.svg" not in welcome and "pf-v5-c-background-image" not in welcome
assert "background: #1b1b1b;" in (theme / "keycloak/welcome/resources/css/welcome.css").read_text()
# Keep the exact build exclusions aligned with the distribution evidence gate.
excluded_artwork = {
    'theme/keycloak.v2/login/resources/img/keycloak-logo-text.svg',
    'theme/keycloak/login/resources/img/keycloak-logo-text.png',
    'theme/keycloak/login/resources/img/keycloak-logo.png',
    'theme/keycloak/welcome/resources/logo.svg',
    'theme/keycloak.v2/login/resources/img/keycloak-bg-darken.svg',
    'theme/keycloak.v2/login/resources/img/keycloak-bg.png',
    'theme/keycloak/login/resources/img/keycloak-bg.png',
    'theme/keycloak/welcome/resources/background.svg',
}
theme_pom = ET.parse(engine / "themes/pom.xml")
main_resources = [resource for resource in theme_pom.findall("./m:build/m:resources/m:resource", ns)
                  if resource.findtext("m:directory", namespaces=ns) == "src/main/resources"]
assert len(main_resources) == 1
assert {e.text for e in main_resources[0].findall("m:excludes/m:exclude", ns)} == excluded_artwork
assert all((engine / "themes/src/main/resources" / path).is_file() for path in excluded_artwork)
print("Text-first fallback branding and exact artwork packaging exclusions verified.")

# The founder approved this icon on December 23, 2026. Its source is products/identity in GoreeCloud/brand-assets.
official_icon = {
    "deploy/icon.svg": "3eb50b6a92a61ef5d4be86b01f38fe524c9d84bc2e6036d3a7205eaa6514d886",
    "engines/keycloak/themes/src/main/resources/theme/keycloak/common/resources/img/favicon.ico": "dae8255d897e44364d60ce15b5425474b5f632311bc276b1a0ac1b6ff3dee66c",
}
for rel, want in official_icon.items():
    assert hashlib.sha256((root / rel).read_bytes()).hexdigest() == want, rel
print("Official Identity icon verified.")
