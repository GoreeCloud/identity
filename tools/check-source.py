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
    # Approved on December 25, 2026: products/identity-admin there, "The doorway".
    "deploy/admin-icon.svg": "7c412246a943b3da2433d440d3e3e181355223acf2eada0e231a37ae411e4e0e",
    "deploy/entrance/admin/icon.svg": "7c412246a943b3da2433d440d3e3e181355223acf2eada0e231a37ae411e4e0e",
    "engines/keycloak/themes/src/main/resources/theme/keycloak/common/resources/img/favicon.ico": "dae8255d897e44364d60ce15b5425474b5f632311bc276b1a0ac1b6ff3dee66c",
}
for rel, want in official_icon.items():
    assert hashlib.sha256((root / rel).read_bytes()).hexdigest() == want, rel
print("Official Identity icon verified.")

# Identity's own sign-in pages are adapted from these. When an engine update changes one, compare it
# with the page of the same name in deploy/theme, carry over what matters, and only then change its line.
adapted = {
    "base/login/error.ftl": "1a358dc521c16ac678d72de5dfa1a4fa356f2fb0e532cadfffcc6e6caa283bc3",
    "base/login/logout-confirm.ftl": "9a5f5070691bd7d122afd621693402778c0ec7bf8a79304aa20600c18c4e6f06",
    "base/login/login-page-expired.ftl": "df4e9795782f512c97f67fdaa08cd382f1c300639bbc87a27cab302e08f3078c",
    "keycloak.v2/login/login-recovery-authn-code-config.ftl": "e6798762c028b72a4ee0fd3a9b46028e3b9e59e0ea62c9286fa6c08392ee439e",
    "keycloak.v2/login/login-recovery-authn-code-input.ftl": "5b53dea88679a27c4436bd71e773e21e1721f8c75c86137031d21fe0c5429670",
    "keycloak.v2/login/login-update-password.ftl": "0cea2ddf59acc4ac36c7d849dc7c1a554466cf0cc6679f18ae08daee28f6258e",
    "keycloak.v2/login/login.ftl": "c9ec5c28a14aa30f0d6887044f431c2c04cbe1ad7732c1bf4a1c3c89250efe31",
    "base/login/login-oauth-grant.ftl": "3eb3c71d9b7f78370ee0ecba264ffe690ab632e24125d554dad74aff98698d18",
    "base/login/passkeys.ftl": "64acd32cc34fa1e4537912f0c54e1730bb8b7b29d04640804c8bf7a6029a2f01",
    "keycloak.v2/login/select-authenticator.ftl": "3cababacc4afd962255ee44484f0fb988a1832756abee167327fd7eb7ba91cc3",
    "keycloak.v2/login/template.ftl": "6221a3176c73a3fd67abc97076deb9cef112378ce157735a78bd865800315b37",
    "keycloak.v2/login/webauthn-authenticate.ftl": "ae2875d95b7bb289d6ffcf6f24322b74bdcd1e7ed96ff5df8e91d221073b15dd",
    "keycloak.v2/login/webauthn-error.ftl": "9a67cf7ee269b6a5dbdd7eb9ffca1247204b885938ec8dde10a4e980c0e6cfa5",
    "keycloak.v2/login/webauthn-register.ftl": "6d14779fc5fedec2e22032520edc4df0f3b566fc17bea38acdd113c456ea5e26",
}
own = root / "deploy/theme/goreecloud/login"
# These are new. The engine has no page like them.
made_here = {"opening.ftl", "no-app.ftl"}
assert {path.name for path in own.glob("*.ftl")} == {name.rsplit("/", 1)[1] for name in adapted} | made_here
for name, want in adapted.items():
    assert hashlib.sha256((theme / name).read_bytes()).hexdigest() == want, "compare with the engine's new " + name
for path in own.rglob("*"):
    if path.is_file():
        text = path.read_text(encoding="utf-8").replace("http://www.w3.org/2000/svg", "")
        assert not re.search(r"(?:https?:)?//[a-z0-9-]+\.[a-z]", text), ("a page loads something from elsewhere", path)
print("Identity's own sign-in pages match the engine pages they were adapted from.")

# The app for Android carries an exact copy of GoreeCloud UI's Android part.
ui = root / "third_party/gc-ui"
pinned = json.loads((ui / "SOURCE.json").read_text())["files"]
for name, want in pinned.items():
    assert hashlib.sha256((ui / name).read_bytes()).hexdigest() == want, name
built = {"build", ".gradle", ".kotlin"}
assert {str(path.relative_to(ui)) for path in ui.rglob("*") if path.is_file() and not built & set(path.relative_to(ui).parts)} == {*pinned, "SOURCE.json"}
print("The copy of GoreeCloud UI in the Android app is unchanged.")
