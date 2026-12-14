#!/usr/bin/env bash
# CI only: scan the exact, freshly built server; retain inventory, not binaries or raw advisory details.
set -euo pipefail
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
evidence_dir="$PWD/qualification-evidence"
mkdir -m 700 "$evidence_dir"
download_tool() {
  local url="$1" sha="$2" member="$3"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 120 "$url" -o "$work/$member.tar.gz"
  printf '%s  %s\n' "$sha" "$work/$member.tar.gz" | sha256sum --check --status
  tar -xzf "$work/$member.tar.gz" -C "$work" "$member"
}
download_tool 'https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz' 'ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b' syft
download_tool 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz' 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' trivy
python3 tools/distribution-evidence.py --extract-to "$work/server" --output "$evidence_dir/distribution.json"
source_sha="$(git rev-parse HEAD)"
# Compare every packaged vendor resource against the frozen build installation.
python3 tools/compare-vendor-assets.py "$evidence_dir/distribution.json" engines/keycloak/js --expected-source "$source_sha" > "$evidence_dir/vendor-provenance.json"
SYFT_CHECK_FOR_APP_UPDATE=false SYFT_JAVA_USE_NETWORK=false "$work/syft" scan "dir:$work/server" --source-name goreecloud-identity --source-version "$source_sha" -o "cyclonedx-json=$evidence_dir/sbom.cdx.json" --quiet
# Scan the SBOM, rather than making remote Maven metadata lookups. Database retrieval remains required.
"$work/trivy" sbom --offline-scan --scanners vuln --timeout 5m --format json --output "$work/scan.json" --quiet "$evidence_dir/sbom.cdx.json"
python3 - "$evidence_dir" "$work/scan.json" <<'PY'
import collections, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
sbom = json.loads((out/"sbom.cdx.json").read_text())
scan = json.loads(pathlib.Path(sys.argv[2]).read_text())
inventory = json.loads((out/"distribution.json").read_text())
components = sbom.get("components", [])
if not components or not any("pkg:maven/" in c.get("purl", "") for c in components):
    raise SystemExit("SBOM missing Maven component coverage")
expected = {"pkg:maven/com.google.guava/guava@33.8.0-jre",
            "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.11"}
purls = {c.get("purl", "").split("?")[0] for c in components}
for package in expected:
    family = package.rsplit("@", 1)[0] + "@"
    if {p for p in purls if p.startswith(family)} != {package}:
        raise SystemExit("Reviewed dependency identity not confirmed in SBOM")
if "Results" not in scan or not scan["Results"]:
    raise SystemExit("Scanner returned no results")
counts = collections.Counter(v.get("Severity", "UNKNOWN") for r in scan["Results"] for v in r.get("Vulnerabilities", []))
summary = {"source_commit": inventory["source_commit"], "distribution_sha256": inventory["distribution"]["sha256"],
           "scanner": "trivy 0.77.0", "sbom_generator": "syft 1.57.2", "components": len(components),
           "maven_components": sum("pkg:maven/" in c.get("purl", "") for c in components),
           "result_targets": len(scan["Results"]), "severity_counts": dict(sorted(counts.items())),
           "status": "review-required" if counts else "no-reported-findings",
           "limitations": "Automated SBOM matching is not complete vulnerability, reachability or licensing clearance."}
(out/"scan-summary.json").write_text(json.dumps(summary, indent=2)+"\n")
print(json.dumps(summary, sort_keys=True))
# Do not pass a high/critical finding as a successful security gate.
if counts["HIGH"] or counts["CRITICAL"]:
    raise SystemExit("High/critical findings require review and remediation")
PY
