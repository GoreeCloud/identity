package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Development-only catalog status profile, separate from Containers grants.
const CatalogReadAction = "cli-library.status.read"
const CatalogKind = "catalog-status"
const CatalogTarget = "cli-library-status"
const CatalogAudience = "cli-library-status-preview"
const CatalogClient = "cli-library-status-fixture"

func CatalogResource(host, kind, resource string) (string, error) {
	if !containerID.MatchString(host) || kind != CatalogKind || resource != CatalogTarget {
		return "", errContainersDenied
	}
	d := sha256.Sum256([]byte("goreecloud.identity.cli-library.status.read.v1\x00" + host + "\x00" + kind + "\x00" + resource))
	return "cli-library:" + hex.EncodeToString(d[:]), nil
}

// EvaluateCatalogRead consumes server-owned authenticated inputs only.
// The distinct scope does not grant search or execution.
func EvaluateCatalogRead(cfg ContainersTargetPolicy, r ContainersRead) (Decision, error) {
	if cfg.Audience != CatalogAudience || cfg.Client != CatalogClient {
		return Decision{false, "observation_denied"}, errContainersDenied
	}
	return evaluateObservationReadAt(cfg, r, time.Now(), CatalogResource, CatalogReadAction)
}
