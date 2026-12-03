package status

import (
	"encoding/json"
	"net/http"
)

const Version = "0.1.0-dev"

type Report struct {
	Product         string            `json:"product"`
	Version         string            `json:"version"`
	ProductionReady bool              `json:"production_ready"`
	Capabilities    map[string]string `json:"capabilities"`
}

func Current() Report {
	return Report{"GoreeCloud Identity", Version, false, map[string]string{
		"policy_evaluator": "offline_only", "oidc": "planned", "saml": "planned", "ldap": "planned", "passkeys": "planned", "accounts": "planned", "sessions": "planned", "mips": "unqualified",
	}}
}
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Current())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}
