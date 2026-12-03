package status

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestStatus(t *testing.T) {
	h := Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
	var r Report
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.ProductionReady || r.Capabilities["oidc"] != "planned" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe status")
	}
}
func TestNoAuthEndpoints(t *testing.T) {
	for _, p := range []string{"/authorize", "/token", "/.well-known/openid-configuration", "/api/v1/users", "/api/v1/evaluate"} {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 404 {
			t.Fatal(p, w.Code)
		}
	}
}
func TestMutationDenied(t *testing.T) {
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/status", nil))
	if w.Code != 405 {
		t.Fatal(w.Code)
	}
}
