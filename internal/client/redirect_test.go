package client

import "testing"

func TestRedirect(t *testing.T) {
	for _, v := range []string{"https://app.example/callback", "http://127.0.0.1:49152/callback", "http://[::1]:49152/callback"} {
		if !ValidRedirect(v) {
			t.Fatal("valid rejected", v)
		}
	}
	for _, v := range []string{"http://app.example/callback", "https://app.example", "https://app.example/callback#", "https://*.example/callback", "https://app.example/*", "https://user@app.example/callback", "http://localhost:123/callback", "javascript:alert(1)", "https://app.example\\evil/callback"} {
		if ValidRedirect(v) {
			t.Fatal("invalid accepted", v)
		}
	}
	allowed := []string{"https://app.example/callback"}
	for _, v := range []string{"https://app.example/callback?extra=1", "https://app.example/callback/", "https://app.example.evil/callback", "https://app.example:443/callback"} {
		if Matches(allowed, v) {
			t.Fatal("nonexact match", v)
		}
	}
	if !Matches(allowed, allowed[0]) {
		t.Fatal("exact match rejected")
	}
}
