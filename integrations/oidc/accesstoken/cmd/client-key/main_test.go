// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeysAreMadeOnceAndOnlyThePublicHalfIsPrinted(t *testing.T) {
	folder := t.TempDir()
	one, two := filepath.Join(folder, "one.key"), filepath.Join(folder, "two.key")
	call := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args, &out)
		return out.String(), err
	}
	first, err := call("new", "--out", one)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := call("public", "--key", one); err != nil || again != first {
		t.Fatalf("a saved key prints differently: %v", err)
	}
	before, err := os.ReadFile(one)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := call("new", "--out", one); err == nil || out != "" {
		t.Fatal("an existing key was replaced")
	}
	if after, _ := os.ReadFile(one); !bytes.Equal(before, after) {
		t.Fatal("an existing key changed")
	}
	if _, err := call("new", "--out", two); err != nil {
		t.Fatal(err)
	}
	both, err := call("public", "--key", one, "--next", two)
	if err != nil {
		t.Fatal(err)
	}
	var set struct{ Keys []map[string]any }
	if err := json.Unmarshal([]byte(both), &set); err != nil || len(set.Keys) != 2 {
		t.Fatalf("%v: %d keys", err, len(set.Keys))
	}
	for _, key := range set.Keys {
		if _, private := key["d"]; private {
			t.Fatal("a private key was printed")
		}
	}
	const issuer = "https://identity.example.org/realms/personal"
	proof, err := call("proof", "--key", one, "--client", "a-service", "--issuer", issuer)
	if err != nil || strings.Count(proof, ".") != 2 {
		t.Fatalf("no proof: %v", err)
	}
	body, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[1])
	var claims struct {
		Iss, Sub, Aud, Jti string
		Iat, Exp           int64
	}
	if err != nil || json.Unmarshal(body, &claims) != nil || claims.Iss != "a-service" || claims.Sub != "a-service" ||
		claims.Aud != issuer || claims.Jti == "" || claims.Exp-claims.Iat != 60 {
		t.Fatalf("unexpected proof: %s", body)
	}
	if again, _ := call("proof", "--key", one, "--client", "a-service", "--issuer", issuer); again == proof {
		t.Fatal("a proof repeats")
	}
	for _, wrong := range []string{"", "http://identity.example.org/realms/personal", issuer + "?x=1", "https://", "https://me@identity.example.org/"} {
		if out, err := call("proof", "--key", one, "--client", "a-service", "--issuer", wrong); err == nil || out != "" {
			t.Errorf("a proof for issuer %q", wrong)
		}
	}
	for _, args := range [][]string{nil, {"help"}, {"proof"}, {"proof", "--key", one, "--issuer", issuer}, {"proof", "--client", "a-service", "--issuer", issuer}, {"new"}, {"public"}, {"public", "--next", two}, {"new", "--out", two, "extra"},
		{"public", "--key", one, "--next", one}, {"public", "--key", filepath.Join(folder, "absent")}, {"new", "--key", one}} {
		if out, err := call(args...); err == nil || out != "" {
			t.Errorf("accepted: %s", strings.Join(args, " "))
		}
	}
}
