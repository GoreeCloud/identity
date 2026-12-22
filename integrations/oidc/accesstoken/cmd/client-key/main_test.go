// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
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
	for _, args := range [][]string{nil, {"help"}, {"new"}, {"public"}, {"public", "--next", two}, {"new", "--out", two, "extra"},
		{"public", "--key", one, "--next", one}, {"public", "--key", filepath.Join(folder, "absent")}, {"new", "--key", one}} {
		if out, err := call(args...); err == nil || out != "" {
			t.Errorf("accepted: %s", strings.Join(args, " "))
		}
	}
}
