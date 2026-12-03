package protocol

import (
	"strings"
	"testing"
)

func TestPKCE(t *testing.T) {
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	got, e := Challenge(verifier)
	if e != nil || got != expected || !Verify(got, verifier) {
		t.Fatal("RFC7636 vector failed")
	}
	for _, bad := range []string{"", strings.Repeat("a", 42), strings.Repeat("a", 129), strings.Repeat("a", 42) + "+"} {
		if _, e = Challenge(bad); e == nil || Verify(expected, bad) {
			t.Fatal("accepted invalid verifier")
		}
	}
	if Verify(expected, strings.Repeat("a", 43)) || Verify("plain", verifier) {
		t.Fatal("invalid challenge accepted")
	}
}
