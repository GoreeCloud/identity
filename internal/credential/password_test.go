package credential

import (
	"bytes"
	"testing"
)

func TestPasswordRecord(t *testing.T) {
	p := []byte("synthetic-only-long-password")
	a, e := Hash(p)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Hash(p)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Equal(a.Salt, b.Salt) || bytes.Equal(a.Digest, b.Digest) || bytes.Equal(a.Digest, p) {
		t.Fatal("unsafe record")
	}
	if !Verify(p, a) || Verify([]byte("wrong password"), a) {
		t.Fatal("verification mismatch")
	}
	for _, bad := range []Record{{}, {a.Scheme, a.Salt[:1], a.Digest}, {a.Scheme, a.Salt, a.Digest[:1]}, {"unsupported", a.Salt, a.Digest}} {
		if Verify(p, bad) {
			t.Fatal("malformed record accepted")
		}
	}
}
func TestPasswordBounds(t *testing.T) {
	for _, p := range [][]byte{nil, []byte("short"), make([]byte, 1025)} {
		if _, e := Hash(p); e == nil {
			t.Fatal("invalid size accepted")
		}
	}
}
