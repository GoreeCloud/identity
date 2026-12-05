package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
	jose "github.com/go-jose/go-jose/v4"
)

func rotationSigner(t *testing.T, id string) (*rsa.PublicKey, jose.Signer) {
	t.Helper()
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", id))
	if e != nil {
		t.Fatal(e)
	}
	return &k.PublicKey, signer
}

func TestObservationRotation(t *testing.T) {
	ctx := context.Background()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://rotation.fixture.invalid", Audience: "containers-preview", Client: "fixture-client"}
	old, oldSigner := rotationSigner(t, "old")
	next, nextSigner := rotationSigner(t, "next")
	now := time.Now().Truncate(time.Second)
	windows := []observationKeyWindow{
		{"old", old, now.Add(-time.Minute), now.Add(-10 * time.Second), now.Add(2 * time.Minute)},
		{"next", next, now.Add(-10 * time.Second), now.Add(time.Hour), now.Add(time.Hour + 5*time.Minute)},
	}
	r, e := newObservationRotation(cfg, windows)
	if e != nil {
		t.Fatal("rotation configuration refused")
	}
	token := func(s jose.Signer, iat, exp time.Time) string {
		t.Helper()
		return signFixture(t, s, map[string]any{"iss": cfg.Issuer, "sub": "00000000-0000-4000-8000-000000000001", "aud": []string{cfg.Audience}, "client_id": cfg.Client, "iat": iat.Unix(), "nbf": iat.Unix(), "exp": exp.Unix(), "jti": "00000000-0000-4000-8000-000000000003", "sid": "00000000-0000-4000-8000-000000000002", "scope": policy.ContainersReadAction})
	}
	oldToken := token(oldSigner, now.Add(-20*time.Second), now.Add(time.Minute))
	newToken := token(nextSigner, now, now.Add(time.Minute))
	for _, v := range []string{oldToken, newToken} {
		if _, e = r.verify(ctx, v); e != nil {
			t.Fatal("overlap token refused")
		}
	}
	for _, v := range []string{token(oldSigner, now, now.Add(time.Minute)), token(nextSigner, now.Add(-20*time.Second), now.Add(time.Minute)), token(oldSigner, now.Add(-20*time.Second), now.Add(3*time.Minute)), token(oldSigner, now.Add(-10*time.Second), now.Add(time.Minute))} {
		if _, e = r.verify(ctx, v); e != ErrDenied {
			t.Fatal("out-of-window token accepted")
		}
	}
	// Retiring the old key means removing it from the authoritative snapshot.
	retired, e := newObservationRotation(cfg, windows[1:])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = retired.verify(ctx, oldToken); e != ErrDenied {
		t.Fatal("removed key accepted")
	}
	if _, e = retired.verify(ctx, newToken); e != nil {
		t.Fatal("current key refused")
	}
	// A still signed, otherwise live token cannot use an expired trust window.
	expired := windows[0]
	expired.VerifyUntil = now.Add(-time.Second)
	expiredRing, e := newObservationRotation(cfg, []observationKeyWindow{expired})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = expiredRing.verify(ctx, oldToken); e != ErrDenied {
		t.Fatal("expired key accepted")
	}
	// Snapshot copies configuration and public modulus.
	windows[1].ID = "mutated"
	next.N.SetInt64(3)
	if _, e = r.verify(ctx, newToken); e != nil {
		t.Fatal("configuration mutation changed snapshot")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = r.verify(c, oldToken); e != ErrDenied {
		t.Fatal("cancelled verification accepted")
	}
}

func TestObservationRotationConfigurationRefusal(t *testing.T) {
	cfg := policy.ContainersTargetPolicy{Issuer: "https://rotation.fixture.invalid", Audience: "containers-preview", Client: "fixture-client"}
	k, _ := rotationSigner(t, "one")
	now := time.Now().Truncate(time.Second)
	w := observationKeyWindow{"one", k, now.Add(-time.Minute), now.Add(time.Minute), now.Add(2 * time.Minute)}
	for _, change := range []func(*observationKeyWindow){
		func(w *observationKeyWindow) { w.ID = "" }, func(w *observationKeyWindow) { w.Public = nil }, func(w *observationKeyWindow) { w.IssueFrom = time.Time{} }, func(w *observationKeyWindow) { w.IssueUntil = w.IssueFrom }, func(w *observationKeyWindow) { w.VerifyUntil = w.IssueFrom }, func(w *observationKeyWindow) { w.VerifyUntil = w.IssueUntil.Add(6 * time.Minute) }, func(w *observationKeyWindow) { w.IssueUntil = w.IssueUntil.Add(time.Nanosecond) },
	} {
		bad := w
		change(&bad)
		if r, e := newObservationRotation(cfg, []observationKeyWindow{bad}); e != ErrDenied || r != nil {
			t.Fatal("invalid key window accepted")
		}
	}
	duplicate := w
	duplicate.ID = "two"
	for _, ws := range [][]observationKeyWindow{nil, {w, w}, {w, duplicate}, {w, w, w}} {
		if r, e := newObservationRotation(cfg, ws); e != ErrDenied || r != nil {
			t.Fatal("invalid key set accepted")
		}
	}
	var r *observationRotation
	if _, e := r.verify(context.Background(), "invalid"); e != ErrDenied {
		t.Fatal("unconfigured rotation accepted")
	}
}
