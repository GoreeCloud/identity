package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
	jose "github.com/go-jose/go-jose/v4"
)

func tokenFixture(t *testing.T, cfg policy.ContainersTargetPolicy, subject, sid string) (*observationVerifier, jose.Signer, map[string]any) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	v, e := newObservationVerifier(cfg, "fixture-key", &key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	opt := (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "fixture-key")
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opt)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().Unix()
	return v, signer, map[string]any{"iss": cfg.Issuer, "sub": subject, "aud": []string{cfg.Audience}, "client_id": cfg.Client, "iat": now, "nbf": now, "exp": now + 120, "jti": "00000000-0000-4000-8000-000000000003", "sid": sid, "scope": policy.ContainersReadAction}
}
func signFixture(t *testing.T, s jose.Signer, claims map[string]any) string {
	t.Helper()
	raw, e := json.Marshal(claims)
	if e != nil {
		t.Fatal(e)
	}
	return signFixtureRaw(t, s, raw)
}
func signFixtureRaw(t *testing.T, s jose.Signer, raw []byte) string {
	t.Helper()
	jws, e := s.Sign(raw)
	if e != nil {
		t.Fatal(e)
	}
	token, e := jws.CompactSerialize()
	if e != nil {
		t.Fatal(e)
	}
	return token
}
func TestObservationSignedToken(t *testing.T) {
	cfg := policy.ContainersTargetPolicy{Issuer: "https://identity.fixture.invalid", Audience: "containers-preview", Client: "fixture-client"}
	sub, sid := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	v, s, claims := tokenFixture(t, cfg, sub, sid)
	ctx := context.Background()
	token := signFixture(t, s, claims)
	if p, e := v.verify(ctx, token); e != nil || p.Subject != sub || p.Session != sid {
		t.Fatal("valid fixture refused")
	}
	for key, vals := range map[string][]any{
		"iss": {"wrong"}, "aud": {[]string{"wrong"}, []string{cfg.Audience, "other"}}, "client_id": {"other"}, "scope": {"containers.write", "containers.read containers.write"}, "sub": {"invalid"}, "sid": {"invalid"}, "jti": {"invalid"},
		"exp": {time.Now().Unix() - 1, time.Now().Unix() + 600, 1.5, "123"}, "iat": {time.Now().Unix() + 60, 0}, "nbf": {time.Now().Unix() + 60, 0},
	} {
		for _, value := range vals {
			bad := map[string]any{}
			for k, x := range claims {
				bad[k] = x
			}
			bad[key] = value
			if _, e := v.verify(ctx, signFixture(t, s, bad)); e != ErrDenied {
				t.Fatalf("invalid %s accepted", key)
			}
		}
	}
	raw, e := json.Marshal(claims)
	if e != nil {
		t.Fatal(e)
	}
	duplicate := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"sid":"00000000-0000-4000-8000-000000000002"}`)...)
	if _, e = v.verify(ctx, signFixtureRaw(t, s, duplicate)); e != ErrDenied {
		t.Fatal("duplicate claim accepted")
	}
	parts := strings.Split(token, ".")
	if parts[2][0] == 'A' {
		parts[2] = "B" + parts[2][1:]
	} else {
		parts[2] = "A" + parts[2][1:]
	}
	for _, bad := range []string{strings.Join(parts, "."), token + "=", strings.Repeat("x", 8193), "invalid"} {
		if _, e = v.verify(ctx, bad); e != ErrDenied {
			t.Fatal("malformed signature accepted")
		}
	}
	other, _, _ := tokenFixture(t, cfg, sub, sid)
	if _, e = other.verify(ctx, token); e != ErrDenied {
		t.Fatal("untrusted signing key accepted")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = v.verify(c, token); e != ErrDenied {
		t.Fatal("cancelled verification accepted")
	}
}

func testObservationTokenStore(t *testing.T, ctx context.Context, s *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://token.fixture.invalid", Audience: "token-preview", Client: "fixture-token-client"}
	if e := s.RegisterClient(ctx, cfg.Client, redirect); e != nil {
		t.Fatal(e)
	}
	code, e := s.IssueCode(ctx, subject, cfg.Client, redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	row, e := s.redeemObservationSession(ctx, cfg, code, redirect, verifier)
	if e != nil {
		t.Fatal(e)
	}
	v, signer, claims := tokenFixture(t, cfg, subject, row.ID)
	token := signFixture(t, signer, claims)
	target := observationTarget{Host: "laptop", Kind: policy.ContainersNativeSession, Resource: "token-fixture-session", Request: "request-a"}
	key, e := policy.ContainersResource(target.Host, target.Kind, target.Resource)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.ContainersReadAction, Effect: "allow"}); e != nil {
		t.Fatal(e)
	}
	if d, e := s.checkObservationToken(ctx, v, token, target); e != nil || !d.Allowed {
		t.Fatal("signed persisted fixture refused")
	}
	other := target
	other.Host = "vps"
	if d, e := s.checkObservationToken(ctx, v, token, other); e != ErrDenied || d.Allowed {
		t.Fatal("wrong host allowed")
	}
	now := time.Now().Truncate(time.Second)
	newKey, newSigner := rotationSigner(t, "next-fixture-key")
	windows := []observationKeyWindow{
		{v.kid, v.key, now.Add(-time.Minute), now.Add(time.Minute), now.Add(3 * time.Minute)},
		{"next-fixture-key", newKey, now.Add(-time.Minute), now.Add(time.Minute), now.Add(3 * time.Minute)},
	}
	rotating, e := newObservationRotation(cfg, windows)
	if e != nil {
		t.Fatal("fixture rotation refused")
	}
	nextToken := signFixture(t, newSigner, claims)
	for _, signed := range []string{token, nextToken} {
		if d, e := s.checkRotatingObservationToken(ctx, rotating, signed, target); e != nil || !d.Allowed {
			t.Fatal("rotating signed session refused")
		}
	}
	retired, e := newObservationRotation(cfg, windows[1:])
	if e != nil {
		t.Fatal("retirement configuration refused")
	}
	if d, e := s.checkRotatingObservationToken(ctx, retired, token, target); e != ErrDenied || d.Allowed {
		t.Fatal("retired signed session allowed")
	}
	if d, e := s.checkRotatingObservationToken(ctx, retired, nextToken, target); e != nil || !d.Allowed {
		t.Fatal("current signed session refused")
	}
	p, e := v.verify(ctx, token)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.revokeObservationSession(ctx, cfg, p); e != nil {
		t.Fatal(e)
	}
	if d, e := s.checkObservationToken(ctx, v, token, target); e != ErrDenied || d.Allowed {
		t.Fatal("revoked signed session allowed")
	}
	if d, e := s.checkRotatingObservationToken(ctx, retired, nextToken, target); e != ErrDenied || d.Allowed {
		t.Fatal("rotation revived revoked session")
	}

}
