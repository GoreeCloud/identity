package store

import (
	"context"
	"github.com/GoreeCloud/identity/internal/policy"
	"testing"
)

func TestCatalogSignedScope(t *testing.T) {
	ctx := context.Background()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://catalog.fixture.invalid", Audience: policy.CatalogAudience, Client: policy.CatalogClient}
	sub, sid := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	base, signer, claims := tokenFixture(t, cfg, sub, sid)
	v, err := newCatalogVerifier(cfg.Issuer, base.kid, base.key)
	if err != nil {
		t.Fatal("catalog configuration refused")
	}
	if _, err = v.verify(ctx, signFixture(t, signer, claims)); err != ErrDenied {
		t.Fatal("Containers scope admitted")
	}
	claims["scope"] = policy.CatalogReadAction
	token := signFixture(t, signer, claims)
	if p, err := v.verify(ctx, token); err != nil || p.Subject != sub || p.Session != sid {
		t.Fatal("valid catalog signature refused")
	}
	if _, err = base.verify(ctx, token); err != ErrDenied {
		t.Fatal("catalog scope admitted by Containers verifier")
	}
	for _, field := range []string{"iss", "aud", "client_id", "scope", "sid"} {
		old := claims[field]
		claims[field] = "wrong"
		if _, err = v.verify(ctx, signFixture(t, signer, claims)); err != ErrDenied {
			t.Fatal("wrong signed claim admitted")
		}
		claims[field] = old
	}
	var absent *Store
	if d, err := absent.checkCatalogToken(ctx, v, token, "fixture-host", "fixture-request"); err != ErrDenied || d.Allowed {
		t.Fatal("signature alone authorized")
	}
}

func testCatalogTokenStore(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://catalog.fixture.invalid", Audience: policy.CatalogAudience, Client: policy.CatalogClient}
	if err := s.RegisterClient(ctx, cfg.Client, redirect); err != nil {
		t.Fatal(err)
	}
	code, err := s.IssueCode(ctx, subject, cfg.Client, redirect, challenge)
	if err != nil {
		t.Fatal(err)
	}
	row, err := s.redeemObservationSession(ctx, cfg, code, redirect, verifier)
	if err != nil {
		t.Fatal(err)
	}
	base, signer, claims := tokenFixture(t, cfg, subject, row.ID)
	v, err := newCatalogVerifier(cfg.Issuer, base.kid, base.key)
	if err != nil {
		t.Fatal(err)
	}
	claims["scope"] = policy.CatalogReadAction
	token := signFixture(t, signer, claims)
	check := func(store *Store, host string, want bool) {
		t.Helper()
		d, err := store.checkCatalogToken(ctx, v, token, host, "fixture-request")
		if d.Allowed != want || (want && err != nil) || (!want && err != ErrDenied) {
			t.Fatal("unexpected current catalog decision")
		}
	}
	check(s, "fixture-host", false)
	key, err := policy.CatalogResource("fixture-host", policy.CatalogKind, policy.CatalogTarget)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.ContainersReadAction, Effect: "allow"}); err != nil {
		t.Fatal(err)
	}
	check(reopened, "fixture-host", false)
	if err = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.CatalogReadAction, Effect: "allow"}); err != nil {
		t.Fatal(err)
	}
	check(reopened, "fixture-host", true)
	check(s, "other-host", false)
	if d, err := s.checkObservationToken(ctx, base, token, observationTarget{Host: "fixture-host", Kind: policy.CatalogKind, Resource: policy.CatalogTarget, Request: "fixture-request"}); err != ErrDenied || d.Allowed {
		t.Fatal("cross-profile token admitted")
	}
	p, err := v.verify(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.revokeObservationSession(ctx, cfg, p); err != nil {
		t.Fatal(err)
	}
	check(reopened, "fixture-host", false)
}
