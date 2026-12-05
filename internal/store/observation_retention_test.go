package store

import (
	"context"
	"strings"
	"testing"

	"github.com/GoreeCloud/identity/internal/policy"
)

func TestObservationRetentionConfiguration(t *testing.T) {
	var s *Store
	if r, e := s.pruneExpiredObservations(context.Background(), "fixture", "issuer", "audience", 1); e != ErrDenied || r.Sessions != 0 {
		t.Fatal("unconfigured maintenance accepted")
	}
}

func testObservationRetention(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://retention.fixture.invalid", Audience: "retention-preview", Client: "fixture-retention-client"}
	if e := s.RegisterClient(ctx, cfg.Client, redirect); e != nil {
		t.Fatal(e)
	}
	makeSession := func(c policy.ContainersTargetPolicy) observationSession {
		t.Helper()
		code, e := s.IssueCode(ctx, subject, c.Client, redirect, challenge)
		if e != nil {
			t.Fatal("fixture code")
		}
		r, e := s.redeemObservationSession(ctx, c, code, redirect, verifier)
		if e != nil {
			t.Fatal("fixture session")
		}
		return r
	}
	expire := func(r observationSession) {
		t.Helper()
		if _, e := s.db.ExecContext(ctx, "UPDATE observation_sessions SET not_before=statement_timestamp()-interval '5 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE id=$1", r.ID); e != nil {
			t.Fatal(e)
		}
	}
	count := func(r observationSession) int {
		t.Helper()
		var n int
		if e := reopened.db.QueryRowContext(ctx, "SELECT count(*) FROM observation_sessions WHERE id=$1", r.ID).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	a, b, c := makeSession(cfg), makeSession(cfg), makeSession(cfg)
	for _, r := range []observationSession{a, b, c} {
		expire(r)
	}
	live := makeSession(cfg)
	revoked := makeSession(cfg)
	v := verifiedObservationContext{Session: revoked.ID, Subject: subject, Issuer: cfg.Issuer, Audience: cfg.Audience, Client: cfg.Client, NotBefore: revoked.NotBefore, Expires: revoked.Expires}
	if e := s.revokeObservationSession(ctx, cfg, v); e != nil {
		t.Fatal(e)
	}
	other := cfg
	other.Audience = "other-audience"
	foreign := makeSession(other)
	expire(foreign)
	other = cfg
	other.Issuer = "https://other.fixture.invalid"
	foreignIssuer := makeSession(other)
	expire(foreignIssuer)
	other = cfg
	other.Client = "fixture-retention-other"
	if e := s.RegisterClient(ctx, other.Client, redirect); e != nil {
		t.Fatal(e)
	}
	foreignClient := makeSession(other)
	expire(foreignClient)
	for _, limit := range []int{0, -1, maxObservationPruneBatch + 1} {
		if r, e := s.pruneExpiredObservations(ctx, cfg.Client, cfg.Issuer, cfg.Audience, limit); e != ErrDenied || r.Sessions != 0 {
			t.Fatal("invalid batch accepted")
		}
	}
	if _, e := s.pruneExpiredObservations(ctx, cfg.Client, strings.Repeat("x", 513), cfg.Audience, 1); e != ErrDenied {
		t.Fatal("invalid issuer accepted")
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var locked string
	if e = tx.QueryRowContext(ctx, "SELECT id::text FROM observation_sessions WHERE id=$1 FOR UPDATE", a.ID).Scan(&locked); e != nil {
		t.Fatal(e)
	}
	if r, e := reopened.pruneExpiredObservations(ctx, cfg.Client, cfg.Issuer, cfg.Audience, 1); e != nil || r.Sessions != 1 {
		t.Fatal("bounded skip-locked prune failed")
	}
	if count(a) != 1 {
		t.Fatal("locked session removed")
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if r, e := reopened.pruneExpiredObservations(ctx, cfg.Client, cfg.Issuer, cfg.Audience, maxObservationPruneBatch); e != nil || r.Sessions != 2 {
		t.Fatal("remaining prune failed")
	}
	for _, r := range []observationSession{a, b, c} {
		if count(r) != 0 {
			t.Fatal("expired record retained")
		}
	}
	for _, r := range []observationSession{live, revoked, foreign, foreignIssuer, foreignClient} {
		if count(r) != 1 {
			t.Fatal("unexpired or foreign record removed")
		}
	}
	if r, e := reopened.pruneExpiredObservations(ctx, cfg.Client, cfg.Issuer, cfg.Audience, 1); e != nil || r.Sessions != 0 {
		t.Fatal("repeat prune not empty")
	}
	// Missing expired row cannot become a valid authorization reference.
	v.Session = a.ID
	v.NotBefore = a.NotBefore
	v.Expires = a.Expires
	if d, e := reopened.checkContainersSession(ctx, cfg, v, observationTarget{Host: "laptop", Kind: policy.ContainersNativeSession, Resource: "session-a", Request: "request-a"}); e != ErrDenied || d.Allowed {
		t.Fatal("deleted reference authorized")
	}
}
