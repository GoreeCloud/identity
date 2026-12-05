package store

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/GoreeCloud/identity/internal/policy"
)

func TestApprovalRetentionUnconfigured(t *testing.T) {
	var s *Store
	if r, e := s.pruneExpiredApprovals(context.Background(), policy.ContainersTargetPolicy{}, 1); e != ErrDenied || r != (approvalPruneResult{}) {
		t.Fatal("unconfigured maintenance admitted")
	}
}

func testApprovalRetention(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://approval-retention.fixture.invalid", Audience: "containers-preview", Client: "fixture-approval-retention"}
	if e := s.RegisterClient(ctx, cfg.Client, redirect); e != nil {
		t.Fatal(e)
	}
	makeApproval := func(c policy.ContainersTargetPolicy) string {
		return fixtureObservationApproval(t, ctx, s, c, subject, redirect, challenge)
	}
	expire := func(id string) {
		t.Helper()
		if _, e := s.db.ExecContext(ctx, "UPDATE observation_approvals SET approved_at=statement_timestamp()-interval '2 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE id=$1", id); e != nil {
			t.Fatal(e)
		}
	}
	count := func(id string) int {
		t.Helper()
		var n int
		if e := reopened.db.QueryRowContext(ctx, "SELECT count(*) FROM observation_approvals WHERE id=$1", id).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	codeCount := func(code string) int {
		t.Helper()
		digest := sha256.Sum256([]byte(code))
		var n int
		if e := reopened.db.QueryRowContext(ctx, "SELECT count(*) FROM authorization_codes WHERE digest=$1", digest[:]).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	orphan := makeApproval(cfg)
	expire(orphan)
	pending := makeApproval(cfg)
	code, e := s.issueObservationCode(ctx, cfg, pending, subject, redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	expire(pending)
	digest := sha256.Sum256([]byte(code))
	if _, e = s.db.ExecContext(ctx, "UPDATE authorization_codes SET created_at=statement_timestamp()-interval '2 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE digest=$1", digest[:]); e != nil {
		t.Fatal(e)
	}
	linked := makeApproval(cfg)
	linkedCode, e := s.issueObservationCode(ctx, cfg, linked, subject, redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	row, e := s.redeemObservationSession(ctx, cfg, linkedCode, redirect, verifier)
	if e != nil {
		t.Fatal(e)
	}
	expire(linked)
	live := makeApproval(cfg)
	foreignCfg := cfg
	foreignCfg.Audience = "foreign"
	foreign := makeApproval(foreignCfg)
	expire(foreign)
	generic, e := s.IssueCode(ctx, subject, cfg.Client, redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	gd := sha256.Sum256([]byte(generic))
	if _, e = s.db.ExecContext(ctx, "UPDATE authorization_codes SET created_at=statement_timestamp()-interval '2 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE digest=$1", gd[:]); e != nil {
		t.Fatal(e)
	}
	for _, limit := range []int{0, 65} {
		if r, e := s.pruneExpiredApprovals(ctx, cfg, limit); e != ErrDenied || r != (approvalPruneResult{}) {
			t.Fatal("invalid budget")
		}
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var locked string
	if e = tx.QueryRowContext(ctx, "SELECT id::text FROM observation_approvals WHERE id=$1 FOR UPDATE", orphan).Scan(&locked); e != nil {
		t.Fatal(e)
	}
	if r, e := reopened.pruneExpiredApprovals(ctx, cfg, 1); e != nil || r != (approvalPruneResult{Codes: 1}) {
		t.Fatal("shared code budget failed")
	}
	if codeCount(code) != 0 || count(pending) != 1 {
		t.Fatal("wrong first pass")
	}
	if r, e := reopened.pruneExpiredApprovals(ctx, cfg, 64); e != nil || r != (approvalPruneResult{Approvals: 1}) {
		t.Fatal("skip locked or linked guard failed")
	}
	if count(orphan) != 1 || count(pending) != 0 {
		t.Fatal("incorrect orphan cleanup")
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if r, e := reopened.pruneExpiredApprovals(ctx, cfg, 64); e != nil || r != (approvalPruneResult{Approvals: 1}) {
		t.Fatal("released orphan not pruned")
	}
	for _, id := range []string{linked, live, foreign} {
		if count(id) != 1 {
			t.Fatal("referenced or foreign approval removed")
		}
	}
	if count(orphan) != 0 || codeCount(generic) != 1 {
		t.Fatal("generic or orphan mismatch")
	}
	if r, e := reopened.pruneExpiredApprovals(ctx, cfg, 64); e != nil || r != (approvalPruneResult{}) {
		t.Fatal("repeat cleanup not empty")
	}
	if _, e = s.db.ExecContext(ctx, "UPDATE observation_sessions SET not_before=statement_timestamp()-interval '5 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE id=$1", row.ID); e != nil {
		t.Fatal(e)
	}
	if r, e := s.pruneExpiredObservations(ctx, cfg.Client, cfg.Issuer, cfg.Audience, 1); e != nil || r.Sessions != 1 {
		t.Fatal("session cleanup failed")
	}
	if r, e := s.pruneExpiredApprovals(ctx, cfg, 1); e != nil || r.Approvals != 1 || r.Codes != 0 || count(linked) != 0 {
		t.Fatal("released approval not removed")
	}
}
