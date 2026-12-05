package store

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/GoreeCloud/identity/internal/policy"
)

// Synthetic records only: no API creates an authenticated consent grant.
// The parent fixture verifies the disposable DB and authenticates the
// synthetic account. This helper must never move into non-test code.
func fixtureObservationApproval(t *testing.T, ctx context.Context, s *Store, cfg policy.ContainersTargetPolicy, subject, redirect, challenge string) string {
	t.Helper()
	id, e := uuid()
	if e != nil {
		t.Fatal("approval id generation")
	}
	if _, e = s.db.ExecContext(ctx, `INSERT INTO observation_approvals(id,subject,client_id,issuer,audience,purpose,redirect_uri,challenge,approved_at,expires_at)
 VALUES($1,$2,$3,$4,$5,'containers.read',$6,$7,statement_timestamp(),statement_timestamp()+interval '2 minutes')`, id, subject, cfg.Client, cfg.Issuer, cfg.Audience, redirect, challenge); e != nil {
		t.Fatal("synthetic approval insert failed")
	}
	return id
}
func fixtureObservationCode(t *testing.T, ctx context.Context, s *Store, cfg policy.ContainersTargetPolicy, subject, redirect, challenge string) string {
	t.Helper()
	id := fixtureObservationApproval(t, ctx, s, cfg, subject, redirect, challenge)
	code, e := s.issueObservationCode(ctx, cfg, id, subject, redirect, challenge)
	if e != nil {
		t.Fatal("approved fixture issuance failed")
	}
	return code
}
func TestObservationApprovalConfiguration(t *testing.T) {
	var s *Store
	cfg := policy.ContainersTargetPolicy{Issuer: "https://fixture.invalid", Audience: "containers-preview", Client: "fixture"}
	if c, e := s.issueObservationCode(context.Background(), cfg, "", "", "", ""); e != ErrDenied || c != "" {
		t.Fatal("unconfigured approval accepted")
	}
	if e := s.withdrawObservationApproval(context.Background(), cfg, "", ""); e != ErrDenied {
		t.Fatal("unconfigured withdrawal accepted")
	}
}
func testObservationApproval(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://purpose.fixture.invalid", Audience: "containers-preview", Client: "fixture-purpose-client"}
	if e := s.RegisterClient(ctx, cfg.Client, redirect); e != nil {
		t.Fatal(e)
	}
	absent := "00000000-0000-4000-8000-000000000001"
	if code, e := s.issueObservationCode(ctx, cfg, absent, subject, redirect, challenge); e != ErrDenied || code != "" {
		t.Fatal("missing approval issued code")
	}
	id := fixtureObservationApproval(t, ctx, s, cfg, subject, redirect, challenge)
	for _, mutate := range []func(*policy.ContainersTargetPolicy){func(c *policy.ContainersTargetPolicy) { c.Issuer = "other" }, func(c *policy.ContainersTargetPolicy) { c.Audience = "other" }, func(c *policy.ContainersTargetPolicy) { c.Client = "other" }} {
		bad := cfg
		mutate(&bad)
		if code, e := s.issueObservationCode(ctx, bad, id, subject, redirect, challenge); e != ErrDenied || code != "" {
			t.Fatal("foreign approval issued code")
		}
	}
	if code, e := s.issueObservationCode(ctx, cfg, id, absent, redirect, challenge); e != ErrDenied || code != "" {
		t.Fatal("wrong subject issued code")
	}
	if code, e := s.issueObservationCode(ctx, cfg, id, subject, redirect+"/", challenge); e != ErrDenied || code != "" {
		t.Fatal("wrong redirect issued code")
	}
	if code, e := s.issueObservationCode(ctx, cfg, id, subject, redirect, strings.Repeat("z", 43)); e != ErrDenied || code != "" {
		t.Fatal("wrong challenge issued code")
	}
	var wg sync.WaitGroup
	codes := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, e := s.issueObservationCode(ctx, cfg, id, subject, redirect, challenge); e == nil {
				codes <- code
			}
		}()
	}
	wg.Wait()
	close(codes)
	if len(codes) != 1 {
		t.Fatalf("approval issuance successes=%d", len(codes))
	}
	code := <-codes
	if _, e := s.RedeemCode(ctx, code, cfg.Client, redirect, verifier); e != ErrDenied {
		t.Fatal("purpose code accepted by generic redemption")
	}
	wrong := cfg
	wrong.Audience = "wrong"
	if _, e := s.redeemObservationSession(ctx, wrong, code, redirect, verifier); e != ErrDenied {
		t.Fatal("wrong audience redeemed code")
	}
	wrong = cfg
	wrong.Issuer = "wrong"
	if _, e := s.redeemObservationSession(ctx, wrong, code, redirect, verifier); e != ErrDenied {
		t.Fatal("wrong issuer redeemed code")
	}
	row, e := reopened.redeemObservationSession(ctx, cfg, code, redirect, verifier)
	if e != nil {
		t.Fatal("purpose redemption failed")
	}
	if _, e = s.issueObservationCode(ctx, cfg, id, subject, redirect, challenge); e != ErrDenied {
		t.Fatal("approval replay after redemption")
	}
	target := observationTarget{Host: "laptop", Kind: policy.ContainersNativeSession, Resource: "approval-fixture", Request: "request-a"}
	resource, e := policy.ContainersResource(target.Host, target.Kind, target.Resource)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Grant(ctx, policy.Grant{Subject: subject, Resource: resource, Action: policy.ContainersReadAction, Effect: "allow"}); e != nil {
		t.Fatal(e)
	}
	v := verifiedObservationContext{Session: row.ID, Subject: subject, Issuer: cfg.Issuer, Audience: cfg.Audience, Client: cfg.Client, NotBefore: row.NotBefore, Expires: row.Expires}
	if d, e := reopened.checkContainersSession(ctx, cfg, v, target); e != nil || !d.Allowed {
		t.Fatal("approved session refused")
	}
	if e = s.withdrawObservationApproval(ctx, cfg, absent, id); e != ErrDenied {
		t.Fatal("foreign withdrawal accepted")
	}
	if e = s.withdrawObservationApproval(ctx, cfg, subject, id); e != nil {
		t.Fatal("withdrawal failed")
	}
	if d, e := reopened.checkContainersSession(ctx, cfg, v, target); e != ErrDenied || d.Allowed {
		t.Fatal("withdrawn session authorized")
	}
	pending := fixtureObservationApproval(t, ctx, s, cfg, subject, redirect, challenge)
	pendingCode, e := s.issueObservationCode(ctx, cfg, pending, subject, redirect, challenge)
	if e != nil {
		t.Fatal("fixture pending issuance")
	}
	if e = s.withdrawObservationApproval(ctx, cfg, subject, pending); e != nil {
		t.Fatal("pending withdrawal")
	}
	if _, e = s.redeemObservationSession(ctx, cfg, pendingCode, redirect, verifier); e != ErrDenied {
		t.Fatal("withdrawn code redeemed")
	}
	unused := fixtureObservationApproval(t, ctx, s, cfg, subject, redirect, challenge)
	if e = s.withdrawObservationApproval(ctx, cfg, subject, unused); e != nil {
		t.Fatal("unused withdrawal")
	}
	if _, e = s.issueObservationCode(ctx, cfg, unused, subject, redirect, challenge); e != ErrDenied {
		t.Fatal("withdrawn approval issued code")
	}
	expired := fixtureObservationApproval(t, ctx, s, cfg, subject, redirect, challenge)
	if _, e = s.db.ExecContext(ctx, "UPDATE observation_approvals SET approved_at=statement_timestamp()-interval '2 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE id=$1", expired); e != nil {
		t.Fatal("fixture expiry")
	}
	if _, e = s.issueObservationCode(ctx, cfg, expired, subject, redirect, challenge); e != ErrDenied {
		t.Fatal("expired approval issued code")
	}
	// Old unbound rows must never acquire authority after schema changes.
	unbound, e := uuid()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.ExecContext(ctx, "INSERT INTO observation_sessions(id,subject,client_id,issuer,audience,not_before,expires_at) VALUES($1,$2,$3,$4,$5,statement_timestamp(),statement_timestamp()+interval '5 minutes')", unbound, subject, cfg.Client, cfg.Issuer, cfg.Audience); e != nil {
		t.Fatal("unbound fixture")
	}
	v.Session = unbound
	if d, e := s.checkContainersSession(ctx, cfg, v, target); e != ErrDenied || d.Allowed {
		t.Fatal("unbound session authorized")
	}
}
