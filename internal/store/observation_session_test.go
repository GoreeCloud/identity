package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
)

// Runs only within the existing isolated PostgreSQL integration test.
func testObservationSession(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://identity.fixture.invalid", Audience: "containers-preview", Client: "fixture-client"}
	target := observationTarget{Host: "laptop", Kind: policy.ContainersNativeSession, Resource: "session-a", Request: "request-a"}
	key, e := policy.ContainersResource(target.Host, target.Kind, target.Resource)
	if e != nil {
		t.Fatal(e)
	}
	issue := func() string {
		t.Helper()
		return fixtureObservationCode(t, ctx, s, cfg, subject, redirect, challenge)
	}
	redeem := func() observationSession {
		t.Helper()
		out, e := s.redeemObservationSession(ctx, cfg, issue(), redirect, verifier)
		if e != nil {
			t.Fatal("session transaction failed")
		}
		return out
	}
	verified := func(out observationSession) verifiedObservationContext {
		return verifiedObservationContext{Session: out.ID, Subject: out.Subject, Issuer: cfg.Issuer, Audience: cfg.Audience, Client: cfg.Client, NotBefore: out.NotBefore, Expires: out.Expires}
	}
	denied := func(store *Store, v verifiedObservationContext, target observationTarget) {
		t.Helper()
		d, e := store.checkContainersSession(ctx, cfg, v, target)
		if !errors.Is(e, ErrDenied) || d.Allowed {
			t.Fatal("unsafe session authorized")
		}
	}
	allowed := func(store *Store, v verifiedObservationContext, target observationTarget) {
		t.Helper()
		d, e := store.checkContainersSession(ctx, cfg, v, target)
		if e != nil || !d.Allowed {
			t.Fatal("expected exact active session grant")
		}
	}
	code := issue()
	wrong := cfg
	wrong.Client = "wrong-client"
	for _, attempt := range []struct {
		cfg                policy.ContainersTargetPolicy
		redirect, verifier string
	}{
		{wrong, redirect, verifier}, {cfg, redirect + "/", verifier}, {cfg, redirect, strings.Repeat("z", 43)},
	} {
		if _, e := s.redeemObservationSession(ctx, attempt.cfg, code, attempt.redirect, attempt.verifier); e == nil {
			t.Fatal("wrong code binding admitted")
		}
	}
	var wg sync.WaitGroup
	successes := make(chan observationSession, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, e := s.redeemObservationSession(ctx, cfg, code, redirect, verifier); e == nil {
				successes <- r
			}
		}()
	}
	wg.Wait()
	close(successes)
	if len(successes) != 1 {
		t.Fatalf("session redemption successes=%d", len(successes))
	}
	out := <-successes
	if !observationUUID.MatchString(out.ID) || out.Subject != subject || out.Expires.Sub(out.NotBefore) != 5*time.Minute {
		t.Fatal("invalid session metadata")
	}
	if _, e := s.RedeemCode(ctx, code, cfg.Client, redirect, verifier); e == nil {
		t.Fatal("consumed code redeemed via old path")
	}
	legacy, e := s.IssueCode(ctx, subject, cfg.Client, redirect, challenge)
	if e != nil {
		t.Fatal("generic code issuance failed")
	}
	if _, e = s.redeemObservationSession(ctx, cfg, legacy, redirect, verifier); e == nil {
		t.Fatal("generic code accepted by observation path")
	}
	if _, e := s.RedeemCode(ctx, legacy, cfg.Client, redirect, verifier); e != nil {
		t.Fatal("legacy redemption failed")
	}
	if _, e := s.redeemObservationSession(ctx, cfg, legacy, redirect, verifier); e == nil {
		t.Fatal("legacy consumed code reused")
	}
	v := verified(out)
	denied(s, v, target)
	if e = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.ContainersReadAction, Effect: "allow"}); e != nil {
		t.Fatal(e)
	}
	allowed(reopened, v, target)
	for _, change := range []func(*observationTarget){func(t *observationTarget) { t.Host = "vps" }, func(t *observationTarget) { t.Resource = "session-b" }, func(t *observationTarget) { t.Kind = policy.ContainersHostInventory; t.Resource = "" }, func(t *observationTarget) { t.Request = "" }} {
		bad := target
		change(&bad)
		denied(s, v, bad)
	}
	for _, change := range []func(*verifiedObservationContext){func(v *verifiedObservationContext) { v.Session = "00000000-0000-0000-0000-000000000000" }, func(v *verifiedObservationContext) { v.Subject = "00000000-0000-0000-0000-000000000000" }, func(v *verifiedObservationContext) { v.Client = "other" }, func(v *verifiedObservationContext) { v.Issuer = "other" }, func(v *verifiedObservationContext) { v.Audience = "other" }, func(v *verifiedObservationContext) { v.Expires = time.Now() }, func(v *verifiedObservationContext) { v.NotBefore = time.Now().Add(time.Minute) }} {
		bad := v
		change(&bad)
		denied(s, bad, target)
	}
	if e = s.revokeObservationSession(ctx, cfg, v); e != nil {
		t.Fatal("revocation failed")
	}
	denied(reopened, v, target)
	if e = s.revokeObservationSession(ctx, cfg, v); e == nil {
		t.Fatal("revocation repeated")
	}
	v = verified(redeem())
	allowed(s, v, target)
	outstanding := issue()
	if e = s.disableClient(ctx, cfg.Client); e != nil {
		t.Fatal("client disable failed")
	}
	denied(reopened, v, target)
	if _, e = s.IssueCode(ctx, subject, cfg.Client, redirect, challenge); e == nil {
		t.Fatal("disabled client issued code")
	}
	if e = s.disableClient(ctx, cfg.Client); e == nil {
		t.Fatal("duplicate disable accepted")
	}
	if _, e = s.db.ExecContext(ctx, "UPDATE oauth_clients SET active=true WHERE id=$1", cfg.Client); e != nil {
		t.Fatal(e)
	}
	// Only this disposable fixture reactivates the client; no enable API.
	denied(reopened, v, target)
	if _, e = s.redeemObservationSession(ctx, cfg, outstanding, redirect, verifier); e == nil {
		t.Fatal("old code revived")
	}
	if _, e = s.RedeemCode(ctx, outstanding, cfg.Client, redirect, verifier); e == nil {
		t.Fatal("old code revived via legacy path")
	}
	v = verified(redeem())
	allowed(reopened, v, target)
	if _, e = s.db.ExecContext(ctx, "UPDATE observation_sessions SET not_before=statement_timestamp()-interval '5 minutes',expires_at=statement_timestamp()-interval '1 second' WHERE id=$1", v.Session); e != nil {
		t.Fatal(e)
	}
	denied(reopened, v, target)
	v = verified(redeem())
	allowed(s, v, target)
	if e = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.ContainersReadAction, Effect: "deny"}); e != nil {
		t.Fatal(e)
	}
	denied(reopened, v, target)
	// A second resource proves account disable independently of explicit deny.
	target.Resource = "session-c"
	key, e = policy.ContainersResource(target.Host, target.Kind, target.Resource)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Grant(ctx, policy.Grant{Subject: subject, Resource: key, Action: policy.ContainersReadAction, Effect: "allow"}); e != nil {
		t.Fatal(e)
	}
	allowed(reopened, v, target)
	t.Run("disable-versus-issuance-and-redemption", func(t *testing.T) {
		// Dedicated synthetic client, isolated from the parent fixture.
		c := cfg
		c.Client = "fixture-race-client"
		if e := s.RegisterClient(ctx, c.Client, redirect); e != nil {
			t.Fatal(e)
		}
		code := fixtureObservationCode(t, ctx, s, c, subject, redirect, challenge)
		approval := fixtureObservationApproval(t, ctx, s, c, subject, redirect, challenge)
		start := make(chan struct{})
		var race sync.WaitGroup
		race.Add(3)
		errs := make(chan error, 1)
		go func() {
			defer race.Done()
			<-start
			_, _ = s.issueObservationCode(ctx, c, approval, subject, redirect, challenge)
		}()
		go func() {
			defer race.Done()
			<-start
			_, _ = s.redeemObservationSession(ctx, c, code, redirect, verifier)
		}()
		go func() { defer race.Done(); <-start; errs <- s.disableClient(ctx, c.Client) }()
		close(start)
		race.Wait()
		if e := <-errs; e != nil {
			t.Fatal("concurrent disable failed")
		}
		var codes, active int
		if e := s.db.QueryRowContext(ctx, "SELECT count(*) FROM authorization_codes WHERE client_id=$1", c.Client).Scan(&codes); e != nil || codes != 0 {
			t.Fatal("code survived disable")
		}
		if e := s.db.QueryRowContext(ctx, "SELECT count(*) FROM observation_sessions WHERE client_id=$1 AND revoked_at IS NULL", c.Client).Scan(&active); e != nil || active != 0 {
			t.Fatal("session survived disable")
		}
		// A different client retains its independent session.
		allowed(reopened, v, target)
	})
	// Existing parent test disables the account after this helper; preserve
	// a row for that test and verify the actual persisted revocation there.
}

func TestObservationConfigurationRefusal(t *testing.T) {
	cfg := policy.ContainersTargetPolicy{Issuer: "https://identity.fixture.invalid", Audience: "containers-preview", Client: "fixture-client"}
	if !validObservationConfig(cfg) {
		t.Fatal("valid config refused")
	}
	for _, bad := range []policy.ContainersTargetPolicy{{}, {Issuer: cfg.Issuer, Audience: cfg.Audience, Client: "../private"}, {Issuer: strings.Repeat("a", 513), Audience: cfg.Audience, Client: cfg.Client}} {
		if validObservationConfig(bad) {
			t.Fatal("invalid config accepted")
		}
	}
	var s *Store
	if _, e := s.redeemObservationSession(context.Background(), cfg, "", "", ""); e != ErrDenied {
		t.Fatal("unconfigured store accepted")
	}
	if d, e := s.checkContainersSession(context.Background(), cfg, verifiedObservationContext{}, observationTarget{}); e != ErrDenied || d.Allowed {
		t.Fatal("unconfigured read accepted")
	}
}
