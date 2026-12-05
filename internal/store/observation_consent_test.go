package store

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
)

type consentAuth func(context.Context, observationIntent) (observationConsentEvidence, error)

func (f consentAuth) VerifyAuthentication(c context.Context, i observationIntent) (observationConsentEvidence, error) {
	return f(c, i)
}

type consentPrivacy func(context.Context, observationIntent) (observationConsentEvidence, error)

func (f consentPrivacy) VerifyConsent(c context.Context, i observationIntent) (observationConsentEvidence, error) {
	return f(c, i)
}

func TestConsentEvidenceBinding(t *testing.T) {
	cfg := policy.ContainersTargetPolicy{Issuer: "https://consent.fixture.invalid", Audience: "containers-preview", Client: "fixture"}
	i := observationIntent{Flow: "00000000-0000-4000-8000-000000000001", Subject: "00000000-0000-4000-8000-000000000002", Config: cfg, Redirect: "https://fixture.example/callback", Challenge: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", Purpose: policy.ContainersReadAction}
	now := time.Now()
	e := observationConsentEvidence{i, now.Add(-time.Second), now.Add(time.Minute), true}
	if !validConsentIntent(cfg, i) || !validConsentEvidence(i, e, now) {
		t.Fatal("valid evidence refused")
	}
	for _, change := range []func(*observationConsentEvidence){
		func(e *observationConsentEvidence) { e.Allowed = false }, func(e *observationConsentEvidence) { e.Intent.Subject = i.Flow },
		func(e *observationConsentEvidence) { e.Intent.Flow = i.Subject }, func(e *observationConsentEvidence) { e.Intent.Purpose = "catalog.read" },
		func(e *observationConsentEvidence) { e.Intent.Config.Client = "other" }, func(e *observationConsentEvidence) { e.Intent.Config.Issuer = "other" },
		func(e *observationConsentEvidence) { e.Intent.Config.Audience = "other" }, func(e *observationConsentEvidence) { e.Intent.Redirect += "x" },
		func(e *observationConsentEvidence) { e.Intent.Challenge += "x" }, func(e *observationConsentEvidence) { e.ObservedAt = now.Add(time.Second) },
		func(e *observationConsentEvidence) { e.ObservedAt = now.Add(-31 * time.Second) }, func(e *observationConsentEvidence) { e.ValidUntil = now },
		func(e *observationConsentEvidence) { e.ValidUntil = now.Add(3 * time.Minute) },
	} {
		bad := e
		change(&bad)
		if validConsentEvidence(i, bad, now) {
			t.Fatal("invalid evidence accepted")
		}
	}
	var s *Store
	if id, e := s.createObservationApproval(context.Background(), observationConsentGate{}, i); e != ErrDenied || id != "" {
		t.Fatal("unconfigured consent admitted")
	}
}

func testConsentCreation(t *testing.T, ctx context.Context, s, reopened *Store, subject, redirect, verifier, challenge string) {
	t.Helper()
	cfg := policy.ContainersTargetPolicy{Issuer: "https://consent.fixture.invalid", Audience: "containers-preview", Client: "fixture-consent-client"}
	if e := s.RegisterClient(ctx, cfg.Client, redirect); e != nil {
		t.Fatal(e)
	}
	flow, e := uuid()
	if e != nil {
		t.Fatal(e)
	}
	i := observationIntent{Flow: flow, Subject: subject, Config: cfg, Redirect: redirect, Challenge: challenge, Purpose: policy.ContainersReadAction}
	now := time.Now().Add(-time.Second)
	a := observationConsentEvidence{i, now, now.Add(time.Minute), true}
	c := observationConsentEvidence{i, now, now.Add(45 * time.Second), true}
	g := observationConsentGate{cfg, consentAuth(func(context.Context, observationIntent) (observationConsentEvidence, error) { return a, nil }), consentPrivacy(func(context.Context, observationIntent) (observationConsentEvidence, error) { return c, nil })}
	for _, change := range []func(*observationConsentGate){
		func(g *observationConsentGate) { g.Authentication = nil }, func(g *observationConsentGate) { g.Consent = nil },
		func(g *observationConsentGate) {
			g.Authentication = consentAuth(func(context.Context, observationIntent) (observationConsentEvidence, error) {
				return a, errors.New("private")
			})
		},
		func(g *observationConsentGate) {
			g.Consent = consentPrivacy(func(context.Context, observationIntent) (observationConsentEvidence, error) {
				bad := c
				bad.Allowed = false
				return bad, nil
			})
		},
		func(g *observationConsentGate) {
			g.Consent = consentPrivacy(func(context.Context, observationIntent) (observationConsentEvidence, error) {
				bad := c
				bad.Intent.Subject = "other"
				return bad, nil
			})
		},
	} {
		bad := g
		change(&bad)
		if id, e := s.createObservationApproval(ctx, bad, i); e != ErrDenied || id != "" {
			t.Fatal("invalid provider decision accepted")
		}
	}
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for j := 0; j < 8; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if id, e := s.createObservationApproval(ctx, g, i); e == nil {
				ids <- id
			}
		}()
	}
	wg.Wait()
	close(ids)
	if len(ids) != 1 || <-ids != flow {
		t.Fatal("flow replay or approval creation failure")
	}
	var expires time.Time
	if e := reopened.db.QueryRowContext(ctx, "SELECT expires_at FROM observation_approvals WHERE id=$1", flow).Scan(&expires); e != nil || expires.After(c.ValidUntil.Add(time.Microsecond)) {
		t.Fatal("approval extended evidence expiry")
	}
	if id, e := reopened.createObservationApproval(ctx, g, i); e != ErrDenied || id != "" {
		t.Fatal("persistent flow replay")
	}
	code, e := reopened.issueObservationCode(ctx, cfg, flow, subject, redirect, challenge)
	if e != nil {
		t.Fatal("consent-bound code issuance")
	}
	row, e := s.redeemObservationSession(ctx, cfg, code, redirect, verifier)
	if e != nil || row.Subject != subject {
		t.Fatal("consent-bound session creation")
	}
	if e := s.withdrawObservationApproval(ctx, cfg, subject, flow); e != nil {
		t.Fatal("consent withdrawal")
	}
	if _, e := s.createObservationApproval(ctx, g, i); e != ErrDenied {
		t.Fatal("withdrawn flow replay")
	}
}
