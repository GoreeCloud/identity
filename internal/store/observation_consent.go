package store

import (
	"context"
	"time"

	"github.com/GoreeCloud/identity/internal/client"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
)

// Private development ceremony boundary. The flow reference must be a
// server-owned, one-use transaction ID; neither it nor the supplied
// subject is authentication. There is no HTTP handler or live provider.
// Future adapters must establish identity and consent independently,
// including tenant binding, notice, anti-replay and authenticated channel.
type observationIntent struct {
	Flow, Subject, Redirect, Challenge string
	Config                             policy.ContainersTargetPolicy
	Purpose                            string
}
type observationConsentEvidence struct {
	Intent                 observationIntent
	ObservedAt, ValidUntil time.Time
	Allowed                bool
}
type observationAuthenticationSource interface {
	VerifyAuthentication(context.Context, observationIntent) (observationConsentEvidence, error)
}
type observationConsentSource interface {
	VerifyConsent(context.Context, observationIntent) (observationConsentEvidence, error)
}
type observationConsentGate struct {
	Config         policy.ContainersTargetPolicy
	Authentication observationAuthenticationSource
	Consent        observationConsentSource
}

func validConsentIntent(cfg policy.ContainersTargetPolicy, i observationIntent) bool {
	return validObservationConfig(cfg) && i.Config == cfg && i.Purpose == policy.ContainersReadAction &&
		observationUUID.MatchString(i.Flow) && observationUUID.MatchString(i.Subject) &&
		client.ValidRedirect(i.Redirect) && protocol.ValidChallenge(i.Challenge)
}
func validConsentEvidence(i observationIntent, e observationConsentEvidence, now time.Time) bool {
	return e.Allowed && e.Intent == i && !e.ObservedAt.IsZero() && !e.ObservedAt.After(now) &&
		now.Sub(e.ObservedAt) <= 30*time.Second && e.ValidUntil.After(now) &&
		e.ValidUntil.After(e.ObservedAt) && e.ValidUntil.Sub(e.ObservedAt) <= 2*time.Minute
}

// A successful pair of callbacks is not itself evidence of actual provider
// trust. Only reviewed server-owned adapters may supply these interfaces.
// Retain the original flow ID and absolute expiry; retries cannot extend
// the approval lifetime. No code or token is issued. A later privacy
// revocation still requires a live pre-disclosure check.
func (s *Store) createObservationApproval(ctx context.Context, g observationConsentGate, i observationIntent) (string, error) {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || g.Authentication == nil || g.Consent == nil || !validConsentIntent(g.Config, i) {
		return "", ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	a, e := g.Authentication.VerifyAuthentication(ctx, i)
	if e != nil || ctx.Err() != nil || !validConsentEvidence(i, a, time.Now()) {
		return "", ErrDenied
	}
	c, e := g.Consent.VerifyConsent(ctx, i)
	now := time.Now()
	if e != nil || ctx.Err() != nil || !validConsentEvidence(i, a, now) || !validConsentEvidence(i, c, now) {
		return "", ErrDenied
	}
	expiry := a.ValidUntil
	if c.ValidUntil.Before(expiry) {
		expiry = c.ValidUntil
	}
	// Hold both active parent rows through insertion, and refuse duplicate
	// flow IDs. Database time independently checks both evidence lifetimes.
	res, e := s.db.ExecContext(ctx, `WITH eligible AS MATERIALIZED (
 SELECT a.id AS subject,c.id AS client_id,c.redirect_uri FROM accounts a CROSS JOIN oauth_clients c
 WHERE a.id=$2 AND a.active AND c.id=$3 AND c.active AND c.redirect_uri=$6
 FOR SHARE OF a,c
 )
 INSERT INTO observation_approvals(id,subject,client_id,issuer,audience,purpose,redirect_uri,challenge,approved_at,expires_at)
 SELECT $1,subject,client_id,$4,$5,'containers.read',redirect_uri,$7,statement_timestamp(),
 LEAST($8::timestamptz,statement_timestamp()+interval '2 minutes')
 FROM eligible WHERE $8::timestamptz>statement_timestamp()
 AND $9::timestamptz<=statement_timestamp() AND $10::timestamptz<=statement_timestamp()
 AND $9::timestamptz>=statement_timestamp()-interval '30 seconds'
 AND $10::timestamptz>=statement_timestamp()-interval '30 seconds'
 ON CONFLICT(id) DO NOTHING`, i.Flow, i.Subject, g.Config.Client, g.Config.Issuer, g.Config.Audience, i.Redirect, i.Challenge, expiry, a.ObservedAt, c.ObservedAt)
	if e != nil || ctx.Err() != nil {
		return "", ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return "", ErrDenied
	}
	return i.Flow, nil
}
