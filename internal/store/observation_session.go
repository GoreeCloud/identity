// Persistent, development-only observation-session records. No public route,
// token issuer, credential verifier or login is implemented here.
package store

import (
	"context"
	"crypto/sha256"
	"regexp"
	"time"

	"github.com/GoreeCloud/identity/internal/client"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
)

var observationUUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func validObservationConfig(cfg policy.ContainersTargetPolicy) bool {
	return len(cfg.Issuer) > 0 && len(cfg.Issuer) <= 512 &&
		len(cfg.Audience) > 0 && len(cfg.Audience) <= 128 && idPattern.MatchString(cfg.Client)
}

// observationSession is a database reference, not a bearer credential.
// Neither its ID nor a matching row establishes authentication.
type observationSession struct {
	ID, Subject        string
	NotBefore, Expires time.Time
}

// redeemObservationSession is deliberately private to the staged store.
// A future admitted protocol layer must bind a dedicated registered client,
// trusted issuer/audience configuration and authenticated, consented code
// issuance. This transaction consumes exactly one valid PKCE code and
// records short-lived metadata; it does NOT issue a token or login cookie.
// Do not wire this into an HTTP endpoint without protocol/security review.
func (s *Store) redeemObservationSession(ctx context.Context, cfg policy.ContainersTargetPolicy, code, redirect, verifier string) (observationSession, error) {
	fail := func() (observationSession, error) { return observationSession{}, ErrDenied }
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) || !protocol.ValidChallenge(code) || !client.ValidRedirect(redirect) {
		return fail()
	}
	challenge, e := protocol.Challenge(verifier)
	if e != nil {
		return fail()
	}
	session, e := uuid()
	if e != nil {
		return fail()
	}
	digest := sha256.Sum256([]byte(code))
	// Consume and insert in a single transaction. A failed insert cannot
	// commit code consumption, and a replay cannot mint a second row.
	// Hold account/client row locks through insertion, serializing account
	// disable with session creation; this is not a disclosure fence.
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return fail()
	}
	defer tx.Rollback()
	var out observationSession
	e = tx.QueryRowContext(ctx, `WITH eligible AS MATERIALIZED (
 SELECT a.id AS subject,c.id AS client_id FROM authorization_codes ac
 JOIN accounts a ON a.id=ac.subject JOIN oauth_clients c ON c.id=ac.client_id
 WHERE ac.digest=$1 AND ac.client_id=$2 AND ac.redirect_uri=$3 AND ac.challenge=$4
 AND ac.expires_at>statement_timestamp() AND a.active AND c.active AND c.redirect_uri=ac.redirect_uri
 FOR SHARE OF a,c
 ), consumed AS (
 DELETE FROM authorization_codes ac USING eligible
 WHERE ac.digest=$1 AND ac.client_id=$2 AND ac.redirect_uri=$3 AND ac.challenge=$4
 AND ac.expires_at>statement_timestamp() AND ac.subject=eligible.subject AND ac.client_id=eligible.client_id
 RETURNING ac.subject,ac.client_id
 )
 INSERT INTO observation_sessions(id,subject,client_id,issuer,audience,not_before,expires_at)
 SELECT $5,subject,client_id,$6,$7,statement_timestamp(),statement_timestamp()+interval '5 minutes'
 FROM consumed
 RETURNING id::text,subject::text,not_before,expires_at`, digest[:], cfg.Client, redirect, challenge, session, cfg.Issuer, cfg.Audience).Scan(&out.ID, &out.Subject, &out.NotBefore, &out.Expires)
	if e != nil || ctx.Err() != nil {
		return fail()
	}
	if e = tx.Commit(); e != nil {
		return fail()
	}
	return out, nil
}

// verifiedObservationContext is populated only by the future admitted
// authentication boundary. This struct is not cryptographic proof.
// Token times must be independently verified, not copied from the client.
type verifiedObservationContext struct {
	Session, Subject, Issuer, Audience, Client string
	NotBefore, Expires                         time.Time
}

type observationTarget struct{ Host, Kind, Resource, Request string }

// checkContainersSession reloads account/client activity, exact session
// metadata, revocation and both grant effects in one DB statement snapshot.
// Recheck before disclosure; the database snapshot alone cannot fence a
// later concurrent policy change or establish tenant or transport trust.
func (s *Store) checkContainersSession(ctx context.Context, cfg policy.ContainersTargetPolicy, v verifiedObservationContext, t observationTarget) (policy.Decision, error) {
	return s.checkObservationSession(ctx, cfg, v, t, false)
}

func (s *Store) checkObservationSession(ctx context.Context, cfg policy.ContainersTargetPolicy, v verifiedObservationContext, t observationTarget, catalog bool) (policy.Decision, error) {
	fail := func() (policy.Decision, error) {
		return policy.Decision{Allowed: false, Reason: "observation_denied"}, ErrDenied
	}
	now := time.Now()
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) ||
		!observationUUID.MatchString(v.Session) || !observationUUID.MatchString(v.Subject) ||
		v.Issuer != cfg.Issuer || v.Audience != cfg.Audience || v.Client != cfg.Client ||
		v.NotBefore.IsZero() || v.NotBefore.After(now) || !v.Expires.After(now) || !v.Expires.After(v.NotBefore) {
		return fail()
	}
	resourceKey, action, evaluate := policy.ContainersResource, policy.ContainersReadAction, policy.EvaluateContainersRead
	if catalog {
		if cfg.Audience != policy.CatalogAudience || cfg.Client != policy.CatalogClient {
			return fail()
		}
		resourceKey, action, evaluate = policy.CatalogResource, policy.CatalogReadAction, policy.EvaluateCatalogRead
	} else if cfg.Audience == policy.CatalogAudience || cfg.Client == policy.CatalogClient {
		return fail()
	}
	resource, e := resourceKey(t.Host, t.Kind, t.Resource)
	if e != nil {
		return fail()
	}
	var r policy.ContainersRead
	var allow, deny bool
	e = s.db.QueryRowContext(ctx, `SELECT os.id::text,os.subject::text,os.client_id,os.issuer,os.audience,
 os.not_before,os.expires_at,(a.active AND c.active),os.revoked_at IS NOT NULL,
 EXISTS(SELECT 1 FROM grants g WHERE g.subject=os.subject AND g.resource=$6 AND g.action=$7 AND g.effect='allow'),
 EXISTS(SELECT 1 FROM grants g WHERE g.subject=os.subject AND g.resource=$6 AND g.action=$7 AND g.effect='deny')
 FROM observation_sessions os JOIN accounts a ON a.id=os.subject JOIN oauth_clients c ON c.id=os.client_id
 WHERE os.id=$1 AND os.subject=$2 AND os.client_id=$3 AND os.issuer=$4 AND os.audience=$5
 AND os.not_before<=statement_timestamp() AND os.expires_at>statement_timestamp()`, v.Session, v.Subject, cfg.Client, cfg.Issuer, cfg.Audience, resource, action).Scan(&r.Session, &r.Subject, &r.Client, &r.Issuer, &r.Audience, &r.NotBefore, &r.Expires, &r.Active, &r.Revoked, &allow, &deny)
	if e != nil || ctx.Err() != nil || !v.Expires.After(time.Now()) {
		return fail()
	}
	if v.Expires.Before(r.Expires) {
		r.Expires = v.Expires
	}
	if v.NotBefore.After(r.NotBefore) {
		r.NotBefore = v.NotBefore
	}
	r.Host, r.Kind, r.Resource, r.Request = t.Host, t.Kind, t.Resource, t.Request
	if allow {
		r.Grants = append(r.Grants, policy.Grant{Subject: r.Subject, Resource: resource, Action: action, Effect: "allow"})
	}
	if deny {
		r.Grants = append(r.Grants, policy.Grant{Subject: r.Subject, Resource: resource, Action: action, Effect: "deny"})
	}
	d, e := evaluate(cfg, r)
	if e != nil || !d.Allowed || ctx.Err() != nil {
		return fail()
	}
	return d, nil
}

// revokeObservationSession is an internal exact-binding fixture operation,
// not an exposed logout API. A future trusted authenticated session owner
// or independently authorized administrator must be verified upstream.
func (s *Store) revokeObservationSession(ctx context.Context, cfg policy.ContainersTargetPolicy, v verifiedObservationContext) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) ||
		!observationUUID.MatchString(v.Session) || !observationUUID.MatchString(v.Subject) ||
		v.Issuer != cfg.Issuer || v.Audience != cfg.Audience || v.Client != cfg.Client {
		return ErrDenied
	}
	res, e := s.db.ExecContext(ctx, `UPDATE observation_sessions SET revoked_at=statement_timestamp()
 WHERE id=$1 AND subject=$2 AND client_id=$3 AND issuer=$4 AND audience=$5 AND revoked_at IS NULL`, v.Session, v.Subject, cfg.Client, cfg.Issuer, cfg.Audience)
	if e != nil {
		return ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return ErrDenied
	}
	return nil
}
