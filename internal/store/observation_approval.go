package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"

	"github.com/GoreeCloud/identity/internal/client"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
)

// Private development consumer of a durable, one-use approval record.
// This package does NOT create approvals from caller assertions or expose
// an approval/issuance API. Approval creation requires the separate private consent boundary or
// isolated synthetic test fixtures. A real authenticated and consented flow must be qualified
// before any non-fixture code can call this operation.
func (s *Store) issueObservationCode(ctx context.Context, cfg policy.ContainersTargetPolicy, approval, subject, redirect, challenge string) (string, error) {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) ||
		!observationUUID.MatchString(approval) || !observationUUID.MatchString(subject) ||
		!client.ValidRedirect(redirect) || !protocol.ValidChallenge(challenge) {
		return "", ErrDenied
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrDenied
	}
	code := base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	digest := sha256.Sum256([]byte(code))
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", ErrDenied
	}
	defer tx.Rollback()
	// Lock active parents before changing approval. Disable must either
	// prevent issuance or withdraw approval and remove the outstanding code.
	res, e := tx.ExecContext(ctx, `WITH eligible AS MATERIALIZED (
 SELECT p.id FROM observation_approvals p
 JOIN accounts a ON a.id=p.subject JOIN oauth_clients c ON c.id=p.client_id
 WHERE p.id=$1 AND p.subject=$2 AND p.client_id=$3 AND p.issuer=$4 AND p.audience=$5
 AND p.purpose='containers.read' AND p.redirect_uri=$6 AND p.challenge=$7
 AND p.approved_at<=statement_timestamp() AND p.expires_at>statement_timestamp()
 AND p.used_at IS NULL AND p.withdrawn_at IS NULL
 AND a.active AND c.active AND c.redirect_uri=$6
 FOR SHARE OF a,c
 ), used AS (
 UPDATE observation_approvals p SET used_at=statement_timestamp() FROM eligible
 WHERE p.id=eligible.id AND p.used_at IS NULL AND p.withdrawn_at IS NULL
 AND p.expires_at>statement_timestamp()
 RETURNING p.id,p.subject,p.client_id,p.redirect_uri,p.challenge,p.expires_at
 ), inserted AS (
 INSERT INTO authorization_codes(digest,subject,client_id,redirect_uri,challenge,created_at,expires_at)
 SELECT $8,subject,client_id,redirect_uri,challenge,statement_timestamp(),expires_at FROM used
 RETURNING digest
 )
 INSERT INTO observation_code_approvals(digest,approval_id)
 SELECT inserted.digest,used.id FROM inserted CROSS JOIN used`, approval, subject, cfg.Client, cfg.Issuer, cfg.Audience, redirect, challenge, digest[:])
	if e != nil {
		return "", ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 || ctx.Err() != nil {
		return "", ErrDenied
	}
	if e = tx.Commit(); e != nil {
		return "", ErrDenied
	}
	return code, nil
}

// The future caller must independently establish the authenticated subject
// and authorized withdrawal. This is not a public consent endpoint.
func (s *Store) withdrawObservationApproval(ctx context.Context, cfg policy.ContainersTargetPolicy, subject, approval string) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) ||
		!observationUUID.MatchString(subject) || !observationUUID.MatchString(approval) {
		return ErrDenied
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ErrDenied
	}
	defer tx.Rollback()
	res, e := tx.ExecContext(ctx, `UPDATE observation_approvals SET withdrawn_at=statement_timestamp()
 WHERE id=$1 AND subject=$2 AND client_id=$3 AND issuer=$4 AND audience=$5 AND purpose='containers.read' AND withdrawn_at IS NULL`, approval, subject, cfg.Client, cfg.Issuer, cfg.Audience)
	if e != nil {
		return ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM authorization_codes ac USING observation_code_approvals oc WHERE ac.digest=oc.digest AND oc.approval_id=$1`, approval); e != nil {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, `UPDATE observation_sessions os SET revoked_at=statement_timestamp() FROM observation_session_approvals osa WHERE os.id=osa.session_id AND osa.approval_id=$1 AND os.revoked_at IS NULL`, approval); e != nil {
		return ErrDenied
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return ErrDenied
	}
	return nil
}
