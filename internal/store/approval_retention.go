package store

import (
	"context"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
)

type approvalPruneResult struct{ Codes, Approvals int64 }

// Private, opt-in fixture maintenance. Use database time, exact configured
// purpose/client/issuer/audience and one shared batch budget. Delete only
// expired purpose-bound codes, then expired unreferenced approvals.
// Session records must be pruned independently; live and revoked-but-
// unexpired sessions retain their approval binding. No scheduling,
// production deletion, audit erasure or generic-code maintenance.
func (s *Store) pruneExpiredApprovals(ctx context.Context, cfg policy.ContainersTargetPolicy, limit int) (approvalPruneResult, error) {
	fail := func() (approvalPruneResult, error) { return approvalPruneResult{}, ErrDenied }
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !validObservationConfig(cfg) || limit < 1 || limit > maxObservationPruneBatch {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return fail()
	}
	defer tx.Rollback()
	r, e := tx.ExecContext(ctx, `WITH expired AS MATERIALIZED (
 SELECT ac.digest FROM authorization_codes ac
 JOIN observation_code_approvals oc ON oc.digest=ac.digest
 JOIN observation_approvals p ON p.id=oc.approval_id
 WHERE p.client_id=$1 AND p.issuer=$2 AND p.audience=$3 AND p.purpose='containers.read'
 AND ac.client_id=p.client_id AND ac.subject=p.subject
 AND p.expires_at<=statement_timestamp() AND ac.expires_at<=statement_timestamp()
 ORDER BY ac.expires_at,ac.digest LIMIT $4 FOR UPDATE OF ac SKIP LOCKED
 )
 DELETE FROM authorization_codes ac USING expired
 WHERE ac.digest=expired.digest AND ac.expires_at<=statement_timestamp()`, cfg.Client, cfg.Issuer, cfg.Audience, limit)
	if e != nil {
		return fail()
	}
	n, e := r.RowsAffected()
	if e != nil || n < 0 || n > int64(limit) {
		return fail()
	}
	out := approvalPruneResult{Codes: n}
	if left := int64(limit) - n; left > 0 {
		r, e = tx.ExecContext(ctx, `WITH expired AS MATERIALIZED (
 SELECT p.id FROM observation_approvals p
 WHERE p.client_id=$1 AND p.issuer=$2 AND p.audience=$3 AND p.purpose='containers.read'
 AND p.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM observation_code_approvals oc WHERE oc.approval_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM observation_session_approvals os WHERE os.approval_id=p.id)
 ORDER BY p.expires_at,p.id LIMIT $4 FOR UPDATE OF p SKIP LOCKED
 )
 DELETE FROM observation_approvals p USING expired
 WHERE p.id=expired.id AND p.client_id=$1 AND p.issuer=$2 AND p.audience=$3
 AND p.purpose='containers.read' AND p.expires_at<=statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM observation_code_approvals oc WHERE oc.approval_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM observation_session_approvals os WHERE os.approval_id=p.id)`, cfg.Client, cfg.Issuer, cfg.Audience, left)
		if e != nil {
			return fail()
		}
		out.Approvals, e = r.RowsAffected()
		if e != nil || out.Approvals < 0 || out.Approvals > left {
			return fail()
		}
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return fail()
	}
	return out, nil
}
