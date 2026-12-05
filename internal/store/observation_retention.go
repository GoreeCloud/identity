package store

import (
	"context"
	"time"
)

// This development-only maintenance operation is not scheduled or exposed.
// Retain revoked records until their original expiry, then remove only
// expired metadata for the exact configured client/issuer/audience.
// No raw tokens or observation data are stored. No production retention
// policy, audit retention, backup deletion or administrative authority
// is implied. A trusted maintenance caller must be qualified separately.
const maxObservationPruneBatch = 64

type observationPruneResult struct {
	Sessions int64
}

func (s *Store) pruneExpiredObservations(ctx context.Context, clientID, issuer, audience string, limit int) (observationPruneResult, error) {
	fail := func() (observationPruneResult, error) { return observationPruneResult{}, ErrDenied }
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !idPattern.MatchString(clientID) ||
		len(issuer) == 0 || len(issuer) > 512 || len(audience) == 0 || len(audience) > 128 ||
		limit < 1 || limit > maxObservationPruneBatch {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return fail()
	}
	defer tx.Rollback()
	// Database time only; caller cannot supply a future cutoff.
	// SKIP LOCKED leaves concurrently used rows for a later maintenance pass.
	// Recheck expiry and scope at deletion, not just candidate selection.
	res, e := tx.ExecContext(ctx, `WITH expired AS MATERIALIZED (
 SELECT id FROM observation_sessions
 WHERE client_id=$1 AND issuer=$2 AND audience=$3
 AND expires_at<=statement_timestamp()
 ORDER BY expires_at,id LIMIT $4 FOR UPDATE SKIP LOCKED
 )
 DELETE FROM observation_sessions os USING expired
 WHERE os.id=expired.id AND os.client_id=$1 AND os.issuer=$2 AND os.audience=$3
 AND os.expires_at<=statement_timestamp()`, clientID, issuer, audience, limit)
	if e != nil {
		return fail()
	}
	n, e := res.RowsAffected()
	if e != nil || n < 0 || n > int64(limit) || ctx.Err() != nil {
		return fail()
	}
	if e = tx.Commit(); e != nil {
		return fail()
	}
	return observationPruneResult{Sessions: n}, nil
}
