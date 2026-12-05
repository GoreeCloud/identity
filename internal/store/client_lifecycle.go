package store

import "context"

// disableClient is a private staged administrative operation. Its caller
// must be independently authenticated and authorized; no public route
// exposes this method. The state change and permanent invalidation of
// outstanding codes and observation sessions commit together.
func (s *Store) disableClient(ctx context.Context, clientID string) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !idPattern.MatchString(clientID) {
		return ErrDenied
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ErrDenied
	}
	defer tx.Rollback()
	res, e := tx.ExecContext(ctx, "UPDATE oauth_clients SET active=false WHERE id=$1 AND active=true", clientID)
	if e != nil {
		return ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, "UPDATE observation_approvals SET withdrawn_at=statement_timestamp() WHERE client_id=$1 AND withdrawn_at IS NULL", clientID); e != nil {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM authorization_codes WHERE client_id=$1", clientID); e != nil {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, "UPDATE observation_sessions SET revoked_at=statement_timestamp() WHERE client_id=$1 AND revoked_at IS NULL", clientID); e != nil {
		return ErrDenied
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return ErrDenied
	}
	return nil
}
