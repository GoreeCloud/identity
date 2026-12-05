// Package store implements a staged PostgreSQL persistence layer.
// No public route or trusted administrator workflow calls it yet.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/internal/client"
	"github.com/GoreeCloud/identity/internal/credential"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var ErrDenied = errors.New("identity operation denied")
var loginPattern = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{2,63}$")
var idPattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$")

//go:embed schema.sql
var schema string

type Store struct{ db *sql.DB }

func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("database configuration rejected")
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(10 * time.Minute)
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, errors.New("database unavailable")
	}
	return &Store{db}, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Migrate(ctx context.Context) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(731022120)"); e != nil {
		return e
	}
	// Statements contain no embedded semicolons; use parameter-free separate queries.
	for _, q := range strings.Split(schema, ";") {
		if strings.TrimSpace(q) != "" {
			if _, e = tx.ExecContext(ctx, q); e != nil {
				return e
			}
		}
	}
	return tx.Commit()
}
func uuid() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func (s *Store) CreateAccount(ctx context.Context, login string, password []byte) (string, error) {
	if !loginPattern.MatchString(login) {
		return "", ErrDenied
	}
	r, e := credential.Hash(password)
	if e != nil {
		return "", ErrDenied
	}
	defer clear(r.Digest)
	id, e := uuid()
	if e != nil {
		return "", e
	}
	_, e = s.db.ExecContext(ctx, "INSERT INTO accounts(id,login,scheme,salt,digest) VALUES($1,$2,$3,$4,$5)", id, login, r.Scheme, r.Salt, r.Digest)
	if e != nil {
		return "", errors.New("account creation failed")
	}
	return id, nil
}
func (s *Store) DisableAccount(ctx context.Context, id string) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	r, e := tx.ExecContext(ctx, "UPDATE accounts SET active=false WHERE id=$1 AND active=true", id)
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e != nil || n != 1 {
		return ErrDenied
	}
	if _, e = tx.ExecContext(ctx, "UPDATE observation_approvals SET withdrawn_at=statement_timestamp() WHERE subject=$1 AND withdrawn_at IS NULL", id); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM authorization_codes WHERE subject=$1", id); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE observation_sessions SET revoked_at=statement_timestamp() WHERE subject=$1 AND revoked_at IS NULL", id); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) Authenticate(ctx context.Context, login string, password []byte) (string, error) {
	if !loginPattern.MatchString(login) || len(password) == 0 || len(password) > 1024 {
		return "", ErrDenied
	}
	var id string
	var active bool
	var r credential.Record
	e := s.db.QueryRowContext(ctx, "SELECT id,active,scheme,salt,digest FROM accounts WHERE login=$1", login).Scan(&id, &active, &r.Scheme, &r.Salt, &r.Digest)
	// Use an equivalent bounded Argon2 operation for an unknown account. No HTTP exposure.
	if errors.Is(e, sql.ErrNoRows) {
		r = credential.Record{Scheme: "argon2id-v1", Salt: make([]byte, 16), Digest: make([]byte, 32)}
		credential.Verify(password, r)
		return "", ErrDenied
	}
	if e != nil {
		return "", ErrDenied
	}
	defer clear(r.Digest)
	if !credential.Verify(password, r) || !active {
		return "", ErrDenied
	}
	return id, nil
}
func (s *Store) Grant(ctx context.Context, g policy.Grant) error {
	if _, e := policy.Evaluate(policy.Request{Subject: g.Subject, Resource: g.Resource, Action: g.Action, Active: true, Grants: []policy.Grant{g}}); e != nil {
		return ErrDenied
	}
	_, e := s.db.ExecContext(ctx, "INSERT INTO grants(subject,resource,action,effect) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", g.Subject, g.Resource, g.Action, g.Effect)
	return e
}
func (s *Store) Evaluate(ctx context.Context, subject, resource, action string) (policy.Decision, error) {
	var active bool
	rows, e := s.db.QueryContext(ctx, "SELECT a.active,g.effect FROM accounts a LEFT JOIN grants g ON g.subject=a.id AND g.resource=$2 AND g.action=$3 WHERE a.id=$1", subject, resource, action)
	if e != nil {
		return policy.Decision{}, e
	}
	defer rows.Close()
	var grants []policy.Grant
	found := false
	for rows.Next() {
		var effect sql.NullString
		if e = rows.Scan(&active, &effect); e != nil {
			return policy.Decision{}, e
		}
		found = true
		if effect.Valid {
			grants = append(grants, policy.Grant{Subject: subject, Resource: resource, Action: action, Effect: effect.String})
		}
	}
	if e = rows.Err(); e != nil {
		return policy.Decision{}, e
	}
	return policy.Evaluate(policy.Request{Subject: subject, Resource: resource, Action: action, Active: found && active, Grants: grants})
}
func (s *Store) RegisterClient(ctx context.Context, id, redirect string) error {
	if !idPattern.MatchString(id) || !client.ValidRedirect(redirect) {
		return ErrDenied
	}
	_, e := s.db.ExecContext(ctx, "INSERT INTO oauth_clients(id,redirect_uri) VALUES($1,$2)", id, redirect)
	return e
}

// IssueCode is for a future trusted authenticated/consented transaction only.
// Caller must authenticate the subject; this is not an authentication endpoint.
func (s *Store) IssueCode(ctx context.Context, subject, clientID, redirect, challenge string) (string, error) {
	if !client.ValidRedirect(redirect) || !protocol.ValidChallenge(challenge) {
		return "", ErrDenied
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", e
	}
	code := base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	sum := sha256.Sum256([]byte(code))
	// Lock both active parents until this statement commits. A concurrent
	// disable either rejects issuance or deletes the newly issued code.
	res, e := s.db.ExecContext(ctx, `WITH eligible AS MATERIALIZED (
 SELECT a.id AS subject,c.id AS client_id,c.redirect_uri FROM accounts a CROSS JOIN oauth_clients c
 WHERE a.id=$2 AND a.active AND c.id=$3 AND c.active AND c.redirect_uri=$4
 FOR SHARE OF a,c
 )
 INSERT INTO authorization_codes(digest,subject,client_id,redirect_uri,challenge,expires_at)
 SELECT $1,subject,client_id,redirect_uri,$5,statement_timestamp()+interval '2 minutes' FROM eligible`, sum[:], subject, clientID, redirect, challenge)
	if e != nil {
		return "", ErrDenied
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return "", ErrDenied
	}
	return code, nil
}

// RedeemCode deletes a matching code in one database statement. Only one
// concurrent request can succeed. No token is issued by this method.
func (s *Store) RedeemCode(ctx context.Context, code, clientID, redirect, verifier string) (string, error) {
	if !protocol.ValidChallenge(code) || !client.ValidRedirect(redirect) {
		return "", ErrDenied
	}
	challenge, e := protocol.Challenge(verifier)
	if e != nil {
		return "", ErrDenied
	}
	sum := sha256.Sum256([]byte(code))
	var subject string
	e = s.db.QueryRowContext(ctx, `WITH eligible AS MATERIALIZED (
 SELECT a.id AS subject,c.id AS client_id FROM authorization_codes ac
 JOIN accounts a ON a.id=ac.subject JOIN oauth_clients c ON c.id=ac.client_id
 WHERE ac.digest=$1 AND ac.client_id=$2 AND ac.redirect_uri=$3 AND ac.challenge=$4
 AND ac.expires_at>statement_timestamp() AND a.active AND c.active AND c.redirect_uri=ac.redirect_uri
 AND NOT EXISTS(SELECT 1 FROM observation_code_approvals oc WHERE oc.digest=ac.digest)
 FOR SHARE OF a,c
 )
 DELETE FROM authorization_codes ac USING eligible
 WHERE ac.digest=$1 AND ac.client_id=$2 AND ac.redirect_uri=$3 AND ac.challenge=$4
 AND ac.expires_at>statement_timestamp() AND ac.subject=eligible.subject AND ac.client_id=eligible.client_id
 RETURNING ac.subject`, sum[:], clientID, redirect, challenge).Scan(&subject)
	if e != nil {
		return "", ErrDenied
	}
	return subject, nil
}
