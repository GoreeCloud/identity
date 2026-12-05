package store

import (
	"context"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
	"github.com/jackc/pgx/v5"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("IDENTITY_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("IDENTITY_REQUIRE_DATABASE_TEST") == "1" {
			t.Fatal("required isolated PostgreSQL fixture missing")
		}
		t.Skip("isolated PostgreSQL fixture not configured")
	}
	// This test is deliberately restricted to a disposable database name.
	cfg, parseErr := pgx.ParseConfig(dsn)
	if parseErr != nil || cfg.Database != "identity_test" || cfg.User != "identity_fixture" {
		t.Fatal("expected disposable identity_test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, e := Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	var database, user string
	if e = s.db.QueryRowContext(ctx, "SELECT current_database(),current_user").Scan(&database, &user); e != nil || database != "identity_test" || user != "identity_fixture" {
		t.Fatal("not an isolated fixture identity")
	}
	var count int
	if e = s.db.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").Scan(&count); e != nil || count != 0 {
		t.Fatal("fixture must start with an empty database")
	}
	if e = s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	if e = s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	id, e := s.CreateAccount(ctx, "fixture.alice", []byte("only-synthetic-password"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateAccount(ctx, "fixture.alice", []byte("only-synthetic-password")); e == nil {
		t.Fatal("duplicate")
	}
	if got, e := s.Authenticate(ctx, "fixture.alice", []byte("only-synthetic-password")); e != nil || got != id {
		t.Fatal("valid password")
	}
	for _, login := range []string{"fixture.alice", "fixture.unknown"} {
		if _, e = s.Authenticate(ctx, login, []byte("wrong")); e == nil {
			t.Fatal("invalid login")
		}
	}
	if e = s.Grant(ctx, policy.Grant{Subject: id, Resource: "calendar", Action: "read", Effect: "allow"}); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Evaluate(ctx, id, "calendar", "read"); e != nil || !got.Allowed {
		t.Fatal("grant")
	}
	if got, e := s.Evaluate(ctx, id, "calendar", "write"); e != nil || got.Allowed {
		t.Fatal("unexpected grant")
	}
	if e = s.Grant(ctx, policy.Grant{Subject: id, Resource: "calendar", Action: "read", Effect: "deny"}); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Evaluate(ctx, id, "calendar", "read"); e != nil || got.Allowed {
		t.Fatal("deny precedence")
	}
	// Reopen the store and verify persisted state, not an in-memory substitute.
	reopened, e := Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if got, e := reopened.Authenticate(ctx, "fixture.alice", []byte("only-synthetic-password")); e != nil || got != id {
		t.Fatal("persistent account")
	}
	if got, e := reopened.Evaluate(ctx, id, "calendar", "read"); e != nil || got.Allowed {
		t.Fatal("persistent deny")
	}
	redirect := "https://fixture.example/callback"
	if e = s.RegisterClient(ctx, "fixture-client", redirect); e != nil {
		t.Fatal(e)
	}
	verifier := strings.Repeat("x", 43)
	challenge, e := protocol.Challenge(verifier)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueCode(ctx, id, "fixture-client", redirect+"/", challenge); e == nil {
		t.Fatal("bad redirect")
	}
	expired, e := s.IssueCode(ctx, id, "fixture-client", redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.ExecContext(ctx, "UPDATE authorization_codes SET created_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute'"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCode(ctx, expired, "fixture-client", redirect, verifier); e == nil {
		t.Fatal("expired code redeemed")
	}
	code, e := s.IssueCode(ctx, id, "fixture-client", redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCode(ctx, code, "fixture-client", redirect, strings.Repeat("z", 43)); e == nil {
		t.Fatal("wrong PKCE")
	}
	if _, e = s.RedeemCode(ctx, code, "wrong-client", redirect, verifier); e == nil {
		t.Fatal("wrong client")
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sub, e := s.RedeemCode(ctx, code, "fixture-client", redirect, verifier); e == nil && sub == id {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("redemptions=%d", successes.Load())
	}
	t.Run("persistent-observation-session", func(t *testing.T) { testObservationSession(t, ctx, s, reopened, id, redirect, verifier, challenge) })
	t.Run("observation-purpose-approval", func(t *testing.T) { testObservationApproval(t, ctx, s, reopened, id, redirect, verifier, challenge) })
	t.Run("consent-evidence-creation", func(t *testing.T) { testConsentCreation(t, ctx, s, reopened, id, redirect, verifier, challenge) })
	t.Run("approval-retention", func(t *testing.T) { testApprovalRetention(t, ctx, s, reopened, id, redirect, verifier, challenge) })
	t.Run("observation-retention", func(t *testing.T) { testObservationRetention(t, ctx, s, reopened, id, redirect, verifier, challenge) })
	t.Run("signed-observation-session", func(t *testing.T) { testObservationTokenStore(t, ctx, s, id, redirect, verifier, challenge) })
	code, e = s.IssueCode(ctx, id, "fixture-client", redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.DisableAccount(ctx, id); e != nil {
		t.Fatal(e)
	}
	var unrevoked int
	if e = s.db.QueryRowContext(ctx, "SELECT count(*) FROM observation_sessions WHERE subject=$1 AND revoked_at IS NULL", id).Scan(&unrevoked); e != nil || unrevoked != 0 {
		t.Fatal("account disable did not revoke persisted observation sessions")
	}

	if _, e = s.Authenticate(ctx, "fixture.alice", []byte("only-synthetic-password")); e == nil {
		t.Fatal("disabled account")
	}
	if _, e = s.RedeemCode(ctx, code, "fixture-client", redirect, verifier); e == nil {
		t.Fatal("disabled subject code")
	}
	if _, e = s.IssueCode(ctx, id, "fixture-client", redirect, challenge); e == nil {
		t.Fatal("disabled subject issued code")
	}
}
