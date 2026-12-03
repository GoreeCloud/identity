package store

import (
	"context"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/protocol"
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
		t.Skip("isolated PostgreSQL fixture not configured")
	}
	// This test is deliberately restricted to a disposable database name.
	if !strings.Contains(dsn, "/identity_test?") {
		t.Fatal("expected disposable identity_test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, e := Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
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
	code, e = s.IssueCode(ctx, id, "fixture-client", redirect, challenge)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.DisableAccount(ctx, id); e != nil {
		t.Fatal(e)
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
