package policy

import (
	"strings"
	"testing"
	"time"
)

func containersFixture(t *testing.T) (ContainersTargetPolicy, ContainersRead, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	cfg := ContainersTargetPolicy{"https://identity.example.invalid", "containers-preview", "android-preview"}
	target, e := ContainersResource("laptop", ContainersNativeSession, "session-a")
	if e != nil {
		t.Fatal(e)
	}
	r := ContainersRead{Session: "opaque-login-session", Subject: "fixture-alice", Client: cfg.Client, Issuer: cfg.Issuer, Audience: cfg.Audience, Host: "laptop", Kind: ContainersNativeSession, Resource: "session-a", Request: "request-a", NotBefore: now.Add(-time.Minute), Expires: now.Add(time.Minute), Active: true, Grants: []Grant{{"fixture-alice", target, ContainersReadAction, "allow"}}}
	return cfg, r, now
}

func TestContainersReadExactPolicy(t *testing.T) {
	cfg, r, now := containersFixture(t)
	d, e := evaluateContainersReadAt(cfg, r, now)
	if e != nil || !d.Allowed {
		t.Fatal(d, e)
	}
	for _, change := range []func(*ContainersRead){
		func(r *ContainersRead) { r.Host = "vps" },
		func(r *ContainersRead) { r.Kind = ContainersHostInventory; r.Resource = "" },
		func(r *ContainersRead) { r.Resource = "session-b" },
		func(r *ContainersRead) { r.Subject = "fixture-bob" },
		func(r *ContainersRead) { r.Client = "browser-preview" },
		func(r *ContainersRead) { r.Issuer = "https://wrong.invalid" },
		func(r *ContainersRead) { r.Audience = "wrong" },
		func(r *ContainersRead) { r.Active = false },
		func(r *ContainersRead) { r.Revoked = true },
		func(r *ContainersRead) { r.Expires = now },
		func(r *ContainersRead) { r.NotBefore = now.Add(time.Second) },
		func(r *ContainersRead) { r.NotBefore = time.Time{} },
		func(r *ContainersRead) { r.Session = "" },
		func(r *ContainersRead) { r.Request = "../private" },
		func(r *ContainersRead) { r.Grants = nil },
		func(r *ContainersRead) {
			r.Grants = []Grant{{r.Subject, r.Grants[0].Resource, "containers.write", "allow"}}
		},
		func(r *ContainersRead) {
			r.Grants = append(append([]Grant(nil), r.Grants...), Grant{r.Subject, r.Grants[0].Resource, ContainersReadAction, "deny"})
		},
	} {
		bad := r
		change(&bad)
		if d, e := evaluateContainersReadAt(cfg, bad, now); e == nil || d.Allowed || d.Reason != "observation_denied" {
			t.Fatal("unexpected authorization")
		}
	}
	if d, e := evaluateContainersReadAt(ContainersTargetPolicy{}, r, now); e == nil || d.Allowed {
		t.Fatal("missing config accepted")
	}
}

func TestContainersResourceSeparation(t *testing.T) {
	values := map[string]bool{}
	for _, host := range []string{"laptop", "vps", strings.Repeat("a", 64)} {
		for _, resource := range []string{"", "session-a", "session-b", strings.Repeat("b", 64)} {
			kind := ContainersNativeSession
			if resource == "" {
				kind = ContainersHostInventory
			}
			id, e := ContainersResource(host, kind, resource)
			if e != nil || !valid(id) || values[id] {
				t.Fatal("resource key collision or invalid identifier")
			}
			values[id] = true
		}
	}
	for _, args := range [][3]string{{"*", ContainersHostInventory, ""}, {"laptop", ContainersHostInventory, "session-a"}, {"laptop", ContainersNativeSession, ""}, {"laptop", ContainersNativeSession, "../x"}, {"laptop", "write", "session-a"}} {
		if id, e := ContainersResource(args[0], args[1], args[2]); e == nil || id != "" {
			t.Fatal("invalid target accepted")
		}
	}
}
