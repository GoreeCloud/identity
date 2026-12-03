package policy

import "testing"

func TestEvaluate(t *testing.T) {
	allow := Grant{"alice", "calendar", "read", "allow"}
	deny := Grant{"alice", "calendar", "read", "deny"}
	for _, tc := range []struct {
		name    string
		req     Request
		allowed bool
		reason  string
		invalid bool
	}{
		{"default", Request{"alice", "calendar", "read", true, nil}, false, "default_deny", false},
		{"allow", Request{"alice", "calendar", "read", true, []Grant{allow}}, true, "explicit_allow", false},
		{"deny overrides", Request{"alice", "calendar", "read", true, []Grant{allow, deny}}, false, "explicit_deny", false},
		{"deny first", Request{"alice", "calendar", "read", true, []Grant{deny, allow}}, false, "explicit_deny", false},
		{"disabled", Request{"alice", "calendar", "read", false, []Grant{allow}}, false, "inactive_subject", false},
		{"foreign subject", Request{"bob", "calendar", "read", true, []Grant{allow}}, false, "default_deny", false},
		{"foreign resource", Request{"alice", "contacts", "read", true, []Grant{allow}}, false, "default_deny", false},
		{"foreign action", Request{"alice", "calendar", "write", true, []Grant{allow}}, false, "default_deny", false},
		{"wildcard", Request{"alice", "calendar", "read", true, []Grant{{"alice", "*", "read", "allow"}}}, false, "invalid_policy", true},
		{"invalid effect", Request{"alice", "calendar", "read", true, []Grant{allow, {"alice", "calendar", "read", "maybe"}}}, false, "invalid_policy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Evaluate(tc.req)
			if got.Allowed != tc.allowed || got.Reason != tc.reason || (err != nil) != tc.invalid {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
}
