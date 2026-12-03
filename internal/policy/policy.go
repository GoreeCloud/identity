// Package policy implements a deliberately small, deny-by-default authorization core.
// The caller must supply verified subjects and trusted policy records; this package
// does not authenticate identities and must not be exposed as an authorization API.
package policy

import (
	"errors"
	"regexp"
)

var identifier = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$")

type Grant struct {
	Subject  string `json:"subject"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Effect   string `json:"effect"`
}

type Request struct {
	Subject  string  `json:"subject"`
	Resource string  `json:"resource"`
	Action   string  `json:"action"`
	Active   bool    `json:"active"`
	Grants   []Grant `json:"grants"`
}

type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func valid(s string) bool { return identifier.MatchString(s) }

func Evaluate(r Request) (Decision, error) {
	denied := Decision{false, "invalid_policy"}
	if !valid(r.Subject) || !valid(r.Resource) || !valid(r.Action) || len(r.Grants) > 10000 {
		return denied, errors.New("invalid request")
	}
	for _, g := range r.Grants {
		if !valid(g.Subject) || !valid(g.Resource) || !valid(g.Action) || (g.Effect != "allow" && g.Effect != "deny") {
			return denied, errors.New("invalid grant")
		}
	}
	if !r.Active {
		return Decision{false, "inactive_subject"}, nil
	}
	allowed := false
	for _, g := range r.Grants {
		if g.Subject == r.Subject && g.Resource == r.Resource && g.Action == r.Action {
			if g.Effect == "deny" {
				return Decision{false, "explicit_deny"}, nil
			}
			allowed = true
		}
	}
	if allowed {
		return Decision{true, "explicit_allow"}, nil
	}
	return Decision{false, "default_deny"}, nil
}
