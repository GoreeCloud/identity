// Package protocol adopts the upstream OIDC library's S256 PKCE primitive.
// Provider endpoints and OpenID certification are not implemented.
package protocol

import (
	"errors"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"regexp"
)

var verifierRE = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")
var challengeRE = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")

func ValidChallenge(s string) bool { return challengeRE.MatchString(s) }
func Challenge(verifier string) (string, error) {
	if !verifierRE.MatchString(verifier) {
		return "", errors.New("invalid PKCE verifier")
	}
	return oidc.NewSHACodeChallenge(verifier), nil
}
func Verify(challenge, verifier string) bool {
	if !ValidChallenge(challenge) || !verifierRE.MatchString(verifier) {
		return false
	}
	return oidc.VerifyCodeChallenge(&oidc.CodeChallenge{Challenge: challenge, Method: oidc.CodeChallengeMethodS256}, verifier)
}
