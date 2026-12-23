// SPDX-License-Identifier: Apache-2.0

// Package accesstoken checks GoreeCloud Identity access tokens in a service.
//
// It applies the service access-token profile in docs/SERVICE-ACCESS-TOKENS.md.
// go-jose performs all signature work. A verified token says who is calling and
// what they asked for. The service must still decide whether to allow it.
// Development only: no real issuer or caller uses it.
package accesstoken

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Limits fixed by the profile.
const (
	MaxLifetime    = 300 * time.Second
	ClockTolerance = 5 * time.Second
	MaxTokenBytes  = 8192
	MaxKeyCache    = 300 * time.Second
	MaxKeyCooldown = 30 * time.Second
	tokenType      = "at+jwt"
)

var algorithms = []jose.SignatureAlgorithm{jose.RS256}

// CallerType is assigned by this service's own registry, never by a token.
type CallerType string

const (
	Person  CallerType = "person"
	Service CallerType = "service"
	// Intermediary is a service that calls for someone else with an exchanged
	// token. It is used only in the registry. The Principal names the caller as
	// a Person or Service and sets Intermediary.
	Intermediary CallerType = "intermediary"
)

// Refusal codes, with the HTTP status each one maps to.
const (
	InvalidToken      = "invalid_token"           // 401
	InsufficientScope = "insufficient_scope"      // 403
	Unavailable       = "temporarily_unavailable" // 503
)

// Denied is the only error returned for a refused token. Reason is a fixed
// word for the service's own log. It never contains token data.
type Denied struct{ Code, Reason string }

func (d *Denied) Error() string { return d.Code }

// Status returns the HTTP status for the refusal.
func (d *Denied) Status() int {
	switch d.Code {
	case InvalidToken:
		return 401
	case InsufficientScope:
		return 403
	}
	return 503
}

func refuse(reason string) error { return &Denied{InvalidToken, reason} }

// ErrConfiguration reports a host mistake, not a property of a token.
var ErrConfiguration = errors.New("invalid identity verifier configuration")

// Principal is a verified caller. Issuer and Subject together identify it.
type Principal struct {
	Issuer     string
	Subject    string
	ClientID   string
	CallerType CallerType
	// Intermediary is true when ClientID calls for Subject, and is not the app
	// that Subject started from.
	Intermediary bool
	Scopes       []string
	TokenID      string
	ExpiresAt    time.Time
	// SignedInAt is when the person last signed in. Renewing a token does not
	// change it. It is zero for a service, so check CallerType first.
	SignedInAt time.Time
}

type keySource interface {
	key(ctx context.Context, id string) (*jose.JSONWebKey, error)
}

type introspector interface {
	introspect(ctx context.Context, token string) (introspection, error)
}

type introspection struct {
	Active   bool   `json:"active"`
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	ClientID string `json:"client_id"`
	TokenID  string `json:"jti"`
	Scope    string `json:"scope"`
}

// Verifier trusts exactly one issuer and answers for exactly one audience.
type Verifier struct {
	issuer, audience string
	callers          map[string]CallerType
	keys             keySource
	online           introspector
	swap             exchanger // Nil when the issuer names no token endpoint.
	now              func() time.Time
	limit            *limiter
}

type tokenClaims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Azp      string `json:"azp"`
	Scope    string `json:"scope"`
	AuthTime *int64 `json:"auth_time"`
}

func validScope(scope string) bool {
	return scope != "" && !strings.ContainsAny(scope, " \t\r\n")
}

// Verify checks a token without asking Identity whether it was revoked. A
// revoked token can still pass until it expires. Use it only for low-impact
// reads, and VerifyOnline for everything else.
func (v *Verifier) Verify(ctx context.Context, token, scope string) (Principal, error) {
	if v == nil || v.keys == nil || !validScope(scope) {
		return Principal{}, ErrConfiguration
	}
	if token == "" || len(token) > MaxTokenBytes {
		return Principal{}, refuse("size")
	}
	parsed, err := jwt.ParseSigned(token, algorithms)
	if err != nil || len(parsed.Headers) != 1 {
		return Principal{}, refuse("format")
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != tokenType {
		return Principal{}, refuse("type")
	}
	if header.KeyID == "" {
		return Principal{}, refuse("key")
	}
	// Read the issuer before fetching keys, so a foreign token cannot cause a
	// request. Nothing here is trusted until the signature is checked below.
	var early jwt.Claims
	if parsed.UnsafeClaimsWithoutVerification(&early) != nil {
		return Principal{}, refuse("format")
	}
	if early.Issuer != v.issuer {
		return Principal{}, refuse("issuer")
	}
	key, err := v.keys.key(ctx, header.KeyID)
	if err != nil {
		return Principal{}, &Denied{Unavailable, "keys"}
	}
	if key == nil {
		return Principal{}, refuse("key")
	}
	var claims tokenClaims
	var present map[string]any
	if parsed.Claims(key.Key, &claims, &present) != nil {
		return Principal{}, refuse("signature")
	}
	return v.check(claims, present, scope)
}

func (v *Verifier) check(claims tokenClaims, present map[string]any, scope string) (Principal, error) {
	if claims.Issuer != v.issuer {
		return Principal{}, refuse("issuer")
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != v.audience {
		return Principal{}, refuse("audience")
	}
	if claims.IssuedAt == nil || claims.Expiry == nil {
		return Principal{}, refuse("time")
	}
	now, issued, expires := v.now(), claims.IssuedAt.Time(), claims.Expiry.Time()
	if issued.After(now.Add(ClockTolerance)) || claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(ClockTolerance)) {
		return Principal{}, refuse("not_yet_valid")
	}
	if !now.Before(expires.Add(ClockTolerance)) || now.Sub(issued) > MaxLifetime+ClockTolerance {
		return Principal{}, refuse("expired")
	}
	if expires.Sub(issued) > MaxLifetime {
		return Principal{}, refuse("lifetime")
	}
	if claims.Subject == "" || claims.ID == "" || claims.Scope == "" {
		return Principal{}, refuse("claims")
	}
	// These tokens need checks that the profile does not define yet.
	for _, name := range []string{"cnf", "act", "may_act"} {
		if _, found := present[name]; found {
			return Principal{}, refuse("unsupported")
		}
	}
	if claims.ClientID == "" || claims.ClientID != claims.Azp {
		return Principal{}, refuse("client_mismatch")
	}
	registered, listed := v.callers[claims.ClientID]
	if !listed {
		return Principal{}, refuse("unregistered_client")
	}
	// Only a person's sign-in has an authentication time.
	caller, signedIn := Service, time.Time{}
	if claims.AuthTime != nil {
		caller, signedIn = Person, time.Unix(*claims.AuthTime, 0)
	}
	if registered != Intermediary && registered != caller {
		return Principal{}, refuse("caller_type")
	}
	scopes := strings.Split(claims.Scope, " ")
	if !slices.Contains(scopes, scope) {
		return Principal{}, &Denied{InsufficientScope, "scope"}
	}
	return Principal{v.issuer, claims.Subject, claims.ClientID, caller, registered == Intermediary, scopes, claims.ID, expires, signedIn}, nil
}

// VerifyOnline also asks Identity whether the token is still live. Any failure
// to get a clear answer is a refusal, and so is too many requests from one
// caller. Required for writes, administration, and
// personal or family data.
func (v *Verifier) VerifyOnline(ctx context.Context, token, scope string) (Principal, error) {
	if v == nil || v.online == nil {
		return Principal{}, ErrConfiguration
	}
	principal, err := v.Verify(ctx, token, scope)
	if err != nil {
		return Principal{}, err
	}
	done, ok := v.limit.admit(principal.Subject, v.now())
	if !ok {
		return Principal{}, &Denied{Unavailable, "busy"}
	}
	live, err := v.online.introspect(ctx, token)
	done()
	if err != nil {
		return Principal{}, &Denied{Unavailable, "introspection"}
	}
	if !live.Active {
		return Principal{}, refuse("inactive")
	}
	if live.Issuer != v.issuer || live.Subject != principal.Subject || live.ClientID != principal.ClientID || live.TokenID != principal.TokenID {
		return Principal{}, refuse("introspection_mismatch")
	}
	if !slices.Contains(strings.Split(live.Scope, " "), scope) {
		return Principal{}, &Denied{InsufficientScope, "scope"}
	}
	return principal, nil
}
