package store

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// Private development verifier. The key and policy are supplied by trusted
// server configuration. No token-selected key, network discovery, key
// issuance, bearer endpoint, or alternate authentication provider.
type observationVerifier struct {
	cfg policy.ContainersTargetPolicy
	kid string
	key *rsa.PublicKey
}

func newObservationVerifier(cfg policy.ContainersTargetPolicy, kid string, key *rsa.PublicKey) (*observationVerifier, error) {
	if !validObservationConfig(cfg) || !idPattern.MatchString(kid) || key == nil || key.N == nil || key.N.Sign() <= 0 ||
		key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E != 65537 {
		return nil, ErrDenied
	}
	return &observationVerifier{cfg, kid, &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}}, nil
}

// The existing JOSE implementation performs actual cryptographic verification.
func (v *observationVerifier) VerifySignature(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	if v == nil || v.key == nil || ctx == nil || ctx.Err() != nil || jws == nil || len(jws.Signatures) != 1 {
		return nil, ErrDenied
	}
	kid, alg := oidc.GetKeyIDAndAlg(jws)
	if kid != v.kid || alg != string(jose.RS256) {
		return nil, ErrDenied
	}
	return jws.Verify(v.key)
}

// Strict top-level schema: refuse aliases, unknown keys, duplicates, nulls,
// trailing data and missing fields before the library parses signed claims.
// No unsigned claim is used for authorization or for selecting a key.
func exactObject(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return nil, ErrDenied
	}
	allowed := make(map[string]bool, len(keys))
	for _, k := range keys {
		allowed[k] = true
	}
	out := make(map[string]json.RawMessage, len(keys))
	for d.More() {
		t, e := d.Token()
		k, ok := t.(string)
		if e != nil || !ok || !allowed[k] || out[k] != nil {
			return nil, ErrDenied
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, ErrDenied
		}
		out[k] = value
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || len(out) != len(keys) {
		return nil, ErrDenied
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, ErrDenied
	}
	return out, nil
}

type observationClaims struct {
	oidc.TokenClaims
	SessionID string `json:"sid"`
	Scope     string `json:"scope"`
}

func (v *observationVerifier) verify(ctx context.Context, token string) (verifiedObservationContext, error) {
	principal, _, err := v.verifyWithIssueTime(ctx, token)
	return principal, err
}

func (v *observationVerifier) verifyWithIssueTime(ctx context.Context, token string) (verifiedObservationContext, time.Time, error) {
	return v.verifyScope(ctx, token, policy.ContainersReadAction)
}

// The expected scope is supplied only by fixed private entrypoints, not token claims.
func (v *observationVerifier) verifyScope(ctx context.Context, token, expectedScope string) (verifiedObservationContext, time.Time, error) {
	fail := func() (verifiedObservationContext, time.Time, error) {
		return verifiedObservationContext{}, time.Time{}, ErrDenied
	}
	if v == nil || v.key == nil || ctx == nil || ctx.Err() != nil || len(token) == 0 || len(token) > 8192 {
		return fail()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fail()
	}
	for _, p := range parts {
		if p == "" || strings.ContainsAny(p, "=\r\n \t") {
			return fail()
		}
	}
	header, e := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if e != nil || len(header) > 512 {
		return fail()
	}
	h, e := exactObject(header, "alg", "kid", "typ")
	if e != nil {
		return fail()
	}
	var alg, kid, typ string
	if json.Unmarshal(h["alg"], &alg) != nil || json.Unmarshal(h["kid"], &kid) != nil || json.Unmarshal(h["typ"], &typ) != nil ||
		alg != "RS256" || kid != v.kid || typ != "at+jwt" {
		return fail()
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if e != nil || len(raw) > 4096 {
		return fail()
	}
	fields, e := exactObject(raw, "iss", "sub", "aud", "client_id", "iat", "nbf", "exp", "jti", "sid", "scope")
	if e != nil {
		return fail()
	}
	for _, key := range []string{"iat", "nbf", "exp"} {
		var n int64
		if json.Unmarshal(fields[key], &n) != nil || n <= 0 || n > 253402300799 {
			return fail()
		}
	}
	// Reuse the pinned OIDC library's parse and signature validation primitives.
	// Its access-token helper does not enforce our exact audience/scope/session.
	var c observationClaims
	payload, e := oidc.ParseToken(token, &c)
	if e != nil {
		return fail()
	}
	if e = oidc.CheckSignature(ctx, token, payload, &c, []string{"RS256"}, v); e != nil || ctx.Err() != nil {
		return fail()
	}
	now := time.Now()
	iat, nbf, exp := c.GetIssuedAt(), c.NotBefore.AsTime(), c.GetExpiration()
	if c.Issuer != v.cfg.Issuer || len(c.Audience) != 1 || c.Audience[0] != v.cfg.Audience ||
		c.ClientID != v.cfg.Client || c.Scope != expectedScope ||
		!observationUUID.MatchString(c.Subject) || !observationUUID.MatchString(c.SessionID) || !observationUUID.MatchString(c.JWTID) ||
		iat.IsZero() || nbf.IsZero() || exp.IsZero() || iat.After(now) || nbf.After(now) || nbf.Before(iat) ||
		!exp.After(now) || !exp.After(nbf) || exp.Sub(iat) > 5*time.Minute {
		return fail()
	}
	return verifiedObservationContext{Session: c.SessionID, Subject: c.Subject, Issuer: c.Issuer, Audience: c.Audience[0], Client: c.ClientID, NotBefore: nbf, Expires: exp}, iat, nil
}

// Reverify the signed token and reload current persistent authorization on
// every decision. Not an HTTP handler, token issuer or revocation fence.
func (s *Store) checkObservationToken(ctx context.Context, v *observationVerifier, token string, t observationTarget) (policy.Decision, error) {
	principal, e := v.verify(ctx, token)
	if e != nil {
		return policy.Decision{Allowed: false, Reason: "observation_denied"}, ErrDenied
	}
	return s.checkContainersSession(ctx, v.cfg, principal, t)
}
