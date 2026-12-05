package store

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/internal/policy"
)

// A private immutable verification snapshot for one configured issuer,
// audience and client. It contains public keys only. Rotation is deliberately
// not a key-generation, private-key custody, publishing or issuance system.
// The caller must load an independently approved current snapshot on every
// request; replaying a retired configuration is not safe.
type observationKeyWindow struct {
	ID                                 string
	Public                             *rsa.PublicKey
	IssueFrom, IssueUntil, VerifyUntil time.Time
}

type observationRotationKey struct {
	verifier            *observationVerifier
	from, until, retire time.Time
}

type observationRotation struct {
	cfg  policy.ContainersTargetPolicy
	keys map[string]observationRotationKey
}

func newObservationRotation(cfg policy.ContainersTargetPolicy, windows []observationKeyWindow) (*observationRotation, error) {
	if !validObservationConfig(cfg) || len(windows) < 1 || len(windows) > 2 {
		return nil, ErrDenied
	}
	keys := make(map[string]observationRotationKey, len(windows))
	for _, w := range windows {
		if w.IssueFrom.IsZero() || w.IssueUntil.IsZero() || w.VerifyUntil.IsZero() ||
			w.IssueFrom.Nanosecond() != 0 || w.IssueUntil.Nanosecond() != 0 || w.VerifyUntil.Nanosecond() != 0 ||
			!w.IssueUntil.After(w.IssueFrom) || w.VerifyUntil.Before(w.IssueUntil) ||
			w.VerifyUntil.Sub(w.IssueUntil) > 5*time.Minute {
			return nil, ErrDenied
		}
		if _, ok := keys[w.ID]; ok {
			return nil, ErrDenied
		}
		v, e := newObservationVerifier(cfg, w.ID, w.Public)
		if e != nil {
			return nil, ErrDenied
		}
		for _, k := range keys {
			if k.verifier.key.N.Cmp(v.key.N) == 0 {
				return nil, ErrDenied
			}
		}
		keys[w.ID] = observationRotationKey{v, w.IssueFrom, w.IssueUntil, w.VerifyUntil}
	}
	return &observationRotation{cfg, keys}, nil
}

// Only bounded, configured key IDs select a local public key. Unverified
// headers cannot expand trust or select a network/file source. The signed
// issue time and expiry must fit the chosen key's authorized window.
// Exact retirement is enforced even if a token's own expiry is later.
func (r *observationRotation) verify(ctx context.Context, token string) (verifiedObservationContext, error) {
	fail := func() (verifiedObservationContext, error) { return verifiedObservationContext{}, ErrDenied }
	if r == nil || ctx == nil || ctx.Err() != nil || len(token) == 0 || len(token) > 8192 {
		return fail()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fail()
	}
	h, e := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if e != nil || len(h) > 512 {
		return fail()
	}
	fields, e := exactObject(h, "alg", "kid", "typ")
	if e != nil {
		return fail()
	}
	var kid string
	if json.Unmarshal(fields["kid"], &kid) != nil {
		return fail()
	}
	k, ok := r.keys[kid]
	if !ok || !time.Now().Before(k.retire) {
		return fail()
	}
	p, iat, e := k.verifier.verifyWithIssueTime(ctx, token)
	if e != nil || ctx.Err() != nil || iat.Before(k.from) || !iat.Before(k.until) ||
		p.Expires.After(k.retire) || !time.Now().Before(k.retire) {
		return fail()
	}
	return p, nil
}

// Reuses the existing exact current session/grant authorization; still
// not a live gateway. No cached allow or fallback to an unknown key.
func (s *Store) checkRotatingObservationToken(ctx context.Context, r *observationRotation, token string, t observationTarget) (policy.Decision, error) {
	p, e := r.verify(ctx, token)
	if e != nil {
		return policy.Decision{Allowed: false, Reason: "observation_denied"}, ErrDenied
	}
	return s.checkContainersSession(ctx, r.cfg, p, t)
}
