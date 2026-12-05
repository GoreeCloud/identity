package store

import (
	"context"
	"crypto/rsa"

	"github.com/GoreeCloud/identity/internal/policy"
)

// Private development profile, not an authentication endpoint.
type catalogVerifier struct {
	base *observationVerifier
}

func newCatalogVerifier(issuer, kid string, key *rsa.PublicKey) (*catalogVerifier, error) {
	cfg := policy.ContainersTargetPolicy{Issuer: issuer, Audience: policy.CatalogAudience, Client: policy.CatalogClient}
	v, err := newObservationVerifier(cfg, kid, key)
	if err != nil {
		return nil, ErrDenied
	}
	return &catalogVerifier{base: v}, nil
}

func (v *catalogVerifier) verify(ctx context.Context, token string) (verifiedObservationContext, error) {
	if v == nil || v.base == nil || v.base.cfg.Audience != policy.CatalogAudience || v.base.cfg.Client != policy.CatalogClient {
		return verifiedObservationContext{}, ErrDenied
	}
	p, _, err := v.base.verifyScope(ctx, token, policy.CatalogReadAction)
	return p, err
}

// Each decision verifies a signature and reloads current durable state.
// No issuer, public route, enrollment or release fencing.
func (s *Store) checkCatalogToken(ctx context.Context, v *catalogVerifier, token, host, request string) (policy.Decision, error) {
	p, err := v.verify(ctx, token)
	if err != nil {
		return policy.Decision{Allowed: false, Reason: "observation_denied"}, ErrDenied
	}
	return s.checkObservationSession(ctx, v.base.cfg, p, observationTarget{Host: host, Kind: policy.CatalogKind, Resource: policy.CatalogTarget, Request: request}, true)
}
