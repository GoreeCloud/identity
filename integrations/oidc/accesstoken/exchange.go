// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	exchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType = "urn:ietf:params:oauth:token-type:access_token"
)

// forwardScope is a read scope. Only reads may be forwarded, because revoking a
// caller's token does not end one already exchanged from it.
var forwardScope = regexp.MustCompile(`^([a-z][a-z0-9]{1,31})\.[a-z][a-z0-9]{1,31}\.read$`)

type exchanger interface {
	exchange(ctx context.Context, token, audience, scope string) (string, error)
}

// Exchange swaps a caller's token for one that only an owning service accepts.
type Exchange struct {
	verifier               *Verifier
	scope, owner, forwards string
}

// Exchange prepares calls to the service that owns forwards, such as
// wardveil.status.read. A caller must hold a token for this service with scope.
func (v *Verifier) Exchange(scope, forwards string) (*Exchange, error) {
	match := forwardScope.FindStringSubmatch(forwards)
	if v == nil || v.swap == nil || !validScope(scope) || match == nil || match[1]+"-api" == v.audience {
		return nil, ErrConfiguration
	}
	return &Exchange{v, scope, match[1] + "-api", forwards}, nil
}

// Token returns a token for one call to the owner, made from a caller's
// original. Do not store, log or share it. Check the original with VerifyOnline
// again before disclosing the owner's answer.
func (e *Exchange) Token(ctx context.Context, original string) (string, error) {
	caller, err := e.verifier.Verify(ctx, original, e.scope)
	if err != nil {
		return "", err
	}
	done, ok := e.verifier.limit.admit(caller.Subject, e.verifier.now())
	if !ok {
		return "", &Denied{Unavailable, "busy"}
	}
	swapped, err := e.verifier.swap.exchange(ctx, original, e.owner, e.forwards)
	done()
	if err != nil {
		return "", &Denied{Unavailable, "exchange"}
	}
	// Check the answer as the owner will, so that a wrong token is never sent.
	owner := *e.verifier
	owner.audience, owner.callers = e.owner, map[string]CallerType{e.verifier.audience: caller.CallerType}
	got, err := owner.Verify(ctx, swapped, e.forwards)
	if err != nil || got.Subject != caller.Subject || len(got.Scopes) != 1 || got.ExpiresAt.After(caller.ExpiresAt) {
		return "", &Denied{Unavailable, "exchange_mismatch"}
	}
	return swapped, nil
}

func (r *remote) exchange(ctx context.Context, token, audience, scope string) (string, error) {
	var out struct {
		Token   string `json:"access_token"`
		Kind    string `json:"issued_token_type"`
		Type    string `json:"token_type"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
	}
	err := r.post(ctx, r.tokenURL, url.Values{
		"grant_type": {exchangeGrant}, "subject_token": {token}, "subject_token_type": {accessTokenType},
		"requested_token_type": {accessTokenType}, "audience": {audience}, "scope": {scope}}, &out)
	if err != nil || out.Kind != accessTokenType || !strings.EqualFold(out.Type, "Bearer") || out.Refresh != "" || out.ID != "" {
		return "", errRemote
	}
	return out.Token, nil
}

// post sends a form with this service's own credential.
func (r *remote) post(ctx context.Context, endpoint string, form url.Values, out any) error {
	if r.signer != nil {
		// RFC 7523. The issuer name is the audience, so another Space refuses it.
		assertion, err := r.signer.assertion(r.id, r.issuer, r.now())
		if err != nil {
			return errRemote
		}
		form.Set("client_id", r.id)
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", assertion)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errRemote
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.signer == nil {
		// RFC 6749 section 2.3.1 form-encodes both parts first.
		request.SetBasicAuth(url.QueryEscape(r.id), url.QueryEscape(r.secret))
	}
	return r.do(request, out)
}
