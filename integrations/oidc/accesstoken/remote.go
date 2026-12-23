// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	requestTimeout = 5 * time.Second
	failureBackoff = time.Second
	maxResponse    = 64 * 1024
	minRSABits     = 2048
)

var errRemote = errors.New("identity request failed")

// Config is supplied by the trusted host. Never derive any of it from a token.
type Config struct {
	Issuer   string                // Exact issuer of one Identity Space.
	Audience string                // This service's client ID, such as mesh-api.
	Secret   string                // This service's shared secret. Leave empty when Key is set.
	Key      *ClientKey            // This service's own key. Preferred over Secret.
	Callers  map[string]CallerType // Every client allowed to call, and its type.
	RootCAs  *x509.CertPool        // Nil uses the system roots.

	// Zero uses the profile limit. A larger value is refused.
	KeyCache, KeyCooldown time.Duration
}

type remote struct {
	client                *http.Client
	keysURL, checkURL     string
	tokenURL              string
	issuer, id, secret    string
	signer                *ClientKey
	keyCache, keyCooldown time.Duration
	now                   func() time.Time

	// gate guards the fields below. A channel lets waiters honor cancellation.
	gate            chan struct{}
	current         map[string]*jose.JSONWebKey
	fetched, failed time.Time
}

// Connect reads the issuer's own metadata and returns a verifier for it.
func Connect(ctx context.Context, c Config) (*Verifier, error) {
	if c.KeyCache == 0 {
		c.KeyCache = MaxKeyCache
	}
	if c.KeyCooldown == 0 {
		c.KeyCooldown = MaxKeyCooldown
	}
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" ||
		strings.HasSuffix(c.Issuer, "/") || c.Audience == "" || (c.Secret == "") == (c.Key == nil) || len(c.Callers) == 0 ||
		c.KeyCache < 0 || c.KeyCache > MaxKeyCache || c.KeyCooldown < 0 || c.KeyCooldown > MaxKeyCooldown {
		return nil, ErrConfiguration
	}
	for id, caller := range c.Callers {
		if id == "" || caller != Person && caller != Service && caller != Intermediary {
			return nil, ErrConfiguration
		}
	}
	r := &remote{
		issuer: c.Issuer, id: c.Audience, secret: c.Secret, signer: c.Key, keyCache: c.KeyCache, keyCooldown: c.KeyCooldown, now: time.Now, gate: make(chan struct{}, 1),
		client: &http.Client{
			Timeout:       requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			// No proxy: this connection carries tokens and a credential.
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: requestTimeout, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute,
			},
		},
	}
	var metadata struct {
		Issuer        string `json:"issuer"`
		Keys          string `json:"jwks_uri"`
		Introspection string `json:"introspection_endpoint"`
		Token         string `json:"token_endpoint"`
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, ErrConfiguration
	}
	if err := r.do(request, &metadata); err != nil {
		return nil, err
	}
	endpoints := []string{metadata.Keys, metadata.Introspection}
	if metadata.Token != "" {
		endpoints = append(endpoints, metadata.Token)
	}
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil || metadata.Issuer != c.Issuer || u.Scheme != "https" || u.Host != issuer.Host || u.User != nil ||
			!strings.HasPrefix(u.Path, issuer.Path+"/") || strings.Contains(u.Path, "..") {
			return nil, ErrConfiguration
		}
	}
	r.keysURL, r.checkURL, r.tokenURL = metadata.Keys, metadata.Introspection, metadata.Token
	v := &Verifier{issuer: c.Issuer, audience: c.Audience, callers: maps.Clone(c.Callers), keys: r, online: r, now: time.Now, limit: newLimiter()}
	if r.tokenURL != "" {
		v.swap = r
	}
	return v, nil
}

// do accepts only a complete, bounded JSON answer with status 200. It never
// follows a redirect and never returns response or credential text.
func (r *remote) do(request *http.Request, out any) error {
	request.Header.Set("Accept", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return errRemote
	}
	defer response.Body.Close()
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || response.StatusCode != http.StatusOK || kind != "application/json" && kind != "application/jwk-set+json" {
		return errRemote
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse || json.Unmarshal(body, out) != nil {
		return errRemote
	}
	return nil
}

func (r *remote) introspect(ctx context.Context, token string) (introspection, error) {
	var out introspection
	if err := r.post(ctx, r.checkURL, url.Values{"token": {token}, "token_type_hint": {"access_token"}}, &out); err != nil {
		return introspection{}, err
	}
	return out, nil
}

// key returns nil without an error when the issuer does not publish the key.
// Expired keys are never used, even if the issuer cannot be reached.
func (r *remote) key(ctx context.Context, id string) (*jose.JSONWebKey, error) {
	select {
	case r.gate <- struct{}{}:
		defer func() { <-r.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	now := r.now()
	fresh := r.current != nil && now.Sub(r.fetched) < r.keyCache
	if fresh {
		if key := r.current[id]; key != nil {
			return key, nil
		}
		if now.Sub(r.fetched) < r.keyCooldown {
			return nil, nil
		}
	}
	// Do not let a stream of bad tokens turn an outage into a request flood.
	if now.Sub(r.failed) < failureBackoff {
		return nil, errRemote
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.keysURL, nil)
	if err != nil {
		return nil, errRemote
	}
	var set jose.JSONWebKeySet
	if err := r.do(request, &set); err != nil {
		// One caller giving up says nothing about the issuer.
		if ctx.Err() == nil {
			r.failed = now
		}
		return nil, err
	}
	r.current, r.fetched = signingKeys(set), now
	return r.current[id], nil
}

// signingKeys keeps usable RS256 keys. An ambiguous key ID selects nothing.
func signingKeys(set jose.JSONWebKeySet) map[string]*jose.JSONWebKey {
	keys, seen := map[string]*jose.JSONWebKey{}, map[string]bool{}
	for i := range set.Keys {
		key := &set.Keys[i]
		if key.KeyID == "" {
			continue
		}
		if seen[key.KeyID] {
			delete(keys, key.KeyID)
			continue
		}
		seen[key.KeyID] = true
		public, ok := key.Key.(*rsa.PublicKey)
		if ok && key.Valid() && key.Use == "sig" && (key.Algorithm == "" || key.Algorithm == string(jose.RS256)) && public.N.BitLen() >= minRSABits {
			keys[key.KeyID] = key
		}
	}
	return keys
}
