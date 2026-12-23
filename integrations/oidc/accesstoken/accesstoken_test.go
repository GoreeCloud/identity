// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	scope  = "mesh.status.read"
	secret = "synthetic secret/with+reserved"
)

var signingKey, strangerKey = newKey(), newKey()

func newKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

type claims map[string]any

// issuer is a disposable HTTPS Identity stand-in with synthetic keys.
type issuer struct {
	*httptest.Server
	mu       sync.Mutex
	keys     []jose.JSONWebKey
	live     claims
	override map[string]http.HandlerFunc
	keyReads atomic.Int64
	checks   atomic.Int64
}

func public(id string, key *rsa.PrivateKey) jose.JSONWebKey {
	return jose.JSONWebKey{Key: &key.PublicKey, KeyID: id, Algorithm: "RS256", Use: "sig"}
}

func (i *issuer) set(change func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	change()
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	i := &issuer{keys: []jose.JSONWebKey{public("current", signingKey)}, override: map[string]http.HandlerFunc{}}
	i.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		defer i.mu.Unlock()
		name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		switch name {
		case "certs":
			i.keyReads.Add(1)
		case "introspect":
			i.checks.Add(1)
		}
		if h := i.override[name]; h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		var out any
		switch name {
		case "openid-configuration":
			out = claims{"issuer": i.name(), "jwks_uri": i.name() + "/certs", "introspection_endpoint": i.name() + "/introspect"}
		case "certs":
			out = jose.JSONWebKeySet{Keys: i.keys}
		case "introspect":
			id, password, _ := r.BasicAuth()
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || id != "mesh-api" || password != "synthetic+secret%2Fwith%2Breserved" || r.PostFormValue("token") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			out = i.live
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(i.Close)
	return i
}

func (i *issuer) name() string { return i.URL + "/realms/personal" }

func (i *issuer) config() Config {
	roots := x509.NewCertPool()
	roots.AddCert(i.Certificate())
	return Config{Issuer: i.name(), Audience: "mesh-api", Secret: secret, RootCAs: roots,
		Callers: map[string]CallerType{"mesh-desktop": Person, "relay-worker": Service}}
}

func (i *issuer) connect(t *testing.T) *Verifier {
	t.Helper()
	v, err := Connect(t.Context(), i.config())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (i *issuer) person() claims {
	now := time.Now().Unix()
	return claims{"iss": i.name(), "aud": "mesh-api", "sub": "subject-1", "client_id": "mesh-desktop", "azp": "mesh-desktop",
		"scope": "openid " + scope, "jti": "token-1", "iat": now, "exp": now + 300, "auth_time": now - 60}
}

func (i *issuer) service() claims {
	return with(i.person(), claims{"sub": "subject-2", "client_id": "relay-worker", "azp": "relay-worker", "auth_time": nil})
}

// with copies c. A nil value removes the claim.
func with(c, changes claims) claims {
	c = maps.Clone(c)
	for name, value := range changes {
		if value == nil {
			delete(c, name)
		} else {
			c[name] = value
		}
	}
	return c
}

func sign(t *testing.T, payload any, header map[jose.HeaderKey]any, key *rsa.PrivateKey) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithHeader("kid", "current").WithType(tokenType)
	for name, value := range header {
		if value == nil {
			delete(options.ExtraHeaders, name)
		} else {
			options.WithHeader(name, value)
		}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	body, ok := payload.([]byte)
	if !ok {
		if body, err = json.Marshal(payload); err != nil {
			t.Fatal(err)
		}
	}
	object, err := signer.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	token, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func denied(t *testing.T, err error, code, reason string) {
	t.Helper()
	var d *Denied
	if !errors.As(err, &d) || d.Code != code || d.Reason != reason {
		t.Fatalf("got %#v, want %s/%s", err, code, reason)
	}
	want := map[string]int{InvalidToken: 401, InsufficientScope: 403, Unavailable: 503}[code]
	if d.Status() != want || err.Error() != code {
		t.Fatalf("status %d, text %q", d.Status(), err)
	}
}

func TestAcceptsPersonAndService(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	person := i.person() // Built once, so that a clock tick cannot change it.
	p, err := v.Verify(t.Context(), sign(t, person, nil, signingKey), scope)
	if err != nil || p.Issuer != i.name() || p.Subject != "subject-1" || p.ClientID != "mesh-desktop" || p.CallerType != Person ||
		p.TokenID != "token-1" || strings.Join(p.Scopes, " ") != "openid "+scope || p.ExpiresAt.Unix() != person["exp"] ||
		p.SignedInAt.Unix() != person["auth_time"] {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = v.Verify(t.Context(), sign(t, i.service(), nil, signingKey), scope)
	if err != nil || p.CallerType != Service || !p.SignedInAt.IsZero() {
		t.Fatalf("%+v %v", p, err)
	}
	if p.Intermediary {
		t.Fatal("a direct caller was called an intermediary")
	}
	if _, err = v.Verify(t.Context(), sign(t, with(i.person(), claims{"aud": []string{"mesh-api"}}), nil, signingKey), scope); err != nil {
		t.Fatal(err)
	}
}

// An owning service lists the intermediary and learns the real caller.
func TestIntermediaryKeepsTheCaller(t *testing.T) {
	i := newIssuer(t)
	owner := func(callers map[string]CallerType) *Verifier {
		c := i.config()
		c.Audience, c.Callers = "wardveil-api", callers
		v, err := Connect(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	listed := owner(map[string]CallerType{"mesh-api": Intermediary, "mesh-desktop": Person})
	for want, c := range map[CallerType]claims{Person: i.person(), Service: i.service()} {
		p, err := listed.Verify(t.Context(), sign(t, swapped(c), nil, signingKey), ownerScope)
		if err != nil || !p.Intermediary || p.CallerType != want || p.Subject != c["sub"] || p.ClientID != "mesh-api" {
			t.Fatalf("%+v %v", p, err)
		}
		_, err = listed.Verify(t.Context(), sign(t, c, nil, signingKey), scope)
		denied(t, err, InvalidToken, "audience") // The original is for Mesh only.
		_, err = owner(map[string]CallerType{"mesh-desktop": Person}).Verify(t.Context(), sign(t, swapped(c), nil, signingKey), ownerScope)
		denied(t, err, InvalidToken, "unregistered_client")
	}
	_, err := listed.Verify(t.Context(), sign(t, with(swapped(i.person()), claims{"act": claims{"sub": "x"}}), nil, signingKey), ownerScope)
	denied(t, err, InvalidToken, "unsupported")
}

// Each case changes one thing in an otherwise accepted token.
func TestRefusals(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	now := time.Now().Unix()
	kid, typ := jose.HeaderKey("kid"), jose.HeaderKey("typ")
	for name, c := range map[string]struct {
		claims claims
		header map[jose.HeaderKey]any
		reason string
	}{
		"wrong issuer":               {claims{"iss": i.URL + "/realms/restricted"}, nil, "issuer"},
		"issuer with trailing slash": {claims{"iss": i.name() + "/"}, nil, "issuer"},
		"missing issuer":             {claims{"iss": nil}, nil, "issuer"},
		"wrong audience":             {claims{"aud": "relay-api"}, nil, "audience"},
		"missing audience":           {claims{"aud": nil}, nil, "audience"},
		"several audiences":          {claims{"aud": []string{"mesh-api", "relay-api"}}, nil, "audience"},
		"ID token type":              {nil, map[jose.HeaderKey]any{typ: "JWT"}, "type"},
		"missing type":               {nil, map[jose.HeaderKey]any{typ: nil}, "type"},
		"expired":                    {claims{"iat": now - 200, "exp": now - 6}, nil, "expired"},
		"missing expiry":             {claims{"exp": nil}, nil, "time"},
		"missing issue time":         {claims{"iat": nil}, nil, "time"},
		"excessive lifetime":         {claims{"exp": now + 310}, nil, "lifetime"},
		"old but unexpired":          {claims{"iat": now - 310, "exp": now + 60}, nil, "expired"},
		"issued in the future":       {claims{"iat": now + 60, "exp": now + 120}, nil, "not_yet_valid"},
		"not valid yet":              {claims{"nbf": now + 60}, nil, "not_yet_valid"},
		"extreme expiry":             {claims{"exp": int64(1) << 62}, nil, "format"},
		"unknown key ID":             {nil, map[jose.HeaderKey]any{kid: "retired"}, "key"},
		"missing key ID":             {nil, map[jose.HeaderKey]any{kid: nil}, "key"},
		"unregistered client":        {claims{"client_id": "other-app", "azp": "other-app"}, nil, "unregistered_client"},
		"conflicting client":         {claims{"azp": "relay-worker"}, nil, "client_mismatch"},
		"missing client":             {claims{"client_id": nil, "azp": nil}, nil, "client_mismatch"},
		"person without a sign-in":   {claims{"auth_time": nil}, nil, "caller_type"},
		"service with a sign-in":     {claims{"client_id": "relay-worker", "azp": "relay-worker"}, nil, "caller_type"},
		"sender-bound":               {claims{"cnf": claims{"jkt": "thumbprint"}}, nil, "unsupported"},
		"delegated":                  {claims{"act": claims{"sub": "someone-else"}}, nil, "unsupported"},
		"may be delegated":           {claims{"may_act": claims{"client_id": "x"}}, nil, "unsupported"},
		"empty subject":              {claims{"sub": ""}, nil, "claims"},
		"missing token ID":           {claims{"jti": nil}, nil, "claims"},
		"missing scope":              {claims{"scope": nil}, nil, "claims"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), sign(t, with(i.person(), c.claims), c.header, signingKey), scope)
			denied(t, err, InvalidToken, c.reason)
		})
	}
}

func TestRefusesForgedAndMalformedTokens(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	encode := func(value any) string {
		b, _ := json.Marshal(value)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	good := sign(t, i.person(), nil, signingKey)
	parts := strings.Split(good, ".")
	header := func(alg string) string { return encode(claims{"alg": alg, "typ": tokenType, "kid": "current"}) }
	hmac, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: signingKey.N.Bytes()},
		(&jose.SignerOptions{}).WithHeader("kid", "current").WithType(tokenType))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(i.person())
	object, err := hmac.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	shared, _ := object.CompactSerialize()
	duplicate := []byte(strings.Replace(string(body), "{", `{"sub":"attacker",`, 1))
	critical := sign(t, i.person(), map[jose.HeaderKey]any{"crit": []string{"future"}, "future": true}, signingKey)
	for name, c := range map[string]struct{ token, reason string }{
		"foreign key":            {sign(t, i.person(), nil, strangerKey), "signature"},
		"changed claims":         {parts[0] + "." + encode(with(i.person(), claims{"sub": "attacker"})) + "." + parts[2], "signature"},
		"no signature":           {header("none") + "." + parts[1] + ".", "format"},
		"public key as secret":   {shared, "format"},
		"unknown critical field": {critical, "signature"},
		"not a token":            {"not-a-token", "format"},
		"empty":                  {"", "size"},
		"oversized":              {strings.Repeat("x", MaxTokenBytes+1), "size"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), c.token, scope)
			denied(t, err, InvalidToken, c.reason)
		})
	}
	if _, err := v.Verify(t.Context(), sign(t, duplicate, nil, signingKey), scope); err == nil {
		t.Fatal("accepted a repeated claim")
	}
}

func TestScopeIsExact(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	for _, granted := range []string{"openid", "mesh.status", scope + ".all", "x" + scope} {
		_, err := v.Verify(t.Context(), sign(t, with(i.person(), claims{"scope": granted}), nil, signingKey), scope)
		denied(t, err, InsufficientScope, "scope")
	}
	for _, missing := range []string{"", "a b"} {
		if _, err := v.Verify(t.Context(), sign(t, i.person(), nil, signingKey), missing); !errors.Is(err, ErrConfiguration) {
			t.Fatal(err)
		}
	}
}

func TestClockTolerance(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	c := i.person()
	token, expires := sign(t, c, nil, signingKey), time.Unix(c["exp"].(int64), 0)
	v.now = func() time.Time { return expires.Add(4 * time.Second) }
	if _, err := v.Verify(t.Context(), token, scope); err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return expires.Add(5 * time.Second) }
	_, err := v.Verify(t.Context(), token, scope)
	denied(t, err, InvalidToken, "expired")
}

func TestOnline(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	c := i.person()
	token := sign(t, c, nil, signingKey)
	live := claims{"active": true, "iss": i.name(), "sub": c["sub"], "client_id": c["client_id"], "jti": c["jti"], "scope": c["scope"]}
	ask := func(answer claims) error {
		i.set(func() { i.live = answer })
		_, err := v.VerifyOnline(t.Context(), token, scope)
		return err
	}
	if err := ask(live); err != nil {
		t.Fatal(err)
	}
	denied(t, ask(claims{"active": false}), InvalidToken, "inactive")
	denied(t, ask(claims{}), InvalidToken, "inactive")
	denied(t, ask(with(live, claims{"active": "true"})), Unavailable, "introspection")
	for name, other := range (claims{"iss": "https://other.example.invalid", "sub": "subject-2", "client_id": "relay-worker", "jti": "token-2"}) {
		denied(t, ask(with(live, claims{name: other})), InvalidToken, "introspection_mismatch")
	}
	denied(t, ask(with(live, claims{"scope": "openid"})), InsufficientScope, "scope")

	before := i.checks.Load()
	_, err := v.VerifyOnline(t.Context(), sign(t, with(c, claims{"aud": "relay-api"}), nil, signingKey), scope)
	denied(t, err, InvalidToken, "audience")
	if i.checks.Load() != before {
		t.Fatal("sent a refused token to Identity")
	}
	// Every body would be accepted if the rest of the answer were sound.
	accepted, _ := json.Marshal(live)
	answer := func(status int, kind, padding string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.Header().Set("Location", i.name()+"/introspect")
			w.WriteHeader(status)
			_, _ = w.Write(append(accepted, padding...))
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"redirect":   answer(http.StatusTemporaryRedirect, "application/json", ""),
		"error":      answer(http.StatusInternalServerError, "application/json", ""),
		"wrong type": answer(http.StatusOK, "text/html", ""),
		"too large":  answer(http.StatusOK, "application/json", strings.Repeat(" ", maxResponse)),
	} {
		t.Run(name, func(t *testing.T) {
			i.set(func() { i.override["introspect"] = h })
			_, err := v.VerifyOnline(t.Context(), token, scope)
			denied(t, err, Unavailable, "introspection")
		})
	}
}

func TestKeyRotationCacheAndCooldown(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	base := time.Now()
	offset := time.Duration(0)
	v.keys.(*remote).now = func() time.Time { return base.Add(offset) }
	oldToken := sign(t, i.person(), nil, signingKey)
	newToken := sign(t, i.person(), map[jose.HeaderKey]any{"kid": "next"}, strangerKey)
	expect := func(token, reason string, reads int64) {
		t.Helper()
		_, err := v.Verify(t.Context(), token, scope)
		if reason == "" && err != nil {
			t.Fatal(err)
		} else if reason != "" {
			denied(t, err, InvalidToken, reason)
		}
		if got := i.keyReads.Load(); got != reads {
			t.Fatalf("%d key reads, want %d", got, reads)
		}
	}
	expect(oldToken, "", 1)
	i.set(func() { i.keys = append(i.keys, public("next", strangerKey)) })
	expect(newToken, "key", 1) // Within the cooldown: no second request.
	offset = MaxKeyCooldown
	expect(newToken, "", 2)
	expect(oldToken, "", 2) // Both keys work during the overlap.
	i.set(func() { i.keys = i.keys[1:] })
	expect(oldToken, "", 2) // A withdrawn key is trusted until the cache ends.
	offset += MaxKeyCache - time.Second
	expect(oldToken, "", 2)
	offset += time.Second
	expect(oldToken, "key", 3)
	expect(newToken, "", 3)
}

func TestKeyOutage(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	base := time.Now()
	offset := time.Duration(0)
	v.keys.(*remote).now = func() time.Time { return base.Add(offset) }
	token := sign(t, i.person(), nil, signingKey)
	check := func() error { _, err := v.Verify(t.Context(), token, scope); return err }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	i.set(func() {
		i.override["certs"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	})
	if err := check(); err != nil {
		t.Fatal("a cached key must survive a short outage", err)
	}
	offset = MaxKeyCache
	denied(t, check(), Unavailable, "keys") // Expired keys are not used.
	reads := i.keyReads.Load()
	for range 20 {
		denied(t, check(), Unavailable, "keys")
	}
	if i.keyReads.Load() != reads {
		t.Fatal("an outage caused a request flood")
	}
	i.set(func() { delete(i.override, "certs") })
	offset += failureBackoff
	if err := check(); err != nil {
		t.Fatal("no recovery", err)
	}
}

func TestUnusableTokenCausesNoRequest(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	_, err := v.Verify(t.Context(), sign(t, with(i.person(), claims{"iss": "https://other.example.invalid"}), nil, signingKey), scope)
	denied(t, err, InvalidToken, "issuer")
	_, err = v.Verify(t.Context(), sign(t, i.person(), map[jose.HeaderKey]any{"kid": nil}, signingKey), scope)
	denied(t, err, InvalidToken, "key")
	if i.keyReads.Load() != 0 {
		t.Fatal("fetched keys for an unusable token")
	}
}

func TestCanceledCallerDoesNotBlockOthers(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	started, release := make(chan struct{}), make(chan struct{})
	i.set(func() {
		i.override["certs"] = func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			<-release
		}
	})
	token := sign(t, i.person(), nil, signingKey)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, token, scope); first <- err }()
	<-started
	waiting, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	began := time.Now()
	_, err := v.Verify(waiting, token, scope)
	denied(t, err, Unavailable, "keys")
	if time.Since(began) > requestTimeout/2 {
		t.Fatal("a waiting caller ignored its own deadline")
	}
	cancel()
	denied(t, <-first, Unavailable, "keys")
	close(release)
	i.set(func() { delete(i.override, "certs") })
	if _, err := v.Verify(t.Context(), token, scope); err != nil {
		t.Fatal("one caller's cancellation counted as an outage", err)
	}
}

func TestConcurrentUseReadsKeysOnce(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	token := sign(t, i.person(), nil, signingKey)
	var group sync.WaitGroup
	for range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := v.Verify(t.Context(), token, scope); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if i.keyReads.Load() != 1 {
		t.Fatal(i.keyReads.Load())
	}
}

func TestSigningKeySelection(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("this Go version refuses to make a weak key")
	}
	encryption, other := public("encryption", signingKey), public("other", signingKey)
	encryption.Use, other.Algorithm = "enc", "PS256"
	keys := signingKeys(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public("good", signingKey), encryption, other, public("", signingKey),
		public("weak", weak), public("twice", signingKey), public("twice", strangerKey), public("twice", signingKey)}})
	if len(keys) != 1 || keys["good"] == nil {
		t.Fatal(keys)
	}
}

func TestConfiguration(t *testing.T) {
	i := newIssuer(t)
	for name, change := range map[string]func(*Config){
		"plain HTTP":      func(c *Config) { c.Issuer = strings.Replace(c.Issuer, "https", "http", 1) },
		"trailing slash":  func(c *Config) { c.Issuer += "/" },
		"credentials":     func(c *Config) { c.Issuer = strings.Replace(c.Issuer, "https://", "https://user@", 1) },
		"query":           func(c *Config) { c.Issuer += "?x=1" },
		"no audience":     func(c *Config) { c.Audience = "" },
		"no secret":       func(c *Config) { c.Secret = "" },
		"no callers":      func(c *Config) { c.Callers = nil },
		"unknown type":    func(c *Config) { c.Callers = map[string]CallerType{"x": "admin"} },
		"long key cache":  func(c *Config) { c.KeyCache = MaxKeyCache + 1 },
		"long cooldown":   func(c *Config) { c.KeyCooldown = MaxKeyCooldown + 1 },
		"negative values": func(c *Config) { c.KeyCache = -1 },
	} {
		c := i.config()
		change(&c)
		if _, err := Connect(t.Context(), c); !errors.Is(err, ErrConfiguration) {
			t.Errorf("%s: %v", name, err)
		}
	}
	untrusted := i.config()
	untrusted.RootCAs = x509.NewCertPool()
	if _, err := Connect(t.Context(), untrusted); err == nil {
		t.Error("accepted an untrusted certificate")
	}
	for name, metadata := range map[string]claims{
		"another issuer": {"issuer": i.URL + "/realms/restricted", "jwks_uri": i.name() + "/certs", "introspection_endpoint": i.name() + "/introspect"},
		"foreign keys":   {"issuer": i.name(), "jwks_uri": "https://other.example.invalid/realms/personal/certs", "introspection_endpoint": i.name() + "/introspect"},
		"other realm":    {"issuer": i.name(), "jwks_uri": i.name() + "/certs", "introspection_endpoint": i.name() + "/../restricted/introspect"},
		"missing keys":   {"issuer": i.name(), "introspection_endpoint": i.name() + "/introspect"},
	} {
		i.set(func() {
			i.override["openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(metadata)
			}
		})
		if _, err := Connect(t.Context(), i.config()); !errors.Is(err, ErrConfiguration) {
			t.Errorf("%s: %v", name, err)
		}
	}
	callers := i.config().Callers
	i.set(func() { delete(i.override, "openid-configuration") })
	c := i.config()
	c.Callers = callers
	v, err := Connect(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	callers["other-app"] = Person
	_, err = v.Verify(t.Context(), sign(t, with(i.person(), claims{"client_id": "other-app", "azp": "other-app"}), nil, signingKey), scope)
	denied(t, err, InvalidToken, "unregistered_client")
}
