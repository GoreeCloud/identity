// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	// AccountHeader names the signed-in person to the app: Identity's fixed ID
	// for the account. The web server must remove it from what a visitor sends.
	AccountHeader = "X-GoreeCloud-Account"
	Prefix        = "/sign-in/"
	CallbackPath  = Prefix + "callback"
	LeftPath      = Prefix + "left" // Where Identity leads after signing out.

	// The __Host- prefix makes browsers insist on HTTPS, this exact host and
	// the whole site, so no other host can set or shadow these cookies.
	sessionCookie = "__Host-goreecloud-session"
	browserCookie = "__Host-goreecloud-browser" // Ties a sign-in to the browser that began it.
	askCookie     = "__Host-goreecloud-ask"     // Do not look again by yourself. Let the person choose.

	askAfterLook    = time.Minute         // Nobody was signed in a moment ago.
	askAfterSignOut = 30 * 24 * time.Hour // The person left on purpose.
	browserLimit    = 30 * 24 * time.Hour

	identityTimeout  = 10 * time.Second
	maxIdentityReply = 1024 * 1024
	maxForm          = 64 * 1024
	maxTarget        = 1200 // It has to fit in an address, encrypted.
	maxOpen          = 16   // Sign-ins that end at the same time.
	refreshEarly     = 15 * time.Second
)

var (
	errConfiguration = errors.New("invalid configuration")
	errIdentity      = errors.New("GoreeCloud Identity is unavailable")
	errSignedOut     = errors.New("signed out")

	// ownPath is a path of this app, never another address.
	ownPath = regexp.MustCompile(`^/(?:[!-.0-\[\]-~][!-\[\]-~]*)?$`)
	secret  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	account = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// Config is complete or refused. There are no default addresses.
type Config struct {
	Origin   string                 // Exact HTTPS address of the app, without a trailing slash.
	Issuer   string                 // Exact issuer of the one Identity Space served.
	ClientID string                 // This app's record in Identity.
	Key      *accesstoken.ClientKey // Proves to Identity that this is that app.
	RootCAs  *x509.CertPool         // Nil uses the system roots.
	Days     int                    // How long one sign-in lasts. 0 follows the sign-in at Identity.
	Keep     string                 // Folder that keeps sessions of several days over a restart.
	Say      func(string)           // Messages for the operator. May be nil.
}

// Gate answers the web server's question who is signed in, and does nothing else.
type Gate struct {
	host, origin, issuer, clientID string
	store                          *store
	attempts                       *envelope
	finishing                      chan struct{}
	now                            func() time.Time
	client                         *http.Client
	oauth                          oauth2.Config
	verifier                       *oidc.IDTokenVerifier
	revokeURL, endURL              string
}

// New contacts Identity once and fails if anything is missing or inconsistent.
func New(ctx context.Context, c Config) (*Gate, error) {
	public, err := url.Parse(c.Origin)
	if err != nil || public.Host == "" || public.Host != strings.ToLower(public.Host) || c.Origin != "https://"+public.Host || c.ClientID == "" || c.Key == nil ||
		c.Days < 0 || c.Days > maxDays || (c.Days > 0) != (c.Keep != "") {
		return nil, errConfiguration
	}
	attempts, err := newEnvelope()
	if err != nil {
		return nil, errConfiguration
	}
	g := &Gate{host: public.Host, origin: c.Origin, issuer: c.Issuer, clientID: c.ClientID, store: newStore(time.Now), attempts: attempts,
		finishing: make(chan struct{}, maxOpen), now: time.Now, client: identityClient(c)}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, g.client), c.Issuer)
	if err != nil {
		return nil, errIdentity
	}
	var more struct {
		Keys   string `json:"jwks_uri"`
		Revoke string `json:"revocation_endpoint"`
		End    string `json:"end_session_endpoint"`
	}
	if provider.Claims(&more) != nil {
		return nil, errIdentity
	}
	endpoint := provider.Endpoint()
	for _, address := range []string{endpoint.AuthURL, endpoint.TokenURL, more.Keys, more.Revoke, more.End} {
		if !strings.HasPrefix(address, "https://") || !strings.HasPrefix(address, c.Issuer+"/") || strings.ContainsAny(address, "?#\\") || strings.Contains(address, "/..") {
			return nil, errConfiguration
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInParams // The proof goes in the form.
	g.oauth = oauth2.Config{ClientID: c.ClientID, Endpoint: endpoint, RedirectURL: c.Origin + CallbackPath, Scopes: []string{oidc.ScopeOpenID}}
	g.verifier = provider.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256}, Now: func() time.Time { return g.now() }})
	g.revokeURL, g.endURL = more.Revoke, more.End
	if c.Say != nil {
		g.store.say = c.Say
	}
	if c.Days > 0 {
		// The engine's name for a sign-in that outlives the one in the browser.
		// Identity refuses the sign-in if the app's record there does not allow it.
		g.oauth.Scopes = append(g.oauth.Scopes, oidc.ScopeOfflineAccess)
		g.store.idle, g.store.whole = time.Duration(c.Days)*24*time.Hour, time.Duration(c.Days)*24*time.Hour
		damaged, err := g.store.load(c.Keep)
		if err != nil {
			return nil, err
		}
		if damaged {
			g.store.say("the kept sessions are damaged; everybody signs in again")
		}
	}
	return g, nil
}

// identityClient never uses a proxy or follows a redirect, because these
// requests carry credentials, and never reads an unbounded reply.
func identityClient(c Config) *http.Client {
	return &http.Client{Timeout: identityTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: signed{bounded{&http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: identityTimeout, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute}}, c.Key, c.ClientID, c.Issuer}}
}

// signed adds a new proof of this app's key to everything it posts to Identity.
// No request can miss it, and no secret is ever sent.
type signed struct {
	http.RoundTripper
	key              *accesstoken.ClientKey
	clientID, issuer string
}

func (s signed) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost {
		return s.RoundTripper.RoundTrip(r)
	}
	if r.Body == nil {
		return nil, errIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
	_ = r.Body.Close()
	if err != nil || len(raw) > maxForm {
		return nil, errIdentity
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil || s.key.SignIn(form, s.clientID, s.issuer) != nil {
		return nil, errIdentity
	}
	body := form.Encode()
	proven := r.Clone(r.Context())
	proven.Header.Del("Authorization")
	proven.ContentLength = int64(len(body))
	proven.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
	proven.Body, _ = proven.GetBody()
	return s.RoundTripper.RoundTrip(proven)
}

type bounded struct{ http.RoundTripper }

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := b.RoundTripper.RoundTrip(r)
	if err == nil {
		response.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(response.Body, maxIdentityReply), response.Body}
	}
	return response, err
}

func set(w http.ResponseWriter, name, value string, age time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(age.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// read returns a cookie only if the browser sent exactly one with that name,
// and it looks like one of ours.
func read(r *http.Request, name string) string {
	if found := r.CookiesNamed(name); len(found) == 1 && secret.MatchString(found[0].Value) {
		return found[0].Value
	}
	return ""
}

// target returns the path if it leads back into the app, and the start page otherwise.
func target(path string) string {
	if len(path) > maxTarget || !ownPath.MatchString(path) || strings.HasPrefix(path, Prefix) {
		return "/"
	}
	return path
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for name, value := range map[string]string{
		"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Robots-Tag": "noindex, nofollow",
		"Content-Security-Policy": "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	} {
		w.Header().Set(name, value)
	}
	if r.Host != g.host || r.URL.IsAbs() {
		http.Error(w, "Request refused", http.StatusMisdirectedRequest)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Request refused", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case Prefix + "check":
		g.check(w, r)
	case Prefix + "start":
		g.leave(w, r, target(r.URL.Query().Get("to")), false)
	case CallbackPath:
		g.callback(w, r)
	case Prefix + "out":
		g.out(w, r)
	case LeftPath:
		back(w, "/")
	default:
		http.NotFound(w, r)
	}
}

// check answers the web server before each request for the app. It names the
// person who is signed in. If nobody is, it names nobody, and the app shows what
// it wants to show. Before that, a browser that opens a page is sent to Identity
// once, which only looks whether somebody is signed in there.
func (g *Gate) check(w http.ResponseWriter, r *http.Request) {
	id := read(r, sessionCookie)
	if current := g.store.find(id); current != nil {
		switch err := g.renew(r.Context(), id, current); {
		case err == nil:
			w.Header().Set(AccountHeader, current.subject)
			w.WriteHeader(http.StatusNoContent)
			return
		case errors.Is(err, errSignedOut):
			g.store.close(id)
		default:
			// Nobody gets in while Identity cannot say whether they still may.
			w.Header().Set("Retry-After", "10")
			http.Error(w, "GoreeCloud Identity does not answer. Try again in a moment.", http.StatusServiceUnavailable)
			return
		}
	}
	if !opensPage(r) || len(r.CookiesNamed(askCookie)) != 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	to := "/"
	if r.Header.Get("X-Forwarded-Method") == http.MethodGet {
		to = target(r.Header.Get("X-Forwarded-Uri"))
	}
	g.leave(w, r, to, true)
}

// opensPage tells whether a person opens a page, and not a program or a page's own part.
func opensPage(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
}

// leave sends the browser to Identity.
func (g *Gate) leave(w http.ResponseWriter, r *http.Request, to string, look bool) {
	browser := read(r, browserCookie) // The same for several tabs, so that each can finish.
	if browser == "" {
		browser = random()
		set(w, browserCookie, browser, browserLimit)
	}
	a := attempt{Nonce: random(), Verifier: oauth2.GenerateVerifier(), To: to, Until: g.now().Add(attemptLimit)}
	state, err := g.attempts.close(a, browser)
	if err != nil {
		http.Error(w, "Sign-in does not work right now", http.StatusInternalServerError)
		return
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(a.Nonce), oauth2.S256ChallengeOption(a.Verifier)}
	if look {
		options = append(options, oauth2.SetAuthURLParam("prompt", "none"))
	}
	w.Header().Set("Location", g.oauth.AuthCodeURL(state, options...))
	w.WriteHeader(http.StatusSeeOther)
}

// back leads to a path of this app.
func back(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// callback finishes a sign-in, or a look.
func (g *Gate) callback(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	single := err == nil
	for _, values := range query {
		single = single && len(values) == 1
	}
	var a attempt
	if single {
		a, single = g.attempts.open(query.Get("state"), read(r, browserCookie), g.now())
	}
	if !single {
		// Never go on by itself from here: without cookies, that would not end.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign-in did not finish</title>`+
			`<h1>Sign-in did not finish</h1><p>It took too long, or this browser refuses cookies.</p><p><a href="/">Start again</a></p></html>`)
		return
	}
	if g.store.find(read(r, sessionCookie)) != nil { // Another tab was faster.
		back(w, a.To)
		return
	}
	select {
	case g.finishing <- struct{}{}:
		defer func() { <-g.finishing }()
	default:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	subject, tokens, err := g.exchange(r.Context(), a, query)
	if err != nil {
		set(w, askCookie, "1", askAfterLook)
		back(w, a.To)
		return
	}
	id, ok := g.store.open(subject, tokens)
	if !ok {
		http.Error(w, "Too many people are signed in", http.StatusServiceUnavailable)
		return
	}
	set(w, sessionCookie, id, g.store.whole)
	set(w, askCookie, "", 0)
	back(w, a.To)
}

func (g *Gate) exchange(ctx context.Context, a attempt, query url.Values) (string, *oauth2.Token, error) {
	if query.Has("error") || query.Get("code") == "" || query.Has("iss") && query.Get("iss") != g.issuer {
		return "", nil, errSignedOut
	}
	ctx = oidc.ClientContext(ctx, g.client)
	tokens, err := g.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return "", nil, errSignedOut
	}
	claims, err := g.idToken(ctx, tokens)
	if err != nil || !same(claims.Nonce, a.Nonce) || tokens.RefreshToken == "" || tokens.Expiry.IsZero() {
		return "", nil, errSignedOut
	}
	return claims.Subject, tokens, nil
}

// idToken verifies the ID token and that it was issued with this access token.
func (g *Gate) idToken(ctx context.Context, tokens *oauth2.Token) (*oidc.IDToken, error) {
	raw, _ := tokens.Extra("id_token").(string)
	claims, err := g.verifier.Verify(ctx, raw)
	if err != nil || len(claims.Audience) != 1 || !account.MatchString(claims.Subject) || claims.AccessTokenHash == "" || claims.VerifyAccessToken(tokens.AccessToken) != nil {
		return nil, errSignedOut
	}
	return claims, nil
}

// renew asks Identity again when the last answer is about to end, after five
// minutes at most. So a blocked account or an ended sign-in counts here soon.
func (g *Gate) renew(ctx context.Context, cookie string, current *session) error {
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.token == nil {
		return errSignedOut
	}
	if g.now().Before(current.token.Expiry.Add(-refreshEarly)) {
		return nil
	}
	// Identity replaces the refresh token. If the browser leaves half-way,
	// finish anyway, or the replacement would be lost.
	ctx = oidc.ClientContext(context.WithoutCancel(ctx), g.client)
	renewed, err := g.oauth.TokenSource(ctx, &oauth2.Token{RefreshToken: current.token.RefreshToken}).Token()
	var refused *oauth2.RetrieveError
	if errors.As(err, &refused) && refused.ErrorCode == "invalid_grant" {
		current.token = nil
		return errSignedOut
	}
	if err != nil {
		return errIdentity
	}
	// A renewed token must still belong to the person who signed in.
	claims, err := g.idToken(ctx, renewed)
	if err != nil || !same(claims.Subject, current.subject) || renewed.Expiry.IsZero() {
		current.token = nil
		return errSignedOut
	}
	current.token = renewed
	g.store.renewed(cookie, current, renewed)
	return nil
}

// out ends the session here and leads to Identity, which ends the sign-in there.
func (g *Gate) out(w http.ResponseWriter, r *http.Request) {
	// Another website must not be able to sign people out.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "same-origin" && site != "none" {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	id := read(r, sessionCookie)
	current := g.store.find(id)
	g.store.close(id)
	set(w, sessionCookie, "", 0)
	set(w, askCookie, "1", askAfterSignOut)
	if current == nil {
		back(w, "/")
		return
	}
	g.revoke(r.Context(), current)
	w.Header().Set("Location", g.endURL+"?"+url.Values{"client_id": {g.clientID}, "post_logout_redirect_uri": {g.origin + LeftPath}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// revoke ends the refresh token at Identity. The session here is already gone,
// so a failure never keeps anybody signed in.
func (g *Gate) revoke(ctx context.Context, ended *session) {
	ended.mu.Lock()
	defer ended.mu.Unlock()
	if ended.token == nil {
		return
	}
	form := url.Values{"token": {ended.token.RefreshToken}, "token_type_hint": {"refresh_token"}}
	ended.token = nil
	request, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodPost, g.revokeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response, err := g.client.Do(request); err == nil {
		_ = response.Body.Close()
	}
}
