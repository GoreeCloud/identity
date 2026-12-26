// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

const (
	app = "https://app.fixture.test"
	ann = "11111111-aaaa-4aaa-8aaa-111111111111"
	ben = "22222222-bbbb-4bbb-8bbb-222222222222"
)

// standIn plays Identity. The person who is signed in there is somebody.
type standIn struct {
	t        *testing.T
	server   *httptest.Server
	key      *rsa.PrivateKey
	mu       sync.Mutex
	somebody string
	codes    map[string]url.Values // What the browser asked with, for each code.
	refresh  map[string]string     // Live refresh tokens and whose they are.
	spoil    func(claims map[string]any)
	down     bool
	posts    int
	revoked  int
	scope    string
	ahead    time.Duration // How far its clock is ahead of the real one.
	hurried  bool          // Its answers last so shortly that the gate has to ask each time.
}

func newStandIn(t *testing.T) *standIn {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &standIn{t: t, key: key, scope: "openid", codes: map[string]url.Values{}, refresh: map[string]string{}}
	s.server = httptest.NewTLSServer(s)
	t.Cleanup(s.server.Close)
	return s
}

func (s *standIn) issuer() string { return s.server.URL + "/realms/personal" }

func (s *standIn) answer(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.issuer() + "/protocol/openid-connect/"
	switch strings.TrimPrefix(r.URL.Path, "/realms/personal") {
	case "/.well-known/openid-configuration":
		s.answer(w, 200, map[string]any{"issuer": s.issuer(), "authorization_endpoint": at + "auth", "token_endpoint": at + "token", "jwks_uri": at + "certs",
			"revocation_endpoint": at + "revoke", "end_session_endpoint": at + "logout", "id_token_signing_alg_values_supported": []string{"RS256"}})
	case "/protocol/openid-connect/certs":
		s.answer(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &s.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	case "/protocol/openid-connect/token", "/protocol/openid-connect/revoke":
		s.posts++
		if s.down {
			w.WriteHeader(502)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "app-web" || len(strings.Split(r.Form.Get("client_assertion"), ".")) != 3 || r.Form.Has("client_secret") {
			s.t.Error("a request without the proof of the key")
		}
		if strings.HasSuffix(r.URL.Path, "revoke") {
			delete(s.refresh, r.Form.Get("token"))
			s.revoked++
			s.answer(w, 200, map[string]any{})
			return
		}
		who, nonce := "", ""
		if r.Form.Get("grant_type") == "refresh_token" {
			who = s.refresh[r.Form.Get("refresh_token")]
			delete(s.refresh, r.Form.Get("refresh_token"))
		} else if asked, ok := s.codes[r.Form.Get("code")]; ok {
			delete(s.codes, r.Form.Get("code"))
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if asked.Get("code_challenge") == base64.RawURLEncoding.EncodeToString(sum[:]) && asked.Get("code_challenge_method") == "S256" {
				who, nonce = asked.Get("who"), asked.Get("nonce")
			}
		}
		if who == "" {
			s.answer(w, 400, map[string]any{"error": "invalid_grant"})
			return
		}
		access, renewal := random(), random()
		s.refresh[renewal] = who
		sum, now := sha256.Sum256([]byte(access)), time.Now().Add(s.ahead)
		claims := map[string]any{"iss": s.issuer(), "aud": "app-web", "sub": who, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "at_hash": base64.RawURLEncoding.EncodeToString(sum[:16])}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		if s.spoil != nil {
			s.spoil(claims)
		}
		lasts := 300
		if s.hurried {
			lasts = 1
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: s.key, KeyID: "k"}}, nil)
		id, _ := jwt.Signed(signer).Claims(claims).Serialize()
		s.answer(w, 200, map[string]any{"access_token": access, "refresh_token": renewal, "id_token": id, "token_type": "Bearer", "expires_in": lasts})
	default:
		w.WriteHeader(404)
	}
}

// visit is what Identity's page does with a browser that was sent there.
func (s *standIn) visit(address string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := url.Parse(address)
	if err != nil || !strings.HasPrefix(address, s.issuer()+"/protocol/openid-connect/auth?") {
		s.t.Fatalf("not sent to Identity: %.80s", address)
	}
	asked := u.Query()
	if asked.Get("redirect_uri") != app+CallbackPath || asked.Get("scope") != s.scope || asked.Get("client_id") != "app-web" {
		s.t.Fatal("asked for something else")
	}
	result := url.Values{"state": {asked.Get("state")}, "iss": {s.issuer()}}
	if s.somebody == "" {
		if asked.Get("prompt") != "none" {
			s.t.Fatal("nobody signs in here")
		}
		result.Set("error", "login_required")
	} else {
		code := random()
		asked.Set("who", s.somebody)
		s.codes[code] = asked
		result.Set("code", code)
	}
	return CallbackPath + "?" + result.Encode()
}

type browser struct {
	t       *testing.T
	gate    *Gate
	cookies map[string]string
}

func setUp(t *testing.T) (*standIn, *Gate) {
	t.Helper()
	identity := newStandIn(t)
	key, err := accesstoken.NewClientKey()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(identity.server.Certificate())
	gate, err := New(context.Background(), Config{Origin: app, Issuer: identity.issuer(), ClientID: "app-web", Key: key, RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	return identity, gate
}

func opens(gate *Gate, t *testing.T) *browser { return &browser{t, gate, map[string]string{}} }

func (b *browser) send(path string, headers map[string]string) *http.Response {
	b.t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "app.fixture.test"
	for name, value := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	b.gate.ServeHTTP(w, r)
	answer := w.Result()
	for _, c := range answer.Cookies() {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") {
			b.t.Fatalf("a careless cookie: %s", c.Name)
		}
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return answer
}

// page asks as the web server does when somebody opens path.
func (b *browser) page(path string) *http.Response {
	b.t.Helper()
	return b.send(Prefix+"check", map[string]string{"X-Forwarded-Method": "GET", "X-Forwarded-Uri": path, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
}

func (b *browser) is(answer *http.Response, status int, who string) {
	b.t.Helper()
	if answer.StatusCode != status || answer.Header.Get(AccountHeader) != who {
		b.t.Fatalf("got %d for %q, want %d for %q", answer.StatusCode, answer.Header.Get(AccountHeader), status, who)
	}
}

// signIn goes from the app's button to the page that was wanted.
func (b *browser) signIn(identity *standIn, to string) {
	b.t.Helper()
	sent := b.send(Prefix+"start?"+url.Values{"to": {to}}.Encode(), nil)
	b.is(sent, 303, "")
	if done := b.send(identity.visit(sent.Header.Get("Location")), nil); done.StatusCode != 303 || done.Header.Get("Location") != to {
		b.t.Fatalf("came back with %d to %q", done.StatusCode, done.Header.Get("Location"))
	}
}

func TestSomebodySignedInAtIdentityGoesStraightOn(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	sent := b.page("/search?q=a+b%26c")
	if !strings.Contains(sent.Header.Get("Location"), "prompt=none") || strings.Contains(sent.Header.Get("Location"), "search") {
		t.Fatal("it has to look only, and keep what was asked for to itself")
	}
	done := b.send(identity.visit(sent.Header.Get("Location")), nil)
	if done.Header.Get("Location") != "/search?q=a+b%26c" {
		t.Fatal("lost the way:", done.Header.Get("Location"))
	}
	b.is(b.page("/search?q=a+b%26c"), 204, ann)
	b.is(b.send(Prefix+"check", nil), 204, ann)
}

func TestNobodyIsNamedWithoutSignIn(t *testing.T) {
	identity, gate := setUp(t)
	b := opens(gate, t)
	b.is(b.send(Prefix+"check", map[string]string{AccountHeader: ann}), 204, "") // A program, with a name that it made up.
	sent := b.page("/")
	b.send(identity.visit(sent.Header.Get("Location")), nil)
	b.is(b.page("/"), 204, "") // Looked once. Now the app shows its own page.
	b.cookies[sessionCookie] = random()
	b.is(b.page("/"), 204, "")
	if identity.posts != 0 {
		t.Fatal("asked Identity for tokens for nobody")
	}
}

func TestTheButtonSignsInAndKeepsThePage(t *testing.T) {
	identity, gate := setUp(t)
	b := opens(gate, t)
	b.send(identity.visit(b.page("/pages/x/1").Header.Get("Location")), nil)
	identity.somebody = ben
	b.signIn(identity, "/pages/x/1")
	b.is(b.page("/pages/x/1"), 204, ben)
}

func TestSeveralTabsAtOnce(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	one := b.page("/1").Header.Get("Location")
	two := b.page("/2").Header.Get("Location")
	for path, way := range map[string]string{"/2": two, "/1": one} {
		if done := b.send(identity.visit(way), nil); done.Header.Get("Location") != path {
			t.Fatal("a tab lost its page")
		}
	}
	b.is(b.page("/"), 204, ann)
}

func TestItOnlyLeadsBackIntoTheApp(t *testing.T) {
	for given, want := range map[string]string{"/a?b=c": "/a?b=c", "/": "/", "": "/", "//evil.example": "/", "/\\evil.example": "/", "https://evil.example/": "/", "/a\r\nX: y": "/",
		"/a b": "/", Prefix + "out": "/", "/" + strings.Repeat("a", 1300): "/", "/sign-in": "/sign-in", "/é": "/"} {
		if got := target(given); got != want {
			t.Errorf("%.40q leads to %.40q", given, got)
		}
	}
}

func TestSignInBelongsToOneBrowserAndOneTime(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	victim, thief := opens(gate, t), opens(gate, t)
	way := identity.visit(victim.page("/").Header.Get("Location"))
	thief.page("/") // Has a browser cookie of its own.
	for name, answer := range map[string]*http.Response{
		"another browser":    thief.send(way, nil),
		"no cookies":         opens(gate, t).send(way, nil),
		"a changed state":    victim.send(strings.Replace(way, "state=", "state=A", 1), nil),
		"a state of its own": victim.send(CallbackPath+"?code=x&state=y", nil),
		"two states":         victim.send(way+"&state=x", nil),
	} {
		if answer.StatusCode != 400 || answer.Header.Get("Location") != "" {
			t.Errorf("%s: %d", name, answer.StatusCode)
		}
	}
	later := gate.now
	gate.now = func() time.Time { return later().Add(attemptLimit + time.Second) }
	if victim.send(way, nil).StatusCode != 400 {
		t.Error("an old attempt still works")
	}
	gate.now = later
	victim.send(way, nil)
	victim.is(victim.page("/"), 204, ann)
	delete(victim.cookies, sessionCookie)
	victim.send(way, nil) // Identity takes each code once.
	if victim.cookies[sessionCookie] != "" {
		t.Error("the same answer worked twice")
	}
}

func TestWrongAnswersFromIdentityAreRefused(t *testing.T) {
	for name, spoil := range map[string]func(map[string]any){
		"another issuer":       func(c map[string]any) { c["iss"] = "https://evil.example" },
		"another app":          func(c map[string]any) { c["aud"] = "other-web" },
		"two apps":             func(c map[string]any) { c["aud"] = []string{"app-web", "other-web"} },
		"another attempt":      func(c map[string]any) { c["nonce"] = random() },
		"no attempt":           func(c map[string]any) { delete(c, "nonce") },
		"an old answer":        func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() },
		"another access token": func(c map[string]any) { c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" },
		"no access token":      func(c map[string]any) { delete(c, "at_hash") },
		"nobody":               func(c map[string]any) { c["sub"] = "" },
		"a strange name":       func(c map[string]any) { c["sub"] = "11111111-aaaa\r\nX-Admin: 1" },
	} {
		identity, gate := setUp(t)
		identity.somebody, identity.spoil = ann, spoil
		b := opens(gate, t)
		b.send(identity.visit(b.page("/").Header.Get("Location")), nil)
		if b.cookies[sessionCookie] != "" {
			t.Errorf("%s was accepted", name)
		}
		b.is(b.page("/"), 204, "")
	}
}

// almost is when the last answer from Identity is about to end.
const almost = 4*time.Minute + 50*time.Second

// later moves the gate's clock, and not Identity's.
func later(gate *Gate, by time.Duration) {
	before := gate.now
	gate.now = func() time.Time { return before().Add(by) }
	gate.store.now = gate.now
}

func TestIdentityIsAskedAgainWithinFiveMinutes(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	b.signIn(identity, "/")
	posts := identity.posts
	b.is(b.page("/"), 204, ann)
	if identity.posts != posts {
		t.Fatal("asked again too soon")
	}
	later(gate, almost)
	var all sync.WaitGroup
	for range 20 { // One page can cause many requests. Only one may use the refresh token.
		all.Go(func() {
			r := httptest.NewRequest("GET", Prefix+"check", nil)
			r.Host = "app.fixture.test"
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: b.cookies[sessionCookie]})
			w := httptest.NewRecorder()
			gate.ServeHTTP(w, r)
			if w.Header().Get(AccountHeader) != ann {
				t.Error("lost the sign-in while renewing it")
			}
		})
	}
	all.Wait()
	identity.mu.Lock()
	defer identity.mu.Unlock()
	if identity.posts < posts+1 {
		t.Fatal("did not ask again")
	}
}

func TestAnEndedSignInCounts(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	b.signIn(identity, "/")
	clear(identity.refresh) // The account was blocked, or signed out elsewhere.
	identity.somebody = ""
	later(gate, almost)
	b.is(b.send(Prefix+"check", nil), 204, "")
	b.is(b.send(Prefix+"check", nil), 204, "")
}

func TestARenewalForSomebodyElseEndsTheSession(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	b.signIn(identity, "/")
	identity.spoil = func(c map[string]any) { c["sub"] = ben }
	later(gate, almost)
	b.is(b.send(Prefix+"check", nil), 204, "")
}

func TestNobodyGetsInWhileIdentityIsAway(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	b.signIn(identity, "/")
	identity.down = true
	b.is(b.page("/"), 204, ann) // The last answer still counts.
	later(gate, almost)
	b.is(b.page("/"), 503, "")
	identity.down = false
	b.is(b.page("/"), 204, ann)
}

func TestSessionsEnd(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	idle, busy := opens(gate, t), opens(gate, t)
	idle.signIn(identity, "/")
	busy.signIn(identity, "/")
	for range 16 {
		later(gate, 29*time.Minute)
		gate.store.find(busy.cookies[sessionCookie])
	}
	if gate.store.find(idle.cookies[sessionCookie]) != nil {
		t.Error("an unused session lives on")
	}
	if gate.store.find(busy.cookies[sessionCookie]) == nil {
		t.Error("a used session ended early")
	}
	later(gate, 29*time.Minute)
	if gate.store.find(busy.cookies[sessionCookie]) != nil {
		t.Error("a session has no end")
	}
}

func TestOnePersonCannotTakeEveryPlace(t *testing.T) {
	now := time.Now()
	s := newStore(func() time.Time { now = now.Add(time.Millisecond); return now })
	other, _ := s.open(ben, &oauth2.Token{})
	first, _ := s.open(ann, &oauth2.Token{})
	for range maxPerPerson {
		if _, ok := s.open(ann, &oauth2.Token{}); !ok {
			t.Fatal("refused")
		}
	}
	if len(s.sessions) != maxPerPerson+1 || s.find(first) != nil || s.find(other) == nil {
		t.Fatal("the wrong session ended")
	}
}

func TestSigningOut(t *testing.T) {
	identity, gate := setUp(t)
	identity.somebody = ann
	b := opens(gate, t)
	b.signIn(identity, "/")
	for _, site := range []string{"cross-site", "same-site", ""} {
		if b.send(Prefix+"out", map[string]string{"Sec-Fetch-Site": site}).StatusCode != 403 {
			t.Fatal("another website can sign people out")
		}
	}
	b.is(b.page("/"), 204, ann)
	old := b.cookies[sessionCookie]
	sent := b.send(Prefix+"out", map[string]string{"Sec-Fetch-Site": "same-origin"})
	to := sent.Header.Get("Location")
	if !strings.HasPrefix(to, identity.issuer()+"/protocol/openid-connect/logout?") || !strings.Contains(to, "post_logout_redirect_uri="+url.QueryEscape(app+LeftPath)) || strings.Contains(to, "token") {
		t.Fatal("leads to", to)
	}
	if identity.revoked != 1 || len(identity.refresh) != 0 {
		t.Fatal("the refresh token still works")
	}
	if left := b.send(LeftPath, nil); left.Header.Get("Location") != "/" {
		t.Fatal("does not come back to the app")
	}
	b.is(b.page("/"), 204, "") // Does not sign in again by itself.
	b.cookies[sessionCookie] = old
	b.is(b.page("/"), 204, "")
	b.signIn(identity, "/")
	b.is(b.page("/"), 204, ann)
	if b.cookies[askCookie] != "" {
		t.Error("after signing in again, it may look by itself again")
	}
}

func TestOtherRequestsAreRefused(t *testing.T) {
	_, gate := setUp(t)
	for name, c := range map[string]struct {
		method, host, path string
		status             int
	}{
		"another address": {"GET", "evil.example", Prefix + "check", 421}, "another method": {"POST", "app.fixture.test", Prefix + "start", 405},
		"another page": {"GET", "app.fixture.test", "/", 404},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != c.status || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestSettingsAreCompleteOrRefused(t *testing.T) {
	identity := newStandIn(t)
	key, _ := accesstoken.NewClientKey()
	pool := x509.NewCertPool()
	pool.AddCert(identity.server.Certificate())
	good := Config{Origin: app, Issuer: identity.issuer(), ClientID: "app-web", Key: key, RootCAs: pool}
	for name, change := range map[string]func(*Config){
		"plain address": func(c *Config) { c.Origin = "http://app.fixture.test" }, "address with a path": func(c *Config) { c.Origin = app + "/" },
		"no app": func(c *Config) { c.ClientID = "" }, "no key": func(c *Config) { c.Key = nil },
		"another issuer": func(c *Config) { c.Issuer += "/x" }, "an unknown certificate": func(c *Config) { c.RootCAs = x509.NewCertPool() },
	} {
		c := good
		change(&c)
		if _, err := New(context.Background(), c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheSocketIsPrivate(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(folder, 0o755) // Whatever this user usually does.
	path := filepath.Join(folder, "gate.sock")
	if _, err := listen(path); err == nil {
		t.Fatal("others could reach this folder")
	}
	_ = os.Chmod(folder, 0o700)
	first, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(path); info.Mode().Perm() != 0o600 {
		t.Error("others may use the socket")
	}
	if _, err := listen(path); err == nil {
		t.Error("took the socket from a running gate")
	}
	_, gate := setUp(t)
	go func() { _ = http.Serve(first, gate) }()
	if err := healthy(path); err != nil {
		t.Error(err)
	}
	if healthy(path+"x") == nil {
		t.Error("nobody answers there")
	}
}
