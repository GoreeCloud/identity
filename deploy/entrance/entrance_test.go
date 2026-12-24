// SPDX-License-Identifier: Apache-2.0
package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type rig struct {
	*entrance
	clock  time.Time
	seen   []*http.Request
	bodies []string
	waited time.Duration
	said   []string
}

func newRig(t *testing.T) *rig { return newRigAt(t, newEntrance) }

func newRigAt(t *testing.T, door func(string, string, *url.URL) *entrance) *rig {
	r := &rig{clock: time.Unix(1_800_000_000, 0)}
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		r.seen, r.bodies = append(r.seen, q), append(r.bodies, string(body))
	}))
	t.Cleanup(identity.Close)
	at, _ := url.Parse(identity.URL)
	r.entrance = door("identity.example.org", "personal", at)
	r.now = func() time.Time { return r.clock }
	r.pause = func(d time.Duration) { r.waited += d; r.clock = r.clock.Add(d) }
	r.announcement = func(text string) { r.said = append(r.said, text) }
	return r
}

func (r *rig) ask(method, target, from, body string, headers ...string) int {
	q := httptest.NewRequest(method, "http://web"+target, strings.NewReader(body))
	if from != "" {
		q.Header.Set("X-Forwarded-For", from)
	}
	if body != "" {
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(headers); i += 2 {
		q.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, q)
	return w.Code
}

const (
	form = "/realms/personal/login-actions/authenticate?session_code=x"
	me   = "198.51.100.7"
)

func TestOnlySigningInGetsThrough(t *testing.T) {
	r := newRig(t)
	for _, target := range []string{"/realms/personal/.well-known/openid-configuration", "/realms/personal/protocol/openid-connect/auth?x=%2Fready",
		"/realms/personal/protocol/openid-connect/token", form, "/resources/abc/login/keycloak.v2/css/styles.css"} {
		if got := r.ask("GET", target, me, ""); got != 200 {
			t.Errorf("%s: %d", target, got)
		}
	}
	passed := len(r.seen)
	for _, target := range []string{"/", "/admin/realms", "/realms/master/protocol/openid-connect/token", "/realms/personal", "/realms/personal/account",
		"/realms/personal/clients-registrations/default", "/realms/personal2/protocol/openid-connect/auth", "/metrics", "/health", "/resources/../admin/realms",
		"/resources/%2e%2e/admin/realms", "/resources/..%2fadmin", "/resources/..;/admin", "/resources//x", "/resources/a%3bb", "/resources/%5c..%5cadmin",
		"/realms/personal/protocol/openid-connect/../../account", "/realms/personal/protocol/openid-connect/%2e%2e/%2e%2e/account"} {
		for _, method := range []string{"GET", "POST"} {
			if got := r.ask(method, target, me, ""); got != 404 {
				t.Errorf("%s %s: %d", method, target, got)
			}
		}
	}
	for _, method := range []string{"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"} {
		if got := r.ask(method, "/resources/x", me, ""); got != 404 {
			t.Errorf("%s: %d", method, got)
		}
	}
	if len(r.seen) != passed {
		t.Fatal("a refused request reached Identity")
	}
}

// Removing a sign-in method is possible only through My account.
func TestOnlyKnownStepsAtASignIn(t *testing.T) {
	r := newRig(t)
	const auth = "/realms/personal/protocol/openid-connect/auth"
	for query, want := range map[string]int{
		"client_id=x": 200, "client_id=x&kc_action=UPDATE_PASSWORD": 200, "kc_action=webauthn-register-passwordless": 200, "kc_action=CONFIGURE_RECOVERY_AUTHN_CODES": 200,
		"kc_action=delete_credential": 404, "kc_action=delete_credential:abc": 404, "kc%5Faction=delete%5Fcredential%3Aabc": 404, "kc_action=UPDATE_PASSWORD:abc": 404, "kc_action=": 404,
		"kc_action=UPDATE_PASSWORD&kc_action=delete_credential:abc": 404, "kc_action=delete_account": 404, "a=b;kc_action=delete_credential:abc": 404, "x=%zz&kc_action=delete_credential": 404,
		"request=e30.e30.": 404, "request_uri=urn:x": 404,
	} {
		if got := r.ask("GET", auth+"?"+query, me, ""); got != want {
			t.Errorf("GET %s: %d", query, got)
		}
		if want == 404 {
			want = 400
		}
		if got := r.ask("POST", auth, me, query); got != want {
			t.Errorf("POST %s: %d", query, got)
		}
	}
	if got := r.ask("POST", "/realms/personal/protocol/openid-connect/ext/par/request", me, "client_id=x"); got != 404 {
		t.Error(got)
	}
}

func TestVisitorsCannotChooseTheirAddress(t *testing.T) {
	r := newRig(t)
	for from, want := range map[string]int{"": 400, "nobody": 400, "203.0.113.9, ": 400, "203.0.113.9, " + me: 200} {
		if got := r.ask("GET", form, from, "", "X-Real-IP", "203.0.113.9", "Forwarded", "for=203.0.113.9", "X-Forwarded-Host", "evil.example",
			"X-Forwarded-Proto", "http", "X-Forwarded-Port", "1", "X-Forwarded-Prefix", "/evil"); got != want {
			t.Errorf("%q: %d", from, got)
		}
	}
	if len(r.seen) != 1 {
		t.Fatal(len(r.seen))
	}
	got := r.seen[0]
	for name, want := range map[string]string{"X-Forwarded-For": me, "X-Forwarded-Host": "identity.example.org", "X-Forwarded-Proto": "https",
		"X-Real-Ip": "", "Forwarded": "", "X-Forwarded-Port": "", "X-Forwarded-Prefix": ""} {
		if strings.Join(got.Header.Values(name), "|") != want {
			t.Errorf("%s: %q", name, got.Header.Values(name))
		}
	}
	if got.Host != "identity.example.org" {
		t.Error(got.Host)
	}
}

func TestPasswordTriesAreLimitedForOneVisitorOnly(t *testing.T) {
	r := newRig(t)
	const guess = "username=alex&password=wrong&credentialId="
	for i := range secretBurst {
		if got := r.ask("POST", form, me, guess); got != 200 {
			t.Fatalf("try %d: %d", i+1, got)
		}
	}
	if r.bodies[0] != guess {
		t.Fatalf("the body changed: %q", r.bodies[0])
	}
	if r.waited != time.Duration(secretBurst-1)*secretGap {
		t.Errorf("waited %s", r.waited)
	}
	for _, body := range []string{guess, "password=", "recoveryCodeInput=AAAA", "a=b&password=x", "pass%77ord=x"} {
		if got := r.ask("POST", form, me, body); got != 429 {
			t.Errorf("%q: %d", body, got)
		}
	}
	// A passkey still works from there, and everything works from elsewhere.
	if got := r.ask("POST", form, me, "authenticatorData=x&signature=y"); got != 200 {
		t.Errorf("passkey: %d", got)
	}
	if got := r.ask("POST", form, "198.51.100.8", guess); got != 200 {
		t.Errorf("someone else: %d", got)
	}
	r.clock = r.clock.Add(secretRefill)
	if first, second := r.ask("POST", form, me, guess), r.ask("POST", form, me, guess); first != 200 || second != 429 {
		t.Errorf("after ten minutes: %d, %d", first, second)
	}
	for _, text := range r.said {
		if strings.Contains(text, me) || strings.Contains(text, "alex") {
			t.Errorf("the log names someone: %s", text)
		}
	}
}

func TestAnIPv6HomeCountsAsOneVisitor(t *testing.T) {
	r := newRig(t)
	for i := range secretBurst {
		r.ask("POST", form, "2001:db8:1:2::"+string(rune('a'+i%6)), "password=x")
	}
	if got := r.ask("POST", form, "2001:db8:1:2:ffff::1", "password=x"); got != 429 {
		t.Errorf("another address of the same home: %d", got)
	}
	if got := r.ask("POST", form, "2001:db8:1:3::1", "password=x"); got != 200 {
		t.Errorf("another home: %d", got)
	}
	if home(netip.MustParseAddr("::ffff:198.51.100.7")) != home(netip.MustParseAddr(me)) {
		t.Error("one IPv4 address in two notations")
	}
}

func TestOddRequestsAreRefused(t *testing.T) {
	r := newRig(t)
	const token = "/realms/personal/protocol/openid-connect/token"
	for name, got := range map[string]int{
		"a password grant":       r.ask("POST", token, me, "grant_type=password&username=alex"),
		"a second grant type":    r.ask("POST", token, me, "grant_type=refresh_token&grant_type=password"),
		"a broken form":          r.ask("POST", form, me, "a=%zz"),
		"a semicolon":            r.ask("POST", form, me, "a=b;password=x"),
		"JSON":                   r.ask("POST", form, me, `{"password":"x"}`, "Content-Type", "application/json"),
		"a form with file parts": r.ask("POST", form, me, "x", "Content-Type", "multipart/form-data; boundary=x"),
		"no type":                r.ask("POST", form, me, "password=x", "Content-Type", ""),
	} {
		if got != 400 {
			t.Errorf("%s: %d", name, got)
		}
	}
	if got := r.ask("POST", form, me, strings.Repeat("a", maxBody+1)); got != 413 {
		t.Errorf("large: %d", got)
	}
	if len(r.seen) != 0 {
		t.Fatal("a refused request reached Identity")
	}
	if got := r.ask("POST", token, me, "grant_type=authorization_code&code=x"); got != 200 {
		t.Errorf("a code: %d", got)
	}
}

func TestAFloodIsLimited(t *testing.T) {
	r := newRig(t)
	for range requestBurst {
		r.ask("GET", form, me, "")
	}
	if got := r.ask("GET", form, me, ""); got != 429 {
		t.Errorf("flood: %d", got)
	}
	r.clock = r.clock.Add(requestRefill)
	if got := r.ask("GET", form, me, ""); got != 200 {
		t.Errorf("later: %d", got)
	}
	for range maxOpen {
		r.open <- struct{}{}
	}
	if got := r.ask("GET", form, "198.51.100.8", ""); got != 503 {
		t.Errorf("too many at once: %d", got)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	a, now := newAllowance(2, time.Minute), time.Unix(1_800_000_000, 0)
	number := func(i int) netip.Prefix {
		return home(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	for i := range maxVisitors {
		a.spend(number(i), now)
	}
	if !a.spend(number(maxVisitors), now) || !a.spend(number(maxVisitors+1), now) || a.spend(number(maxVisitors+2), now) {
		t.Error("newcomers must share one allowance while the list is full")
	}
	if len(a.visitor) != maxVisitors+1 {
		t.Error(len(a.visitor))
	}
	if now = now.Add(time.Hour); !a.spend(number(maxVisitors+3), now) || len(a.visitor) != 1 {
		t.Errorf("the list was not cleared: %d", len(a.visitor))
	}
	if now = now.Add(-2 * time.Hour); !a.spend(number(maxVisitors+3), now) || a.spend(number(maxVisitors+3), now) {
		t.Error("a clock that moves back must add nothing")
	}
}

func TestIdentityIsDown(t *testing.T) {
	r := newRig(t)
	nowhere, _ := url.Parse("http://127.0.0.1:1")
	r.entrance = newEntrance("identity.example.org", "personal", nowhere)
	if got := r.ask("GET", form, me, ""); got != 502 {
		t.Errorf("down: %d", got)
	}
}

func TestASignInUnderWaySurvivesAClosedBrowser(t *testing.T) {
	sent := []string{
		"AUTH_SESSION_ID=abc.def;Version=1;Path=/realms/personal/;Secure;HttpOnly;SameSite=None",
		"KC_RESTART=ghi;Version=1;Path=/realms/personal/;Secure;HttpOnly;SameSite=None",
		"KC_AUTH_SESSION_HASH=jkl;Version=1;Path=/realms/personal/;Max-Age=60;Secure;SameSite=None",
		"KC_RESTART=;Version=1;Path=/realms/personal/;Max-Age=0;Secure;HttpOnly;SameSite=None",
		"KEYCLOAK_IDENTITY=mno;Version=1;Path=/realms/personal/;Secure;HttpOnly;SameSite=None",
		"KEYCLOAK_SESSION=pqr;Version=1;Path=/realms/personal/;Max-Age=36000;Secure;SameSite=None",
		"AUTH_SESSION_ID=;Expires=Thu, 01 Jan 1970 00:00:10 GMT;Path=/realms/personal/",
	}
	want := append([]string{}, sent...)
	want[0] += ";Max-Age=1800"
	want[1] += ";Max-Age=1800"
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, line := range sent {
			w.Header().Add("Set-Cookie", line)
		}
	}))
	defer identity.Close()
	at, _ := url.Parse(identity.URL)
	q := httptest.NewRequest("GET", "http://web/realms/personal/login-actions/authenticate", nil)
	q.Header.Set("X-Forwarded-For", me)
	w := httptest.NewRecorder()
	newEntrance("identity.example.org", "personal", at).ServeHTTP(w, q)
	if got := w.Header()["Set-Cookie"]; !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}
