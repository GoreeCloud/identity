// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const testApps = `[{"client":"files-app","title":"Files","about":"Your files","icon":"drive","url":"https://files.example.org/","roles":["filesUser"],"on_phone":["files-android"]},
	{"client":"notes-android","title":"Notes","about":"Your notes","icon":"notify","phone":true}]`

// engine answers the way Identity's account interface does.
type engine struct {
	mu       sync.Mutex
	passkeys []string
	codes    int
	calls    []string
	last     *http.Request
	refuse   int
	more     string // More about the person.
}

func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	what := strings.TrimPrefix(r.URL.Path, "/realms/personal/account")
	e.calls, e.last = append(e.calls, r.Method+" "+what), r
	if e.refuse != 0 {
		w.WriteHeader(e.refuse)
		return
	}
	switch {
	case r.Method == "DELETE" && strings.HasPrefix(what, "/credentials/"):
		for i, id := range e.passkeys {
			if what == "/credentials/"+id {
				e.passkeys = append(e.passkeys[:i], e.passkeys[i+1:]...)
			}
		}
	case r.Method == "DELETE":
		w.WriteHeader(http.StatusNoContent)
	case what == "/":
		more := e.more
		if more != "" {
			more = "," + more
		}
		fmt.Fprint(w, `{"username":"alex","firstName":"Alex","lastName":"Made-Up","email":"alex@example.invalid","attributes":{"secret":["x"]`+more+`}}`)
	case what == "/credentials":
		held := []string{}
		for i, id := range e.passkeys {
			held = append(held, fmt.Sprintf(`{"credential":{"id":%q,"userLabel":"Phone %d","createdDate":%d}}`, id, i, 1000*(i+1)))
		}
		fmt.Fprintf(w, `[{"type":"password","userCredentialMetadatas":[{"credential":{"id":"password-1","createdDate":5000}}]},
			{"type":"webauthn-passwordless","userCredentialMetadatas":[%s]},
			{"type":"recovery-authn-codes","userCredentialMetadatas":[{"credential":{"id":"codes-111","credentialData":"{\"remainingCodes\":%d,\"totalCodes\":12}"}}]}]`, strings.Join(held, ","), e.codes)
	case what == "/sessions/devices":
		fmt.Fprint(w, `[{"os":"Android","sessions":[
			{"id":"phone-session","ipAddress":"203.0.113.9","lastAccess":900,"browser":"Chrome Mobile/140","clients":[{"clientId":"notes-android"}]},
			{"id":"files-session","lastAccess":800,"browser":"Other","clients":[{"clientId":"files-android"}]},
			{"id":"old-browser","ipAddress":"203.0.113.9","lastAccess":100,"browser":"Chrome Mobile/140","clients":[{"clientId":"files-app"},{"clientId":"identity-page"}]}]},
			{"os":"Linux","current":true,"sessions":[{"id":"this-browser","current":true,"lastAccess":500,"browser":"Firefox/145","clients":[{"clientId":"identity-account"},{"clientId":"files-app"}]}]}]`)
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

type page struct {
	*rig
	engine *engine
	own    *account
}

func newPage(t *testing.T) *page {
	e := &engine{passkeys: []string{"passkey-one", "passkey-two"}, codes: 11}
	server := httptest.NewServer(e)
	t.Cleanup(server.Close)
	at, _ := url.Parse(server.URL)
	r := newRig(t)
	own, err := newAccount("identity.example.org", "personal", "owner@example.invalid", testApps, at)
	if err != nil {
		t.Fatal(err)
	}
	own.now = r.now
	r.account = own
	return &page{r, e, own}
}

func (p *page) token(change map[string]any) string {
	claims := map[string]any{"azp": accountClient, "auth_time": p.clock.Unix() - 60, "resource_access": map[string]any{"files-app": map[string]any{"roles": []string{"filesUser"}}}}
	for name, value := range change {
		claims[name] = value
	}
	body, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
}

func (p *page) call(method, action, token, body string, headers ...string) *httptest.ResponseRecorder {
	q := httptest.NewRequest(method, "http://web/account/api/"+action, strings.NewReader(body))
	q.Header.Set("X-Forwarded-For", me)
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		q.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		q.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, q)
	return w
}

func TestAccountShowsOnlyWhatThePageNeeds(t *testing.T) {
	p := newPage(t)
	w := p.call("GET", "me", p.token(nil), "", "X-Forwarded-Host", "evil.example")
	var got struct {
		Username, Name, Email, Contact string
		Ways                           waysIn
		Sessions                       []session
		Apps                           []myApp
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if got.Username != "alex" || got.Name != "Alex Made-Up" || got.Contact != "owner@example.invalid" || got.Ways.Codes != 11 || got.Ways.Password != 5000 || len(got.Ways.Passkeys) != 2 {
		t.Errorf("%+v", got)
	}
	titles := []string{}
	for _, s := range got.Sessions {
		titles = append(titles, fmt.Sprintf("%s|%s|%v", s.Title, strings.Join(s.Apps, ","), s.Here))
	}
	if want := "Firefox on Linux|Files|true; Notes on Android||false; Files on Android||false; Chrome on Android|Files|false"; strings.Join(titles, "; ") != want {
		t.Errorf("sessions: %v", titles)
	}
	if len(got.Apps) != 2 || got.Apps[0].URL != "https://files.example.org/" || got.Apps[1].URL != "" {
		t.Errorf("apps: %+v", got.Apps)
	}
	for _, private := range []string{"203.0.113.9", "secret", "credentialData", "identity-page"} {
		if strings.Contains(w.Body.String(), private) {
			t.Errorf("the answer holds %q", private)
		}
	}
	if p.engine.last.Host != "identity.example.org" || p.engine.last.Header.Get("X-Forwarded-Host") != "identity.example.org" || p.engine.last.Header.Get("X-Forwarded-For") != me {
		t.Error("Identity was not asked as the entrance asks", p.engine.last.Header)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error(w.Header())
	}
	if w := p.call("GET", "me", p.token(map[string]any{"resource_access": nil}), ""); strings.Contains(w.Body.String(), "Your files") {
		t.Error("an app without permission is shown")
	}
}

func TestAccountRefusals(t *testing.T) {
	p := newPage(t)
	good, id := p.token(nil), `{"id":"passkey-one"}`
	for name, c := range map[string]struct {
		method, action, token, body string
		status                      int
	}{
		"no token": {"GET", "me", "", "", 401}, "not a token": {"GET", "me", "abc", "", 401}, "another app's token": {"GET", "me", p.token(map[string]any{"azp": "files-app"}), "", 401},
		"broken content": {"GET", "me", "e30.%%%.x", "", 401}, "a huge token": {"GET", "me", strings.Repeat("a", 9000), "", 401},
		"reading by a change": {"POST", "me", good, id, 404}, "a change by reading": {"GET", "remove-passkey", good, "", 400}, "unknown": {"POST", "delete-account", good, id, 404},
		"nothing named": {"POST", "sign-out", good, `{}`, 400}, "a way out of the address": {"POST", "sign-out", good, `{"id":"../../../admin/realms"}`, 400},
		"another way out": {"POST", "remove-passkey", good, `{"id":"x%2f..%2fy"}`, 400}, "more than asked": {"POST", "sign-out", good, `{"id":"this-browser","all":true}`, 400},
		"another method": {"DELETE", "sign-out", good, id, 400}, "not JSON": {"POST", "sign-out", good, `id=this-browser`, 400},
	} {
		if w := p.call(c.method, c.action, c.token, c.body); w.Code != c.status {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// A form on another site can send this without asking first.
	if w := p.call("POST", "sign-out-others", good, `{}`, "Content-Type", "text/plain"); w.Code != 400 {
		t.Error("a simple form was accepted")
	}
	if len(p.engine.calls) != 0 {
		t.Error("a refused request reached Identity", p.engine.calls)
	}
	p.engine.refuse = 401
	for _, c := range [][3]string{{"GET", "me", ""}, {"POST", "remove-passkey", id}, {"POST", "sign-out-others", `{}`}} {
		if w := p.call(c[0], c[1], good, c[2]); w.Code != 401 {
			t.Errorf("Identity refused the token, but %s answered %d", c[1], w.Code)
		}
	}
	p.engine.refuse = 500
	if w := p.call("GET", "me", good, ""); w.Code != 503 {
		t.Error(w.Code)
	}
}

func TestRemovingAPasskey(t *testing.T) {
	p := newPage(t)
	old := p.token(map[string]any{"auth_time": p.clock.Unix() - 3600})
	if w := p.call("POST", "remove-passkey", old, `{"id":"passkey-one"}`); w.Code != 403 || !strings.Contains(w.Body.String(), "sign-in-again") {
		t.Error("an old sign-in was enough", w.Code)
	}
	if w := p.call("POST", "remove-passkey", p.token(map[string]any{"auth_time": nil}), `{"id":"passkey-one"}`); w.Code != 403 {
		t.Error("a token without a time was enough", w.Code)
	}
	// The password and somebody else's passkey are not in the list.
	for _, id := range []string{"password-1", "passkey-of-blair"} {
		if w := p.call("POST", "remove-passkey", p.token(nil), `{"id":"`+id+`"}`); w.Code != 404 {
			t.Error(id, w.Code)
		}
	}
	if len(p.engine.passkeys) != 2 {
		t.Fatal("removed too early")
	}
	if w := p.call("POST", "remove-passkey", p.token(nil), `{"id":"passkey-one"}`); w.Code != 204 || len(p.engine.passkeys) != 1 {
		t.Error(w.Code, p.engine.passkeys)
	}
	if last := p.engine.calls[len(p.engine.calls)-1]; last != "DELETE /sessions" {
		t.Error("the other devices are still signed in:", last)
	}
	p.engine.codes = 0
	if w := p.call("POST", "remove-passkey", p.token(nil), `{"id":"passkey-two"}`); w.Code != 409 || len(p.engine.passkeys) != 1 {
		t.Error("the last way in was removed", w.Code)
	}
	p.engine.codes = 1
	if w := p.call("POST", "remove-passkey", p.token(nil), `{"id":"passkey-two"}`); w.Code != 204 {
		t.Error(w.Code)
	}
}

// Without codes, two requests at the same moment must leave one passkey.
func TestTwoRemovalsAtOnce(t *testing.T) {
	p := newPage(t)
	p.engine.codes = 0
	var both sync.WaitGroup
	for _, id := range []string{"passkey-one", "passkey-two"} {
		both.Add(1)
		go func() {
			defer both.Done()
			p.call("POST", "remove-passkey", p.token(nil), `{"id":"`+id+`"}`)
		}()
	}
	both.Wait()
	if len(p.engine.passkeys) != 1 {
		t.Error(p.engine.passkeys)
	}
}

func TestAccountFiles(t *testing.T) {
	p := newPage(t)
	for at, kind := range map[string]string{"/account/": "text/html", "/account/app.js": "text/javascript", "/account/app.css": "text/css", "/favicon.ico": "image/x-icon", "/icon-192.png": "image/png",
		"/apple-touch-icon.png": "image/png", "/icon-maskable-512.png": "image/png", "/icon-one-color.svg": "image/svg+xml", "/manifest.webmanifest": "application/manifest+json", "/account/icons/drive.svg": "image/svg+xml"} {
		q := httptest.NewRequest("GET", "http://web"+at, nil)
		q.Header.Set("X-Forwarded-For", me)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, q)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), kind) || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") == "" {
			t.Error(at, w.Code, w.Header())
		}
		if at == "/account/" {
			policy, body := w.Header().Get("Content-Security-Policy"), w.Body.String()
			if strings.Contains(policy, "unsafe") || !strings.Contains(policy, "default-src 'none'") || !strings.Contains(body, `data-space="/realms/personal"`) || strings.Contains(body, "@") {
				t.Error(policy, body)
			}
		}
	}
	for at, status := range map[string]int{"/account": 302, "/account/account.go": 404, "/account/../main.go": 404, "/account/icons/": 404, "/account/icons": 404, "/account/%61pp.js": 404, "/accounts": 404, "/account/index.html/": 404} {
		if got := p.ask("GET", at, me, ""); got != status {
			t.Error(at, got)
		}
	}
	if got := p.ask("POST", "/account/", me, "x=y"); got != 405 {
		t.Error(got)
	}
	// Services have no business here, and neither has a request around the web server.
	if got := newRigAt(t, newServiceDoor).ask("GET", "/account/", service, ""); got != 404 {
		t.Error(got)
	}
	if got := p.ask("GET", "/account/", "", ""); got != 400 {
		t.Error(got)
	}
	if len(p.seen) != 0 {
		t.Error("a file was asked from Identity")
	}
}

func TestAccountIsLimited(t *testing.T) {
	p, refused := newPage(t), 0
	for range requestBurst + 50 {
		if p.call("GET", "me", "abc", "").Code == 429 {
			refused++
		}
	}
	if refused != 50 {
		t.Error(refused)
	}
	p.clock = p.clock.Add(time.Minute)
	if w := p.call("GET", "me", p.token(nil), ""); w.Code != 200 {
		t.Error(w.Code)
	}
}
