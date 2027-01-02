// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// office answers the way Identity's administration interface does, for made-up people.
type office struct {
	without     map[string]bool // Apps that are not registered now.
	mu          sync.Mutex
	people      map[string]map[string]any
	held        map[string][]map[string]any
	roles       map[string][]string // By person and client.
	sessions    map[string][]string
	events      []map[string]any
	calls       []string
	nonce       string
	silent      bool
	forgets     bool // Drops what an account may hold beside the name, as without the approved profile.
	at          time.Time
	afterCreate func() // pause the synthetic engine after its write, before responding
}

const alex, sam = "alex-0000-0000", "sam-00000-00000"

func (o *office) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.silent {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	answer := func(what any) { json.NewEncoder(w).Encode(what) }
	if r.URL.Path == "/realms/personal/protocol/openid-connect/token" {
		r.ParseForm()
		if r.Form.Get("client_assertion") == "" || r.Form.Has("client_secret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Form.Get("grant_type") == "client_credentials" {
			answer(map[string]any{"access_token": "keeper", "expires_in": 300})
			return
		}
		who, _, _ := strings.Cut(r.Form.Get("code"), "/")
		claims, _ := json.Marshal(map[string]any{"iss": "https://identity.example.org/realms/personal", "aud": adminClient, "sub": who, "sid": "sitting-" + who, "nonce": o.nonce, "exp": o.at.Add(time.Minute).Unix()})
		answer(map[string]any{"id_token": "e30." + plainText.EncodeToString(claims) + ".x"})
		return
	}
	if r.URL.Path == "/realms/personal/protocol/openid-connect/userinfo" {
		var claims struct {
			ID string `json:"sub"`
		}
		_, text, _ := strings.Cut(r.Header.Get("Authorization"), ".")
		text, _, _ = strings.Cut(text, ".")
		body, _ := plainText.DecodeString(text)
		if json.Unmarshal(body, &claims); o.people[claims.ID] == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		answer(map[string]string{"sub": claims.ID})
		return
	}
	if r.Header.Get("Authorization") != "Bearer keeper" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/admin/realms/personal")
	if r.Method != http.MethodGet {
		o.calls = append(o.calls, r.Method+" "+path)
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/clients" && o.without[r.URL.Query().Get("clientId")]:
		answer([]any{})
	case len(parts) > 4 && parts[2] == "role-mappings" && o.without[strings.TrimPrefix(parts[4], "id-of-")]:
		w.WriteHeader(http.StatusNotFound)
	case path == "/clients":
		answer([]any{map[string]string{"id": "id-of-" + r.URL.Query().Get("clientId")}})
	case path == "/clients/id-of-news-app/roles":
		answer([]any{map[string]string{"name": "identityUse"}})
	case parts[0] == "clients":
		answer([]any{map[string]string{"name": "filesUser"}, map[string]string{"name": "filesAdmin"}})
	case path == "/events":
		types, user := r.URL.Query()["type"], r.URL.Query().Get("user")
		found := []map[string]any{}
		for _, one := range slices.Backward(o.events) {
			if slices.Contains(types, one["type"].(string)) && (user == "" || one["userId"] == user) {
				found = append(found, one)
			}
		}
		if r.URL.Query().Get("first") != "0" {
			found = nil
		}
		answer(found)
	case path == "/users" && r.Method == http.MethodPost:
		var one map[string]any
		json.NewDecoder(r.Body).Decode(&one)
		for _, other := range o.people {
			if other["username"] == one["username"] {
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		id := "new-" + one["username"].(string) + "-0000"
		o.held[id] = []map[string]any{{"id": "first-word", "type": "password", "createdDate": o.at.UnixMilli()}}
		one["id"], one["requiredActions"] = id, []string{"UPDATE_PASSWORD", "passkey-step", "codes-step"}
		o.people[id] = one
		if o.afterCreate != nil {
			wait := o.afterCreate
			o.mu.Unlock()
			wait()
			o.mu.Lock()
		}
		w.WriteHeader(http.StatusCreated)
	case path == "/users":
		list := []map[string]any{}
		for _, one := range o.people {
			if name := r.URL.Query().Get("username"); name == "" || name == one["username"] {
				list = append(list, one)
			}
		}
		if first := r.URL.Query().Get("first"); first != "" && first != "0" {
			list = nil
		}
		answer(list)
	case parts[0] == "attack-detection":
		answer(map[string]any{"disabled": false})
	case o.people[parts[1]] == nil:
		w.WriteHeader(http.StatusNotFound)
	case len(parts) == 2 && r.Method == http.MethodPut:
		var one map[string]any
		json.NewDecoder(r.Body).Decode(&one)
		if o.forgets {
			delete(one, "attributes")
		}
		o.people[parts[1]] = one
	case len(parts) == 2:
		answer(o.people[parts[1]])
	case parts[2] == "credentials" && r.Method == http.MethodDelete:
		o.held[parts[1]] = slices.DeleteFunc(o.held[parts[1]], func(c map[string]any) bool { return c["id"] == parts[3] })
	case parts[2] == "credentials":
		answer(o.held[parts[1]])
	case parts[2] == "reset-password":
		o.held[parts[1]] = append(o.held[parts[1]], map[string]any{"id": "again", "type": "password", "createdDate": o.at.UnixMilli()})
	case parts[2] == "logout":
		o.sessions[parts[1]] = nil
	case parts[2] == "sessions":
		list := []map[string]any{}
		for _, id := range o.sessions[parts[1]] {
			list = append(list, map[string]any{"id": id})
		}
		answer(list)
	case parts[2] == "role-mappings":
		key := parts[1] + " " + parts[4]
		var given []map[string]string
		json.NewDecoder(r.Body).Decode(&given)
		for _, one := range given {
			if r.Method == http.MethodPost {
				o.roles[key] = append(o.roles[key], one["name"])
			} else {
				o.roles[key] = slices.DeleteFunc(o.roles[key], func(name string) bool { return name == one["name"] })
			}
		}
		list := []map[string]string{}
		for _, name := range o.roles[key] {
			list = append(list, map[string]string{"name": name})
		}
		answer(list)
	default:
		answer([]any{})
	}
}

func (o *office) happened(kind, who, credential string, at time.Time, more map[string]string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	details := map[string]string{"credential_type": credential, "code_id": "sitting-" + who}
	for name, value := range more {
		details[name] = value
	}
	o.events = append(o.events, map[string]any{"id": fmt.Sprint("event-", len(o.events)), "time": at.UnixMilli(), "type": kind, "userId": who, "clientId": "identity-account", "ipAddress": "203.0.113.24", "details": details})
}

type desk struct {
	*testing.T
	office *office
	admin  *admin
	cookie string
	sent   string // The cookie that begins a sign-in.
}

func newDesk(t *testing.T) *desk {
	o := &office{at: time.Now(), people: map[string]map[string]any{
		alex: {"id": alex, "username": "alex", "firstName": "Alex", "lastName": "Morgan", "email": "alex@example.org", "enabled": true},
		sam:  {"id": sam, "username": "sam", "firstName": "Sam", "lastName": "Morgan", "email": "sam@example.org", "enabled": true}},
		held: map[string][]map[string]any{}, roles: map[string][]string{alex + " id-of-" + adminClient: {adminRole}}, sessions: map[string][]string{alex: {"sitting-" + alex}, sam: {"sitting-" + sam}}}
	for _, who := range []string{alex, sam} {
		o.held[who] = []map[string]any{{"id": "word-" + who, "type": "password", "createdDate": 1000}, {"id": "key-" + who, "type": passkeyType, "userLabel": "Phone", "createdDate": 1000},
			{"id": "codes-" + who, "type": codesType, "createdDate": 1000, "credentialData": `{"remainingCodes":11}`}}
	}
	o.happened("LOGIN", alex, passkeyType, o.at, nil)
	server := httptest.NewServer(o)
	t.Cleanup(server.Close)
	at, _ := url.Parse(server.URL)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	folder := t.TempDir()
	os.Mkdir(filepath.Join(folder, "wishes"), 0o700)
	os.Mkdir(filepath.Join(folder, "by-hand"), 0o700)
	now := func() time.Time { return o.at }
	written, err := openRecord(folder, now)
	if err != nil {
		t.Fatal(err)
	}
	a := &admin{host: "admin.example.org", near: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, engine: newEngine("identity.example.org", "personal", keeperClient, at, key), record: written,
		apps:  []offered{{Name: "files", Title: "Files", Client: "files-app", Roles: map[string]string{"user": "filesUser", "admin": "filesAdmin"}}},
		steps: []string{"passkey-step", "codes-step"}, days: 3, folder: folder, now: now, tries: map[string]try{}, sessions: map[[32]byte]*sittingHere{}, requests: newAllowance(3000, time.Millisecond), clients: map[string]string{}}
	return &desk{T: t, office: o, admin: a}
}

func (d *desk) ask(method, path, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	d.Helper()
	r := httptest.NewRequest(method, "https://admin.example.org"+path, strings.NewReader(body))
	r.Header.Set("X-Forwarded-For", "100.64.0.7")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://admin.example.org")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if d.cookie != "" {
		r.AddCookie(&http.Cookie{Name: adminCookie, Value: d.cookie})
	}
	if d.sent != "" {
		r.AddCookie(&http.Cookie{Name: tryCookie, Value: d.sent})
	}
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	d.admin.ServeHTTP(w, r)
	for _, one := range w.Result().Cookies() {
		if !one.Secure || !one.HttpOnly || one.Path != "/" || !strings.HasPrefix(one.Name, "__Host-") {
			d.Error("a weak cookie:", one)
		}
		switch one.Name {
		case adminCookie:
			d.cookie = one.Value
		case tryCookie:
			d.sent = one.Value
		}
	}
	return w
}

// signIn goes to Identity and comes back as this person. It returns where the browser ends.
func (d *desk) signIn(who string) string {
	d.Helper()
	to, _ := url.Parse(d.ask("GET", "/sign-in?to=changes", "", nil).Header().Get("Location"))
	if to.Host != "identity.example.org" || to.Query().Get("code_challenge_method") != "S256" || to.Query().Get("state") != d.sent {
		d.Fatal("wrong way to Identity:", to)
	}
	d.office.nonce = to.Query().Get("nonce")
	return d.ask("GET", "/signed-in?"+url.Values{"code": {who + "/1"}, "state": {to.Query().Get("state")}}.Encode(), "", nil).Header().Get("Location")
}

func (d *desk) want(status int, reason string, w *httptest.ResponseRecorder) {
	d.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), reason) {
		d.Errorf("got %d %s, want %d %s", w.Code, w.Body, status, reason)
	}
}

func (d *desk) kinds() (list []string) {
	for _, one := range d.admin.record.all() {
		list = append(list, one.Kind+" "+one.By)
	}
	return list
}

func TestOnlyAnAdministratorWithAPasskeyOnThePrivateNetworkGetsIn(t *testing.T) {
	d := newDesk(t)
	d.want(401, "sign-in", d.ask("GET", "/api/everything", "", nil))
	if at := d.signIn(sam); at != "/signed-out#not-allowed" || d.cookie != "" {
		t.Error("an ordinary person came to", at)
	}
	if at := d.signIn(alex); at != "/#changes" || len(d.cookie) != 43 {
		t.Error("the administrator came to", at)
	}
	d.want(200, `"username":"sam"`, d.ask("GET", "/api/everything", "", nil))
	for name, change := range map[string]func(*http.Request){
		"from outside":              func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.9") },
		"with a claimed address":    func(r *http.Request) { r.Header.Set("X-Forwarded-For", "100.64.0.7, 203.0.113.9") },
		"without the web server":    func(r *http.Request) { r.Header.Del("X-Forwarded-For") },
		"under another name":        func(r *http.Request) { r.Host = "identity.example.org" },
		"with somebody's old visit": func(r *http.Request) { r.Header.Set("Cookie", adminCookie+"="+strings.Repeat("a", 43)) },
	} {
		kept := d.cookie
		if w := d.ask("GET", "/api/everything", "", change); w.Code < 400 {
			t.Error(name, w.Code)
		}
		d.cookie = kept
	}
	// A session that began with a password and a code is not enough.
	d.office.happened("LOGIN", alex, codesType, d.office.at.Add(time.Second), nil)
	d.office.at = d.office.at.Add(stillFor + time.Second)
	d.want(403, "passkey", d.ask("GET", "/api/everything", "", nil))
	if at := d.signIn(alex); at != "/signed-out#passkey" {
		t.Error("without a passkey, the browser came to", at)
	}
	// Setting up a passkey is not a sign-in with it.
	d.office.happened("LOGIN", alex, passkeyType, d.office.at, map[string]string{"custom_required_action": "webauthn-register-passwordless"})
	if at := d.signIn(alex); at != "/signed-out#passkey" {
		t.Error("with a passkey only just made, the browser came to", at)
	}
	// Whoever has none is told so. That is no way to ask about somebody else's account.
	keys := d.office.held[alex]
	d.office.held[alex] = nil
	if at := d.signIn(alex); at != "/signed-out#no-passkey" {
		t.Error("with no passkey at all, the browser came to", at)
	}
	d.office.held[sam] = nil
	if at := d.signIn(sam); at != "/signed-out#not-allowed" {
		t.Error("an ordinary person without a passkey came to", at)
	}
	d.office.held[alex] = keys
}

// The page for people without a passkey can lead through making one. That alone opens nothing.
func TestMakingAPasskeyOnTheWayOpensNothing(t *testing.T) {
	d := newDesk(t)
	d.office.happened("LOGIN", alex, codesType, d.office.at.Add(time.Second), nil)
	d.office.at = d.office.at.Add(2 * time.Second)
	back := func(ask, result string) string {
		to, _ := url.Parse(d.ask("GET", ask, "", nil).Header().Get("Location"))
		if want := map[bool]string{true: "webauthn-register-passwordless"}[strings.Contains(ask, "add")]; to.Query().Get("kc_action") != want {
			t.Fatal(ask, "led to the step", to.Query().Get("kc_action"))
		}
		d.office.nonce = to.Query().Get("nonce")
		query := url.Values{"code": {alex + "/1"}, "state": {d.sent}}
		if result != "" {
			query.Set("kc_action_status", result)
		}
		return d.ask("GET", "/signed-in?"+query.Encode(), "", nil).Header().Get("Location")
	}
	for _, c := range [][3]string{{"/sign-in?add=1", "success", "passkey-ready"}, {"/sign-in?add=1", "cancelled", "passkey"}, {"/sign-in?add=1", "", "passkey"}, {"/sign-in", "success", "passkey"}} {
		if at := back(c[0], c[1]); at != "/signed-out#"+c[2] || d.cookie != "" {
			t.Errorf("%s %s came to %s", c[0], c[1], at)
		}
		d.want(401, "sign-in", d.ask("GET", "/api/everything", "", nil))
	}
}

func TestASessionEndsWithTheSignInAndTheRole(t *testing.T) {
	for name, change := range map[string]func(*office){
		"signed out everywhere": func(o *office) { o.sessions[alex] = nil },
		"role taken away":       func(o *office) { o.roles[alex+" id-of-"+adminClient] = nil },
		"account closed":        func(o *office) { o.people[alex]["enabled"] = false },
		"account deleted":       func(o *office) { delete(o.people, alex) },
		"half an hour idle":     func(o *office) { o.at = o.at.Add(adminIdle + time.Second) },
	} {
		d := newDesk(t)
		d.signIn(alex)
		change(d.office)
		d.office.at = d.office.at.Add(time.Second)
		if w := d.ask("POST", "/api/sign-out", `{"id":"`+sam+`"}`, nil); w.Code != 401 && w.Code != 403 {
			t.Error(name, w.Code, w.Body)
		}
		if len(d.office.calls) != 0 {
			t.Error(name, "changed something:", d.office.calls)
		}
	}
}

func TestAnotherWebsiteCannotActForTheAdministrator(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	for name, change := range map[string]func(*http.Request){
		"another app of the family": func(r *http.Request) {
			r.Header.Set("Origin", "https://files.example.org")
			r.Header.Set("Sec-Fetch-Site", "same-site")
		},
		"a form":            func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
		"an old browser":    func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") },
		"without an origin": func(r *http.Request) { r.Header.Del("Origin") },
	} {
		if w := d.ask("POST", "/api/start-over", `{"id":"`+sam+`","sure":true}`, change); w.Code != 400 {
			t.Error(name, w.Code)
		}
	}
	d.want(404, "not-found", d.ask("GET", "/api/start-over?id="+sam, "", nil))
	d.want(400, "request", d.ask("POST", "/api/start-over", `{"id":"`+sam+`","sure":true,"admin":true}`, nil))
	d.want(400, "request", d.ask("POST", "/api/start-over", `{"id":"`+sam+`"}`, nil))
	d.want(404, "not-found", d.ask("POST", "/api/administrator", `{}`, nil))
	if len(d.office.calls) != 0 {
		t.Error("something changed:", d.office.calls)
	}
	// Nobody can use a finished sign-in again, not even with its cookie.
	to, _ := url.Parse(d.ask("GET", "/sign-in", "", nil).Header().Get("Location"))
	d.office.nonce = to.Query().Get("nonce")
	kept := d.sent
	for i, want := range []string{"/", "/signed-out#unfinished"} {
		d.sent = kept
		if at := d.ask("GET", "/signed-in?code="+alex+"/1&state="+kept, "", nil).Header().Get("Location"); at != want {
			t.Error("try", i, "came to", at)
		}
	}
	// A sign-in works only in the browser that began it, and once.
	state := d.sent
	if w := d.ask("GET", "/signed-in?code="+alex+"/1&state="+strings.Repeat("b", 43), "", nil); w.Header().Get("Location") != "/signed-out#unfinished" {
		t.Error("a foreign sign-in was accepted", state, w.Header())
	}
}

func TestHeavyStepsNeedAFreshPasskey(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.office.at = d.office.at.Add(adminFresh + time.Second)
	for _, one := range []string{"add", "app", "lost", "start-over", "protect", "contact"} {
		d.want(403, "sign-in-again", d.ask("POST", "/api/"+one, `{}`, nil))
	}
	d.want(200, "true", d.ask("POST", "/api/sign-out", `{"id":"`+sam+`"}`, nil))
}

func TestAnAppThatIsNotHere(t *testing.T) {
	d := newDesk(t)
	d.admin.apps = append(d.admin.apps, offered{Name: "news", Title: "News", Client: "news-app", Roles: map[string]string{"user": "identityUse"}})
	d.office.without = map[string]bool{"news-app": true}
	d.signIn(alex)
	look := func(wanted bool) {
		t.Helper()
		w := d.ask("GET", "/api/everything", "", nil)
		d.want(200, `"title":"Files"`, w)
		if strings.Contains(w.Body.String(), `"title":"News"`) != wanted || strings.Contains(w.Body.String(), `"news":""`) != wanted {
			t.Fatal("News: wanted ", wanted, w.Body.String())
		}
	}
	look(false)
	// It registers itself and goes again while this program runs.
	delete(d.office.without, "news-app")
	look(true)
	d.office.without["news-app"] = true
	look(false)
}

func TestPerPersonAppAccess(t *testing.T) {
	d := newDesk(t)
	d.admin.apps = append(d.admin.apps, offered{Name: "news", Title: "News", Client: "news-app", Roles: map[string]string{"user": "identityUse"}})
	d.signIn(alex)
	d.want(400, "request", d.ask("POST", "/api/add", `{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org","apps":{"news":"admin"}}`, nil))
	d.want(200, "robin", d.ask("POST", "/api/add", `{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org","apps":{"news":"user"}}`, nil))
	key := "new-robin-0000 id-of-news-app"
	if !slices.Equal(d.office.roles[key], []string{"identityUse"}) || len(d.office.roles["new-robin-0000 id-of-files-app"]) != 0 {
		t.Fatal("grants were not limited to the selected app")
	}
	d.want(400, "request", d.ask("POST", "/api/app", `{"id":"new-robin-0000","app":"news","as":"admin"}`, nil))
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"new-robin-0000","app":"news","as":""}`, nil))
	if len(d.office.roles[key]) != 0 {
		t.Fatal("revocation failed")
	}
}

func TestAddingAPerson(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	for _, bad := range []string{`{"username":"Robin","first":"Robin","last":"Morgan","email":"robin@example.org"}`, `{"username":"robin","first":"<b>","last":"Morgan","email":"robin@example.org"}`,
		`{"username":"robin","first":"Robin","last":"Morgan","email":"robin"}`, `{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org","apps":{"other":"user"}}`,
		`{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org","apps":{"files":"owner"}}`} {
		d.want(400, "request", d.ask("POST", "/api/add", bad, nil))
	}
	d.want(409, "taken", d.ask("POST", "/api/add", `{"username":"sam","first":"Robin","last":"Morgan","email":"robin@example.org"}`, nil))
	w := d.ask("POST", "/api/add", `{"username":"robin","first":"Robin","last":"O'Neil","email":"robin@example.org","apps":{"files":"user"}}`, nil)
	var got struct{ Password, Username, Address string }
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || len(got.Password) != 24 || got.Username != "robin" || got.Address != "identity.example.org" {
		t.Fatal(w.Code, w.Body)
	}
	if roles := d.office.roles["new-robin-0000 id-of-files-app"]; !slices.Equal(roles, []string{"filesUser"}) {
		t.Error("roles", roles)
	}
	d.want(200, "robin", d.ask("GET", "/api/everything", "", nil))
	if kinds := d.kinds(); !slices.Equal(kinds, []string{"app admin", "created admin"}) && !slices.Equal(kinds, []string{"created admin", "app admin"}) {
		t.Error("the record says", kinds)
	}
	filepath.Walk(d.admin.folder, func(path string, info os.FileInfo, _ error) error {
		if text, _ := os.ReadFile(path); bytes.Contains(text, []byte(got.Password)) {
			t.Error("the password is in", path)
		}
		return nil
	})
}

func TestLookDoesNotRaceAdminCreation(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.want(200, "sam", d.ask("GET", "/api/everything", "", nil))
	created, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	d.office.afterCreate = func() { close(created); <-release }
	added := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		added <- d.ask("POST", "/api/add", `{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org"}`, nil)
	}()
	select {
	case <-created:
	case <-time.After(5 * time.Second):
		t.Fatal("creation did not reach the engine")
	}
	looked := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		_, err := d.admin.look(t.Context())
		looked <- err
	}()
	<-started
	select {
	case err := <-looked:
		unblock()
		<-added
		t.Fatalf("a look completed while creation was unfinished: %v; %v", err, d.kinds())
	case <-time.After(150 * time.Millisecond):
	}
	unblock()
	d.want(200, "robin", <-added)
	if err := <-looked; err != nil {
		t.Fatal(err)
	}
	if kinds := d.kinds(); !slices.Equal(kinds, []string{"created admin"}) {
		t.Fatal("the record says", kinds)
	}
	// A genuine creation outside the admin app must still be unexplained.
	d.office.mu.Lock()
	d.office.people["outside-0000"] = map[string]any{"id": "outside-0000", "username": "outside", "firstName": "Outside", "lastName": "Fixture", "email": "outside@example.invalid", "enabled": true}
	d.office.mu.Unlock()
	if _, err := d.admin.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kinds := d.kinds(); !slices.Contains(kinds, "created unknown") || len(kinds) != 2 {
		t.Fatal("an unexplained creation was not recorded", kinds)
	}
}

// A browser can spend time sending a request, then wait for the shared audit
// lock. It must not hold on to a session or role that no longer authorizes it.
type pausedRequest struct {
	io.Reader
	read, release chan struct{}
	once          sync.Once
}

func (p *pausedRequest) Read(out []byte) (int, error) {
	p.once.Do(func() { close(p.read); <-p.release })
	return p.Reader.Read(out)
}

func TestAuthorizationIsCheckedAfterAuditWait(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*office)
		status int
		reason string
	}{
		{"role removed", func(o *office) { o.roles[alex+" id-of-"+adminClient] = nil }, 403, "not-allowed"},
		{"session ended", func(o *office) { o.sessions[alex] = nil }, 401, "sign-in"},
		{"passkey no longer fresh", func(o *office) { o.at = o.at.Add(adminFresh + time.Second) }, 403, "sign-in-again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDesk(t)
			d.signIn(alex)
			body := &pausedRequest{Reader: strings.NewReader(`{"username":"robin","first":"Robin","last":"Morgan","email":"robin@example.org"}`),
				read: make(chan struct{}), release: make(chan struct{})}
			d.admin.working.Lock()
			var once sync.Once
			unblock := func() { once.Do(func() { close(body.release); d.admin.working.Unlock() }) }
			defer unblock()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- d.ask("POST", "/api/add", "", func(r *http.Request) {
					r.Body = io.NopCloser(body)
				})
			}()
			select {
			case <-body.read:
			case <-time.After(5 * time.Second):
				t.Fatal("the browser could not send its request while an audit held the lock")
			}
			d.office.mu.Lock()
			c.change(d.office)
			d.office.mu.Unlock()
			unblock()
			select {
			case response := <-done:
				d.want(c.status, c.reason, response)
			case <-time.After(5 * time.Second):
				t.Fatal("the request did not finish")
			}
			if len(d.office.calls) != 0 || d.office.people["new-robin-0000"] != nil {
				t.Fatal("a request changed Identity after its authorization ended", d.office.calls)
			}
		})
	}
}

func TestLostDeviceAndOwnAccount(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.want(409, "yourself", d.ask("POST", "/api/lost", `{"id":"`+alex+`","passkey":"key-`+alex+`"}`, nil))
	d.want(409, "yourself", d.ask("POST", "/api/start-over", `{"id":"`+alex+`","sure":true}`, nil))
	d.want(404, "not-found", d.ask("POST", "/api/lost", `{"id":"`+sam+`","passkey":"word-`+sam+`"}`, nil))
	d.want(404, "not-found", d.ask("POST", "/api/lost", `{"id":"../clients","passkey":"x"}`, nil))
	d.want(200, "true", d.ask("POST", "/api/lost", `{"id":"`+sam+`","passkey":"key-`+sam+`"}`, nil))
	if len(d.office.sessions[sam]) != 0 {
		t.Error("the lost device is still signed in")
	}
	// Now only the codes are left. Without them, the next one is the last way in.
	d.office.held[sam] = []map[string]any{{"id": "key-two-two", "type": passkeyType, "createdDate": 5}}
	d.want(409, "last-way-in", d.ask("POST", "/api/lost", `{"id":"`+sam+`","passkey":"key-two-two"}`, nil))
}

func TestChangesAreFoundExplainedAndTakenBack(t *testing.T) {
	d := newDesk(t)
	d.admin.record.devices = func(_ context.Context, _ []string) map[string]string {
		return map[string]string{"sitting-" + sam: "Firefox on Windows"}
	}
	d.signIn(alex)
	// Sam has been here before, from another place, with another device.
	d.office.happened("LOGIN", sam, passkeyType, d.office.at.Add(-10*24*time.Hour), nil)
	d.office.events[len(d.office.events)-1]["ipAddress"] = "198.51.100.4"
	d.ask("GET", "/api/everything", "", nil)
	if kinds := d.kinds(); len(kinds) != 0 {
		t.Fatal("the first look invented", kinds)
	}
	k := d.admin.record.memory.People[sam]
	k.Devices = map[string]int64{"Chrome on Android": 1000}
	d.office.at = d.office.at.Add(time.Minute)
	now := d.office.at
	d.office.happened("LOGIN", sam, codesType, now, nil)
	d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, now.Add(time.Second), map[string]string{"public_key_credential_label": "Laptop"})
	d.office.held[sam] = append(d.office.held[sam], map[string]any{"id": "key-new-new", "type": passkeyType, "userLabel": "Laptop", "createdDate": now.Add(1500 * time.Millisecond).UnixMilli()})
	d.office.people[sam]["email"] = "thief@example.org" // Without any event.
	d.office.at = now.Add(time.Minute)
	d.ask("GET", "/api/everything", "", nil)
	list := d.admin.record.all()
	if len(list) != 2 {
		t.Fatal("found", d.kinds())
	}
	key, mail := list[1], list[0]
	if key.Kind != passkeyAdded || key.By != byPerson || key.About != "Laptop" || key.Device != "Firefox on Windows" || !key.NewDevice || !key.NewAddress || key.Address != "203.0.113.24" || key.How != codesType || key.Seen != 0 {
		t.Errorf("%+v", key)
	}
	if mail.Kind != newEmail || mail.By != byNobodyKnown || mail.Before != "sam@example.org" || mail.After != "thief@example.org" {
		t.Errorf("%+v", mail)
	}
	// A later sign-in does not change how this one was proven.
	d.office.happened("LOGIN", sam, passkeyType, now.Add(10*time.Second), nil)
	if logins, _ := d.admin.engine.events(t.Context(), 0, sam, "LOGIN"); true {
		if how, _ := proven(logins, sam, "sitting-"+sam, now.Add(time.Second).UnixMilli()); how != codesType {
			t.Error("proven by", how)
		}
	}
	// Looking again finds nothing twice, also after a restart.
	d.ask("GET", "/api/everything", "", nil)
	again, err := openRecord(d.admin.folder, d.admin.now)
	if err != nil || len(again.all()) != 2 || len(d.admin.record.all()) != 2 {
		t.Fatal(err, len(again.all()))
	}
	d.want(200, "true", d.ask("POST", "/api/known", `{"change":"`+key.ID+`"}`, nil))
	d.want(404, "not-found", d.ask("POST", "/api/known", `{"change":"other"}`, nil))
	d.office.events[0]["time"] = d.office.at.UnixMilli() // Alex has just used the passkey.
	w := d.ask("POST", "/api/protect", `{"change":"`+mail.ID+`"}`, nil)
	d.want(200, "password", w)
	if d.office.people[sam]["email"] != "sam@example.org" || len(d.office.held[sam]) != 1 || len(d.office.sessions[sam]) != 0 {
		t.Error("not protected:", d.office.people[sam], d.office.held[sam])
	}
	first := slices.IndexFunc(d.office.calls, func(call string) bool { return strings.HasPrefix(call, "DELETE") })
	if steps := slices.Index(d.office.calls, "PUT /users/"+sam); steps < 0 || steps > first {
		t.Error("the set-up steps must come before anything is taken away:", d.office.calls)
	}
	d.ask("GET", "/api/everything", "", nil)
	if one, _ := d.admin.record.find(mail.ID); one.Answer != "protected" || len(d.admin.record.all()) != 3 {
		t.Error("the record says", d.kinds(), one)
	}
}

func TestAStopHalfwayFindsNothingTwice(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.ask("GET", "/api/everything", "", nil)
	before, _ := os.ReadFile(filepath.Join(d.admin.folder, "known.json"))
	d.office.at = d.office.at.Add(time.Minute)
	d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, d.office.at, map[string]string{"public_key_credential_label": "Laptop"})
	d.office.held[sam] = append(d.office.held[sam], map[string]any{"id": "key-new-new", "type": passkeyType, "userLabel": "Laptop", "createdDate": d.office.at.UnixMilli()})
	d.office.people[sam]["lastName"] = "Miller"
	d.ask("GET", "/api/everything", "", nil)
	// The machine stopped after the changes were written, and before the last look was.
	os.WriteFile(filepath.Join(d.admin.folder, "known.json"), before, 0o600)
	var err error
	if d.admin.record, err = openRecord(d.admin.folder, d.admin.now); err != nil {
		t.Fatal(err)
	}
	d.ask("GET", "/api/everything", "", nil)
	if kinds := d.kinds(); len(kinds) != 2 {
		t.Error("the record says", kinds)
	}
}

func TestTwoPasskeysWithinSecondsAreNotMixedUp(t *testing.T) {
	for _, names := range [][2]string{{"Phone two", "Laptop"}, {"", ""}} {
		d := newDesk(t)
		d.signIn(alex)
		d.ask("GET", "/api/everything", "", nil)
		d.office.at = d.office.at.Add(time.Minute)
		first, second := d.office.at.Add(-20*time.Second), d.office.at.Add(-12*time.Second)
		d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, first, map[string]string{"public_key_credential_label": names[0]})
		d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, second, map[string]string{"public_key_credential_label": names[1]})
		// The first one is gone again. Only the second one is there.
		d.office.held[sam] = append(d.office.held[sam], map[string]any{"id": "key-new-new", "type": passkeyType, "userLabel": names[1], "createdDate": second.UnixMilli() - 5})
		d.ask("GET", "/api/everything", "", nil)
		list := d.admin.record.all()
		if len(list) != 2 || list[0].About != names[1] || list[1].About != names[0] || list[0].At != second.UnixMilli() || list[1].At != first.UnixMilli() {
			t.Errorf("%+v", list)
		}
	}
}

func TestAChangeInTheMiddleOfALookIsFoundOnce(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.ask("GET", "/api/everything", "", nil)
	d.office.at = d.office.at.Add(time.Minute)
	made := d.office.at.Add(20 * time.Millisecond)
	d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, made, map[string]string{"public_key_credential_label": "Laptop"})
	d.ask("GET", "/api/everything", "", nil) // The account was read just before.
	d.office.held[sam] = append(d.office.held[sam], map[string]any{"id": "key-new-new", "type": passkeyType, "userLabel": "Laptop", "createdDate": made.UnixMilli()})
	for range 3 {
		d.office.at = d.office.at.Add(time.Minute)
		d.ask("GET", "/api/everything", "", nil)
	}
	if kinds := d.kinds(); !slices.Equal(kinds, []string{"passkey-added person"}) {
		t.Error("the record says", kinds)
	}
}

func TestACommandOnTheServerIsNoBreakIn(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.ask("GET", "/api/everything", "", nil)
	os.WriteFile(filepath.Join(d.admin.folder, "by-hand", sam+".started-over.1"), nil, 0o600)
	os.WriteFile(filepath.Join(d.admin.folder, "by-hand", "nonsense"), nil, 0o600)
	d.office.people[sam]["requiredActions"] = []string{"UPDATE_PASSWORD"}
	d.office.held[sam] = []map[string]any{{"id": "again", "type": "password", "createdDate": d.office.at.UnixMilli()}}
	d.ask("GET", "/api/everything", "", nil)
	d.ask("GET", "/api/everything", "", nil)
	if kinds := d.kinds(); !slices.Equal(kinds, []string{"started-over server"}) {
		t.Error("the record says", kinds)
	}
}

func TestNothingChangesWithoutTheRecord(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.ask("GET", "/api/everything", "", nil)
	os.Remove(filepath.Join(d.admin.folder, "changes.jsonl"))
	os.Mkdir(filepath.Join(d.admin.folder, "changes.jsonl"), 0o700)
	d.want(503, "record", d.ask("POST", "/api/sign-out", `{"id":"`+sam+`"}`, nil))
	if len(d.office.calls) != 0 {
		t.Error("something changed:", d.office.calls)
	}
}

func TestOldEntriesAndAddressesGo(t *testing.T) {
	folder, now := t.TempDir(), time.Now()
	r, _ := openRecord(folder, func() time.Time { return now })
	for i, days := range []int{400, 40, 1} {
		c := &change{ID: fmt.Sprint(i), At: now.Add(-time.Duration(days) * 24 * time.Hour).UnixMilli(), Person: sam, Address: "203.0.113.24"}
		if err := r.write(line{Add: c}); err != nil {
			t.Fatal(err)
		}
	}
	r, err := openRecord(folder, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if list := r.all(); len(list) != 2 || list[0].Address == "" || list[1].Address != "" {
		t.Error(list)
	}
	text, _ := os.ReadFile(filepath.Join(folder, "changes.jsonl"))
	if strings.Count(string(text), "203.0.113.24") != 1 {
		t.Error("an old address is still in the file")
	}
	// Half a line at the end is a crash. Anything else is damage.
	os.WriteFile(filepath.Join(folder, "changes.jsonl"), append(text, `{"add":{"id"`...), 0o600)
	if _, err := openRecord(folder, func() time.Time { return now }); err != nil {
		t.Error(err)
	}
	os.WriteFile(filepath.Join(folder, "changes.jsonl"), append([]byte("broken\n"), text...), 0o600)
	if _, err := openRecord(folder, func() time.Time { return now }); err == nil {
		t.Error("a damaged record was accepted")
	}
}

func TestTheAddressForReportsNeedsNoRestart(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	for _, one := range []string{"", "owner@example.org", "other@example.org"} {
		if one != "" {
			os.WriteFile(filepath.Join(d.admin.folder, "contact"), []byte(one), 0o600)
		}
		d.want(200, `"contact":"`+one+`"`, d.ask("GET", "/api/everything", "", nil))
	}
}

func TestWishesNameOnlyWhatTheServerKnows(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.want(400, "request", d.ask("POST", "/api/contact", `{"email":"x\ny@example.org"}`, nil))
	for _, one := range []string{"backup", "check", "contact"} {
		d.want(200, "asked", d.ask("POST", "/api/"+one, `{"email":"owner@example.org"}`, nil))
	}
	list, _ := os.ReadDir(filepath.Join(d.admin.folder, "wishes"))
	if len(list) != 3 {
		t.Error(list)
	}
}

func TestDevicesAreToldOnlyInside(t *testing.T) {
	seen := newDevices()
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0")
	r.AddCookie(&http.Cookie{Name: "AUTH_SESSION_ID", Value: plainText.EncodeToString([]byte("sitting-of-sam.signature"))})
	seen.note(r)
	door := deviceDoor(seen, []netip.Prefix{netip.MustParsePrefix("172.28.0.0/16")})
	for from, status := range map[string]int{"172.28.0.4:1": 200, "172.29.0.4:1": 403, "203.0.113.4:1": 403} {
		ask := httptest.NewRequest("POST", "/", strings.NewReader(`["sitting-of-sam","other-number"]`))
		ask.RemoteAddr = from
		w := httptest.NewRecorder()
		door.ServeHTTP(w, ask)
		if w.Code != status || status == 200 && strings.TrimSpace(w.Body.String()) != `{"sitting-of-sam":"Firefox on Windows"}` {
			t.Error(from, w.Code, w.Body)
		}
	}
	seen.now = func() time.Time { return time.Now().Add(keepDevice + time.Minute) }
	if seen.find("sitting-of-sam") != "" {
		t.Error("a device was remembered for longer than a day")
	}
}

func TestTheKeyFileMustBePrivate(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	file := filepath.Join(t.TempDir(), "admin.key")
	os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	if _, err := readKey(file); err != nil {
		t.Error(err)
	}
	os.Chmod(file, 0o644)
	if _, err := readKey(file); err == nil {
		t.Error("a key that others can read was accepted")
	}
}

func TestTheAdminPageHasItsFiles(t *testing.T) {
	d := newDesk(t)
	for path, kind := range map[string]string{"/": "text/html", "/admin.js": "text/javascript", "/parts.js": "text/javascript", "/doorway.js": "text/javascript", "/app.css": "text/css", "/icon.svg": "image/svg+xml", "/icons/drive.svg": "image/svg+xml", "/favicon.ico": "image/x-icon", "/apple-touch-icon.png": "image/png", "/icon-maskable-512.png": "image/png", "/icon-one-color.svg": "image/svg+xml", "/manifest.webmanifest": "application/manifest"} {
		w := d.ask("GET", path, "", nil)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), kind) || w.Header().Get("Content-Security-Policy") == "" {
			t.Error(path, w.Code, w.Header())
		}
	}
	if w := d.ask("GET", "/other", "", nil); w.Code != 404 || !strings.Contains(w.Body.String(), "admin.js") {
		t.Error("an unknown page:", w.Code)
	}
	here, _ := os.ReadFile("admin/icon.svg")
	official, _ := os.ReadFile("../admin-icon.svg")
	if !bytes.Equal(here, official) {
		t.Error("the icon differs from the official one")
	}
}
