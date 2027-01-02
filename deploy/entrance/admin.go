// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"crypto/sha256"
	"crypto/subtle"
)

// The admin app. It is the same program as the entrance, started another way, in
// a container of its own: "entrance admin". Only this container holds the key that
// may look after people. It opens only on the private network, only for an
// administrator, and only after a sign-in with a passkey.

//go:embed admin
var adminFiles embed.FS

const (
	adminPort = ":8090"
	// The two records in Identity: one for signing in here, one for looking after people.
	adminClient, keeperClient = "identity-admin", "identity-admin-keeper"
	adminRole                 = "administrator"

	adminCookie, tryCookie = "__Host-identity-admin", "__Host-identity-admin-try"

	adminIdle, adminLimit = 30 * time.Minute, 8 * time.Hour
	tryLimit              = 10 * time.Minute
	// Ending somebody's access or making an account needs a passkey this recently.
	adminFresh = 10 * time.Minute
	// How long an answer about the administrator's own sign-in counts.
	stillFor    = 15 * time.Second
	mostTries   = 200
	mostAdmins  = 100
	mostRequest = 8 << 10
)

// offered is an approved app, as identity.py describes it to the admin app.
type offered struct {
	Name   string            `json:"name"`
	Title  string            `json:"title"`
	About  string            `json:"about"`
	Host   string            `json:"host,omitempty"`
	Phone  bool              `json:"phone,omitempty"`
	May    []string          `json:"may"`
	Learns []string          `json:"learns,omitempty"` // What Identity tells it about a person.
	Client string            `json:"client"`
	Phones []string          `json:"phones,omitempty"` // Clients of its phone app.
	Roles  map[string]string `json:"roles,omitempty"`  // What the server calls "user" and "admin".
}

type try struct {
	nonce, verifier, to string
	until               time.Time
	adding              bool // The way there leads through making a passkey.
}

type sittingHere struct {
	person, id    string // The account and Identity's number for this sign-in.
	began, active time.Time
	proven        time.Time // When the passkey was used.
	asked         time.Time // When Identity last said that this still counts.
}

type admin struct {
	host   string
	near   []netip.Prefix // Who may open this at all.
	engine *keeper
	record *record
	apps   []offered
	steps  []string // What a new person has to do first.
	days   int      // How long a first password works.
	folder string
	now    func() time.Time

	mu       sync.Mutex
	tries    map[string]try
	sessions map[[32]byte]*sittingHere
	requests *allowance

	working  sync.Mutex // One change or audit observation at a time.
	guides   guides
	watchers watchers
	clients  map[string]string
}

var (
	errNotAllowed = refusal{http.StatusForbidden, "not-allowed"}
	errPasskey    = refusal{http.StatusForbidden, "passkey"}
	errTaken      = refusal{http.StatusConflict, "taken"}
	errSelf       = refusal{http.StatusConflict, "yourself"}
	errChanged    = refusal{http.StatusConflict, "changed"}
	errNoRecord   = refusal{http.StatusServiceUnavailable, "record"}
	errHalf       = refusal{http.StatusInternalServerError, "half"}
)

func (a *admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	for name, value := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000",
		"X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"} {
		h.Set(name, value)
	}
	address := visitor(r)
	if !address.IsValid() || r.Host != a.host {
		w.WriteHeader(http.StatusBadRequest) // Not from the web server.
		return
	}
	// The web server refuses everybody else already. This is the second lock.
	if !slices.ContainsFunc(a.near, func(network netip.Prefix) bool { return network.Contains(address.Unmap()) }) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !a.requests.spend(home(address), a.now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if r.URL.Path != "/" && !plain(r) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if action, ok := strings.CutPrefix(r.URL.Path, "/api/"); ok {
		a.api(w, r, action)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/sign-in":
		a.leave(w, r)
	case "/signed-in":
		a.arrive(w, r)
	default:
		a.file(w, r)
	}
}

func (a *admin) file(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" || name == "signed-out" {
		name = "index.html"
	}
	body, err := fs.ReadFile(adminFiles, "admin/"+name)
	if err != nil {
		// The parts that both pages share, and the icons.
		body, err = fs.ReadFile(pageFiles, "page/"+name)
	}
	if err != nil || strings.HasPrefix(name, "manifest") && path.Ext(name) != ".webmanifest" {
		body, _ = fs.ReadFile(adminFiles, "admin/index.html") // It says that this page is not here.
		name = "index.html"
		defer w.Write(body)
		a.pageHeaders(w, name)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	a.pageHeaders(w, name)
	w.Write(body)
}

func (a *admin) pageHeaders(w http.ResponseWriter, name string) {
	h := w.Header()
	h.Set("Content-Type", kinds[path.Ext(name)])
	h.Set("Cache-Control", "no-cache")
	if path.Ext(name) == ".html" {
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	}
}

// --- Signing in ---------------------------------------------------------------

func cookie(w http.ResponseWriter, name, value string, age time.Duration) {
	one := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(age.Seconds())}
	if value == "" {
		one.MaxAge = -1
	}
	http.SetCookie(w, one)
}

func given(r *http.Request, name string) string {
	if found := r.CookiesNamed(name); len(found) == 1 && len(found[0].Value) == 43 {
		return found[0].Value
	}
	return ""
}

func hidden(text string) [32]byte { return sha256.Sum256([]byte(text)) }

// leave sends the browser to Identity. The page's own address comes back in "to".
func (a *admin) leave(w http.ResponseWriter, r *http.Request) {
	id, one := random(), try{nonce: random(), verifier: random(), to: r.URL.Query().Get("to"), until: a.now().Add(tryLimit), adding: r.URL.Query().Has("add")}
	if len(one.to) > 200 || strings.ContainsFunc(one.to, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_=", c))
	}) {
		one.to = ""
	}
	a.mu.Lock()
	for old, other := range a.tries {
		if a.now().After(other.until) {
			delete(a.tries, old)
		}
	}
	full := len(a.tries) >= mostTries
	if !full {
		a.tries[id] = one
	}
	a.mu.Unlock()
	if full {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	cookie(w, tryCookie, id, tryLimit)
	challenge := sha256.Sum256([]byte(one.verifier))
	query := url.Values{"client_id": {adminClient}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {"https://" + a.host + "/signed-in"},
		"state": {id}, "nonce": {one.nonce}, "code_challenge": {plainText.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	if r.URL.Query().Has("again") {
		query.Set("prompt", "login")
	}
	if one.adding {
		query.Set("kc_action", newPasskeyStep)
	}
	w.Header().Set("Location", a.engine.issuer()+"/protocol/openid-connect/auth?"+query.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

func (a *admin) arrive(w http.ResponseWriter, r *http.Request) {
	back := func(to string) {
		w.Header().Set("Location", "/"+to)
		w.WriteHeader(http.StatusSeeOther)
	}
	query, id := r.URL.Query(), given(r, tryCookie)
	cookie(w, tryCookie, "", 0)
	a.mu.Lock()
	one, ok := a.tries[id]
	delete(a.tries, id)
	a.mu.Unlock()
	if !ok || a.now().After(one.until) || len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(id)) != 1 {
		back("signed-out#unfinished")
		return
	}
	if len(query["code"]) != 1 || query.Has("iss") && query.Get("iss") != a.engine.issuer() {
		back("signed-out#unfinished")
		return
	}
	person, sitting, err := a.exchange(r.Context(), query.Get("code"), one)
	if err != nil {
		back("signed-out#unavailable")
		return
	}
	here := &sittingHere{person: person, id: sitting, began: a.now(), active: a.now()}
	if err := a.still(r.Context(), here); err != nil {
		var no refusal
		errors.As(err, &no)
		switch no {
		case errNotAllowed:
			back("signed-out#not-allowed")
		case errPasskey:
			back("signed-out#" + a.without(r.Context(), person, one.adding && query.Get("kc_action_status") == "success"))
		default:
			back("signed-out#unavailable")
		}
		return
	}
	secret := random()
	a.mu.Lock()
	for old, other := range a.sessions {
		if a.over(other) || other.id == sitting {
			delete(a.sessions, old)
		}
	}
	full := len(a.sessions) >= mostAdmins
	if !full {
		a.sessions[hidden(secret)] = here
	}
	a.mu.Unlock()
	if full {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	cookie(w, adminCookie, secret, adminLimit)
	if one.to != "" {
		back("#" + one.to)
		return
	}
	back("")
}

// without says what somebody needs who came without a passkey. Only an administrator
// gets this far, so it tells nobody else anything about an account.
func (a *admin) without(ctx context.Context, person string, made bool) string {
	if made {
		return "passkey-ready"
	}
	if h, err := a.engine.human(ctx, person); err == nil && len(h.of(passkeyType)) == 0 {
		return "no-passkey"
	}
	return "passkey"
}

// exchange turns the code into the account's fixed number. The answer comes straight
// from Identity over the private network, for a code that only this key can use.
func (a *admin) exchange(ctx context.Context, code string, one try) (person, sitting string, err error) {
	var got struct {
		ID string `json:"id_token"`
	}
	if err := a.engine.tokens(ctx, adminClient, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://" + a.host + "/signed-in"}, "code_verifier": {one.verifier}}, &got); err != nil {
		return "", "", err
	}
	parts := strings.Split(got.ID, ".")
	var claims struct {
		Issuer  string `json:"iss"`
		For     any    `json:"aud"`
		Subject string `json:"sub"`
		Sitting string `json:"sid"`
		Nonce   string `json:"nonce"`
		Until   int64  `json:"exp"`
	}
	if len(parts) != 3 {
		return "", "", errIdentity
	}
	text, err := plainText.DecodeString(parts[1])
	if err != nil || json.Unmarshal(text, &claims) != nil || claims.Issuer != a.engine.issuer() || claims.For != adminClient || a.now().Unix() >= claims.Until ||
		subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(one.nonce)) != 1 || !plainID.MatchString(claims.Subject) || !plainID.MatchString(claims.Sitting) {
		return "", "", errIdentity
	}
	return claims.Subject, claims.Sitting, nil
}

func (a *admin) over(s *sittingHere) bool {
	return a.now().Sub(s.active) > adminIdle || a.now().Sub(s.began) > adminLimit
}

// administrator asks Identity whether this account is open and an administrator's.
func (a *admin) administrator(ctx context.Context, person string) (*human, error) {
	var who human
	if err := a.engine.get(ctx, "/users/"+person, &who); err != nil {
		return nil, a.lost(err)
	}
	client, err := a.client(ctx, adminClient)
	if err != nil {
		return nil, errIdentity
	}
	var roles []struct {
		Name string `json:"name"`
	}
	if err := a.engine.get(ctx, "/users/"+person+"/role-mappings/clients/"+client, &roles); err != nil {
		return nil, a.lost(err)
	}
	if !who.Enabled || !slices.ContainsFunc(roles, func(one struct {
		Name string `json:"name"`
	}) bool {
		return one.Name == adminRole
	}) {
		return nil, errNotAllowed
	}
	return &who, nil
}

// still asks Identity whether this person may be here now: the account is open, it is
// an administrator, the sign-in has not ended, and it was made with a passkey.
func (a *admin) still(ctx context.Context, s *sittingHere) error {
	if _, err := a.administrator(ctx, s.person); err != nil {
		return err
	}
	var open []struct {
		ID string `json:"id"`
	}
	if err := a.engine.get(ctx, "/users/"+s.person+"/sessions", &open); err != nil {
		return a.lost(err)
	}
	if !slices.ContainsFunc(open, func(one struct {
		ID string `json:"id"`
	}) bool {
		return one.ID == s.id
	}) {
		return errSignIn
	}
	logins, err := a.engine.events(ctx, 0, s.person, "LOGIN")
	if err != nil {
		return errIdentity
	}
	how, at := proven(logins, s.person, s.id, math.MaxInt64)
	if how != passkeyType {
		return errPasskey
	}
	s.proven, s.asked = time.UnixMilli(at), a.now()
	return nil
}

func (a *admin) lost(err error) error {
	if errors.Is(err, refused(http.StatusNotFound)) {
		return errSignIn
	}
	return errIdentity
}

// client finds Identity's own number for a client.
func (a *admin) client(ctx context.Context, name string) (string, error) {
	a.mu.Lock()
	id := a.clients[name]
	a.mu.Unlock()
	if id != "" {
		return id, nil
	}
	var found []struct {
		ID string `json:"id"`
	}
	if err := a.engine.get(ctx, "/clients?clientId="+url.QueryEscape(name), &found); err != nil {
		return "", err
	}
	if len(found) != 1 {
		return "", errGone
	}
	a.mu.Lock()
	a.clients[name] = found[0].ID
	a.mu.Unlock()
	return found[0].ID, nil
}

func (a *admin) who(r *http.Request) (*sittingHere, error) {
	secret := given(r, adminCookie)
	a.mu.Lock()
	s := a.sessions[hidden(secret)]
	if secret == "" || s == nil || a.over(s) {
		delete(a.sessions, hidden(secret))
		a.mu.Unlock()
		return nil, errSignIn
	}
	s.active = a.now()
	seen := *s
	a.mu.Unlock()
	if a.now().Sub(seen.asked) < stillFor && r.Method == http.MethodGet {
		return &seen, nil
	}
	// Before every change, Identity is asked again.
	err := a.still(r.Context(), &seen)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		if !errors.Is(err, errIdentity) {
			delete(a.sessions, hidden(secret))
		}
		return nil, err
	}
	s.proven, s.asked = seen.proven, seen.asked
	return &seen, nil
}

// --- What the page may ask ----------------------------------------------------

func (a *admin) api(w http.ResponseWriter, r *http.Request, action string) {
	answer, err := a.answer(w, r, action)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var no refusal
		var from refused
		switch {
		case errors.As(err, &no):
		case errors.Is(err, errRecord):
			no = errNoRecord
		case errors.As(err, &from) && from == http.StatusNotFound:
			no = errGone
		default:
			no = errIdentity
		}
		w.WriteHeader(no.status)
		json.NewEncoder(w).Encode(map[string]string{"error": no.reason})
		return
	}
	json.NewEncoder(w).Encode(answer)
}

// wish is everything that the page can send. Each action uses only its own fields.
type wish struct {
	ID       string            `json:"id"`
	Username string            `json:"username"`
	First    string            `json:"first"`
	Last     string            `json:"last"`
	Email    string            `json:"email"`
	Apps     map[string]string `json:"apps"`
	App      string            `json:"app"`
	As       string            `json:"as"`
	Until    int64             `json:"until"` // Milliseconds. Nothing: without an end.
	Passkey  string            `json:"passkey"`
	Change   string            `json:"change"`
	Sure     bool              `json:"sure"`
	Guide    string            `json:"guide"`
	Key      string            `json:"key"`
}

type act struct {
	do    func(*admin, context.Context, *sittingHere, wish) (any, error)
	fresh bool // Needs a passkey a short time ago.
}

var acts = map[string]act{
	"add": {(*admin).addPerson, true}, "app": {(*admin).setApp, true}, "lost": {(*admin).lostDevice, true}, "sign-out": {(*admin).signOut, false},
	"unpause": {(*admin).unpause, false}, "start-over": {(*admin).startOver, true}, "protect": {(*admin).protect, true}, "known": {(*admin).knownChange, false},
	"contact": {(*admin).setContact, true}, "backup": {(*admin).wantBackup, false}, "check": {(*admin).wantCheck, false}, "guide": {(*admin).seenGuide, false},
	"watch": {(*admin).startWatching, true}, "until": {(*admin).setUntil, true}, "let-end": {(*admin).letEnd, false},
}

func (a *admin) answer(w http.ResponseWriter, r *http.Request, action string) (any, error) {
	if r.Method == http.MethodPost {
		// Another website, also another one of the same family, cannot send this.
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("Origin") != "https://"+a.host || r.Header.Get("Content-Type") != "application/json" {
			return nil, errRequest
		}
	}
	if action == "news" || action == "unwatch" {
		return a.withKey(r, action)
	}
	one, ok := acts[action]
	changing := r.Method == http.MethodPost && ok
	var wanted wish
	badWish := false
	if changing {
		// Read the bounded request before taking the shared lock. Do not let
		// a slow browser hold up an audit observation or another change.
		decoder := json.NewDecoder(io.LimitReader(r.Body, mostRequest))
		decoder.DisallowUnknownFields()
		badWish = decoder.Decode(&wanted) != nil
		if !badWish {
			a.working.Lock()
			defer a.working.Unlock()
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
		}
	}
	// An audit observation or another administrator's change may have held
	// the lock. Check the live session, role and passkey only after that wait.
	s, err := a.who(r)
	if err != nil {
		if !errors.Is(err, errIdentity) {
			cookie(w, adminCookie, "", 0)
		}
		return nil, err
	}
	if r.Method == http.MethodGet {
		switch action {
		case "everything":
			return a.everything(r.Context(), s)
		case "person":
			return a.person(r.Context(), r.URL.Query().Get("id"))
		}
		return nil, errGone
	}
	if r.Method == http.MethodPost && action == "leave" {
		secret := given(r, adminCookie)
		a.mu.Lock()
		delete(a.sessions, hidden(secret))
		a.mu.Unlock()
		cookie(w, adminCookie, "", 0)
		return map[string]string{"to": a.engine.issuer() + "/protocol/openid-connect/logout?" + url.Values{"client_id": {adminClient},
			"post_logout_redirect_uri": {"https://" + a.host + "/signed-out"}}.Encode()}, nil
	}
	if !changing {
		return nil, errGone
	}
	if badWish {
		return nil, errRequest
	}
	if one.fresh && a.now().Sub(s.proven) > adminFresh {
		return nil, errAgain
	}
	// A change that cannot be written down is not made.
	if err := a.record.ready(); err != nil {
		return nil, err
	}
	// If the browser goes away halfway, finish what was begun.
	ctx, stop := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer stop()
	return one.do(a, ctx, s, wanted)
}

// look shares the administrator's mutation lock. Otherwise the background or
// a second browser can see a newly created account between the engine change
// and finish's durable audit entry and snapshot, and call it unexplained.
// A failed mutation still releases the lock so the next look reports it.
func (a *admin) look(ctx context.Context) ([]*human, error) {
	a.working.Lock()
	defer a.working.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return a.record.look(ctx, a.engine)
}

// --- Starting -----------------------------------------------------------------

func prefixes(text string) (found []netip.Prefix, err error) {
	for _, one := range strings.Split(text, ",") {
		network, err := netip.ParsePrefix(strings.TrimSpace(one))
		if err != nil {
			return nil, err
		}
		found = append(found, network)
	}
	return found, nil
}

func runAdmin() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	host, space, own := os.Getenv("ENTRANCE_HOST"), os.Getenv("ENTRANCE_SPACE"), os.Getenv("ADMIN_HOST")
	at, err := url.Parse(os.Getenv("ENTRANCE_IDENTITY"))
	near, wrong := prefixes(os.Getenv("ADMIN_NETWORKS"))
	if host == "" || space == "" || own == "" || err != nil || at.Host == "" || wrong != nil {
		log.Fatal("set ENTRANCE_HOST, ENTRANCE_SPACE, ENTRANCE_IDENTITY, ADMIN_HOST and ADMIN_NETWORKS")
	}
	key, err := readKey("/run/admin/admin.key")
	if err != nil {
		log.Fatal(err)
	}
	a := &admin{host: own, near: near, engine: newEngine(host, space, keeperClient, at, key), folder: "/admin", now: time.Now,
		tries: map[string]try{}, sessions: map[[32]byte]*sittingHere{}, requests: newAllowance(requestBurst, requestRefill), clients: map[string]string{}}
	var set struct {
		Apps  []offered `json:"apps"`
		Steps []string  `json:"steps"`
		Days  int       `json:"days"`
	}
	if json.Unmarshal([]byte(os.Getenv("ADMIN_SETTINGS")), &set) != nil || len(set.Steps) == 0 || set.Days == 0 {
		log.Fatal("ADMIN_SETTINGS is not complete")
	}
	a.apps, a.steps, a.days = set.Apps, set.Steps, set.Days
	if a.record, err = openRecord(a.folder, time.Now); err != nil {
		log.Fatal(err)
	}
	a.record.devices = askDevices(os.Getenv("ADMIN_DEVICES"))
	go func() {
		for wrong := false; ; time.Sleep(lookEach) {
			ctx, stop := context.WithTimeout(context.Background(), time.Minute)
			people, err := a.look(ctx)
			if err == nil {
				err = a.sweep(ctx, people)
			}
			stop()
			if err != nil && !wrong {
				log.Print("cannot look for changes: ", err) // Never names anybody.
			}
			wrong = err != nil
		}
	}()
	inside, err := prefixes(os.Getenv("ADMIN_INSIDE"))
	if err != nil {
		log.Fatal("ADMIN_INSIDE is not a list of networks")
	}
	go func() {
		door := &http.Server{Addr: ownPort, Handler: a.ownDoor(inside), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
		log.Fatal(door.ListenAndServe())
	}()
	server := &http.Server{Addr: adminPort, Handler: a, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	log.Fatal(server.ListenAndServe())
}

func askDevices(at string) func(context.Context, []string) map[string]string {
	client := &http.Client{Timeout: 5 * time.Second}
	return func(ctx context.Context, sittings []string) map[string]string {
		found := map[string]string{}
		if len(sittings) == 0 || at == "" {
			return found
		}
		body, _ := json.Marshal(sittings)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, at, strings.NewReader(string(body)))
		if err != nil {
			return found
		}
		response, err := client.Do(request)
		if err != nil {
			return found // A change without its device is better than none.
		}
		defer response.Body.Close()
		json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&found)
		return found
	}
}
