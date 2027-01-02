// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The page "My account" and what it may do. The engine's own account interface
// stays closed: this program asks it on the person's behalf, with the person's
// own token, and passes on only what the page shows.

//go:embed page
var pageFiles embed.FS

const (
	accountClient = "identity-account"
	phoneClient   = "identity-android" // My account as an app on a phone.
	passkeyType   = "webauthn-passwordless"
	codesType     = "recovery-authn-codes"
	totalCodes    = 12
	// A change that could lock somebody out needs a sign-in this recent.
	freshFor    = 5 * time.Minute
	maxAnswer   = 1 << 20
	accountRoot = "/account/"
)

// Whose tokens these pages accept: My account in the browser, and as an app.
var ownClients = []string{accountClient, phoneClient}

var plainID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// Files at fixed addresses, where browsers and password managers look for them.
var fixedFiles = map[string]string{
	"/favicon.ico": "favicon.ico", "/apple-touch-icon.png": "apple-touch-icon.png", "/manifest.webmanifest": "manifest.webmanifest",
	"/icon-192.png": "icon-192.png", "/icon-512.png": "icon-512.png", "/icon-maskable-512.png": "icon-maskable-512.png", "/icon-one-color.svg": "icon-one-color.svg",
}

var kinds = map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json"}

// app is one approved app, as identity.py describes it.
type app struct {
	Client string   `json:"client"`
	Title  string   `json:"title"`
	Name   string   `json:"name"` // The whole name.
	About  string   `json:"about"`
	Icon   string   `json:"icon"`
	URL    string   `json:"url,omitempty"`
	Roles  []string `json:"roles,omitempty"`
	User   string   `json:"user,omitempty"` // The role of somebody who only uses it.
	// What Identity tells it about a person, what it may do, and what is left when somebody gives it up.
	Learns []string    `json:"learns"`
	Can    [][2]string `json:"can"`
	After  string      `json:"after"`
	Lasts  bool        `json:"lasts"` // What is open stays open for hours, whatever Identity says.
	// Phone: the app runs only on phones. OnPhone: clients of its phone app beside its page.
	Phone   bool     `json:"phone,omitempty"`
	OnPhone []string `json:"on_phone,omitempty"`
}

// find says which app a client belongs to, and whether it is on a phone.
func (a *account) find(client string) (*app, bool) {
	if client == phoneClient {
		return &app{Client: phoneClient, Title: "Identity"}, true
	}
	for i := range a.apps {
		one := &a.apps[i]
		if one.Client == client {
			return one, one.Phone
		}
		if slices.Contains(one.OnPhone, client) {
			return one, true
		}
	}
	return nil, false
}

type account struct {
	host, space, contact string
	record               string // Where the record of changes answers.
	identity             *url.URL
	apps                 []app
	client               *http.Client
	now                  func() time.Time
	removing             sync.Mutex
	photos               photos
}

func newAccount(host, space, contact, apps string, identity *url.URL) (*account, error) {
	a := &account{host: host, space: space, contact: contact, identity: identity, now: time.Now, client: &http.Client{
		Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if apps != "" {
		if err := json.Unmarshal([]byte(apps), &a.apps); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *account) owns(at string) bool {
	_, fixed := fixedFiles[at]
	return fixed || at == "/account" || strings.HasPrefix(at, accountRoot)
}

func (a *account) serve(w http.ResponseWriter, r *http.Request, visitor string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	if action, ok := strings.CutPrefix(r.URL.Path, accountRoot+"api/"); ok {
		h.Set("Cache-Control", "no-store")
		a.act(w, r, action, visitor)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/account" {
		http.Redirect(w, r, accountRoot, http.StatusFound)
		return
	}
	a.file(w, r)
}

func (a *account) file(w http.ResponseWriter, r *http.Request) {
	name, fixed := fixedFiles[r.URL.Path]
	if !fixed {
		if name = strings.TrimPrefix(r.URL.Path, accountRoot); name == "" {
			name = "index.html"
		}
	}
	body, err := fs.ReadFile(pageFiles, "page/"+name)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", kinds[path.Ext(name)])
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Security-Policy", "default-src 'none'")
	if path.Ext(name) == ".html" {
		body = bytes.ReplaceAll(body, []byte("@SPACE@"), []byte(a.space))
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-Robots-Tag", "noindex, nofollow")
	}
	w.Write(body)
}

// refusal is an answer that the page understands.
type refusal struct {
	status int
	reason string
}

func (r refusal) Error() string { return r.reason }

var (
	errSignIn   = refusal{http.StatusUnauthorized, "sign-in"}
	errAgain    = refusal{http.StatusForbidden, "sign-in-again"}
	errLastWay  = refusal{http.StatusConflict, "last-way-in"}
	errGone     = refusal{http.StatusNotFound, "not-found"}
	errRequest  = refusal{http.StatusBadRequest, "request"}
	errIdentity = refusal{http.StatusServiceUnavailable, "unavailable"}
)

func (a *account) act(w http.ResponseWriter, r *http.Request, action, visitor string) {
	answer, err := a.do(r, action, visitor)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var no refusal
		if !errors.As(err, &no) {
			no = errIdentity
		}
		w.WriteHeader(no.status)
		json.NewEncoder(w).Encode(map[string]string{"error": no.reason})
		return
	}
	if picture, ok := answer.(jpegPhoto); ok {
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Write(picture)
		return
	}
	if answer == nil {
		w.Header().Del("Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	json.NewEncoder(w).Encode(answer)
}

func (a *account) do(r *http.Request, action, visitor string) (any, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	who := &person{account: a, token: token, visitor: visitor, ctx: r.Context()}
	if !ok || who.read() != nil {
		return nil, errSignIn
	}
	if r.Method == http.MethodGet && action == "me" {
		return who.me()
	}
	if r.Method == http.MethodGet && action == "changes" {
		list, err := who.changes("", "")
		if err != nil {
			return nil, err
		}
		return shownChanges(list), nil
	}
	if action == "photo" {
		if err := who.known(); err != nil {
			return nil, err
		}
		switch {
		case r.Method == http.MethodGet:
			return a.photos.read(who.claims.ID)
		case r.Method == http.MethodPost && r.Header.Get("Content-Type") == "image/jpeg":
			return nil, a.photos.keep(who.claims.ID, r.Body)
		}
		return nil, errRequest
	}
	// A form on another site cannot send this content type, nor the token.
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		return nil, errRequest
	}
	var wanted struct {
		ID string `json:"id"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wanted); err != nil {
		return nil, errRequest
	}
	if action != "sign-out-others" && action != "remove-photo" && !plainID.MatchString(wanted.ID) {
		return nil, errRequest
	}
	switch action {
	case "sign-out":
		return nil, who.ask(http.MethodDelete, "sessions/"+wanted.ID, nil)
	case "sign-out-others":
		return nil, who.ask(http.MethodDelete, "sessions", nil)
	case "sign-out-app":
		return nil, who.signOutOf(wanted.ID)
	case "give-up":
		return who.giveUp(wanted.ID)
	case "remove-passkey":
		return nil, who.removePasskey(wanted.ID)
	case "remove-photo":
		if err := who.known(); err != nil {
			return nil, err
		}
		return nil, a.photos.remove(who.claims.ID)
	case "it-was-me":
		list, err := who.changes(wanted.ID, "yes")
		if err != nil {
			return nil, err
		}
		return shownChanges(list), nil
	case "not-me":
		return who.notMe(wanted.ID)
	}
	return nil, errGone
}

// person is whoever holds the token. Identity checks the token at every call.
type person struct {
	*account
	token, visitor string
	ctx            context.Context
	claims         struct {
		ID       string `json:"sub"`
		Client   string `json:"azp"`
		SignedIn int64  `json:"auth_time"`
		Access   map[string]struct {
			Roles []string `json:"roles"`
		} `json:"resource_access"`
	}
}

// read only looks into the token. Nothing here is trusted before Identity has
// answered a call with it.
func (p *person) read() error {
	parts := strings.Split(p.token, ".")
	if len(p.token) > 8192 || len(parts) != 3 {
		return errSignIn
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(body, &p.claims) != nil || !slices.Contains(ownClients, p.claims.Client) {
		return errSignIn
	}
	return nil
}

// known lets Identity check the token. After that its content can be relied on.
func (p *person) known() error {
	var anything map[string]any
	return p.ask(http.MethodGet, "", &anything)
}

func (p *person) ask(method, what string, into any) error {
	target := p.identity.JoinPath("realms", p.space, "account", what).String()
	if what == "" {
		target += "/?userProfileMetadata=false"
	}
	request, err := http.NewRequestWithContext(p.ctx, method, target, nil)
	if err != nil {
		return err
	}
	request.Host = p.host
	for name, value := range map[string]string{"Authorization": "Bearer " + p.token, "Accept": "application/json", "X-Forwarded-For": p.visitor,
		"X-Forwarded-Proto": "https", "X-Forwarded-Host": p.host} {
		request.Header.Set(name, value)
	}
	response, err := p.client.Do(request)
	if err != nil {
		return errIdentity
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return errSignIn
	case response.StatusCode == http.StatusNotFound:
		return errGone
	case response.StatusCode >= 300:
		return errIdentity
	case into == nil:
		return nil
	}
	if json.NewDecoder(io.LimitReader(response.Body, maxAnswer)).Decode(into) != nil {
		return errIdentity
	}
	return nil
}

type passkey struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Added int64  `json:"added"`
}

type waysIn struct {
	Passkeys []passkey `json:"passkeys"`
	Password int64     `json:"password"`
	Codes    int       `json:"codes"`
}

func (p *person) ways() (waysIn, error) {
	var groups []struct {
		Type string `json:"type"`
		Held []struct {
			Credential struct {
				ID      string `json:"id"`
				Name    string `json:"userLabel"`
				Created int64  `json:"createdDate"`
				Data    string `json:"credentialData"`
			} `json:"credential"`
		} `json:"userCredentialMetadatas"`
	}
	found := waysIn{Passkeys: []passkey{}}
	if err := p.ask(http.MethodGet, "credentials", &groups); err != nil {
		return found, err
	}
	for _, group := range groups {
		for _, held := range group.Held {
			c := held.Credential
			switch group.Type {
			case passkeyType:
				found.Passkeys = append(found.Passkeys, passkey{c.ID, c.Name, c.Created})
			case "password":
				found.Password = c.Created
			case codesType:
				var data struct {
					Left int `json:"remainingCodes"`
				}
				if json.Unmarshal([]byte(c.Data), &data) == nil {
					found.Codes += data.Left
				}
			}
		}
	}
	slices.SortFunc(found.Passkeys, func(x, y passkey) int { return int(x.Added - y.Added) })
	return found, nil
}

// removePasskey refuses to leave an account with only a password, and ends every
// other session, because nobody can tell which ones came from the lost device.
func (p *person) removePasskey(id string) error {
	p.removing.Lock() // Two at the same moment must not remove the last two.
	defer p.removing.Unlock()
	ways, err := p.ways()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(ways.Passkeys, func(k passkey) bool { return k.ID == id }) {
		return errGone
	}
	if len(ways.Passkeys) == 1 && ways.Codes == 0 {
		return errLastWay
	}
	// Identity has accepted the token now, so its content can be relied on.
	if p.now().Sub(time.Unix(p.claims.SignedIn, 0)) > freshFor {
		return errAgain
	}
	if err := p.ask(http.MethodDelete, "credentials/"+id, nil); err != nil {
		return err
	}
	return p.ask(http.MethodDelete, "sessions", nil)
}

type session struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Apps  []string `json:"apps"`
	Used  int64    `json:"used"`
	Here  bool     `json:"here"`

	system     string
	phone, web bool
}

func (p *person) sessions() ([]*session, map[string]bool, error) {
	var devices []struct {
		System   string `json:"os"`
		Sessions []struct {
			ID      string `json:"id"`
			Used    int64  `json:"lastAccess"`
			Browser string `json:"browser"`
			Here    bool   `json:"current"`
			Clients []struct {
				ID string `json:"clientId"`
			} `json:"clients"`
		} `json:"sessions"`
	}
	if err := p.ask(http.MethodGet, "sessions/devices", &devices); err != nil {
		return nil, nil, err
	}
	used, byID, list := map[string]bool{}, map[string]*session{}, []*session{}
	for _, device := range devices {
		for _, s := range device.Sessions {
			// A phone's lasting sign-in and the browser that it began in share one ID.
			one := byID[s.ID]
			if one == nil {
				browser, _, _ := strings.Cut(s.Browser, "/")
				one = &session{ID: s.ID, Apps: []string{}, Title: on(browser, device.System), system: device.System}
				byID[s.ID], list = one, append(list, one)
			}
			one.Used, one.Here = max(one.Used, s.Used), one.Here || s.Here
			for _, c := range s.Clients {
				app, phone := p.find(c.ID)
				one.phone, one.web = one.phone || phone, one.web || !phone
				if app == nil {
					continue
				}
				used[app.Client] = true
				if !slices.Contains(one.Apps, app.Title) {
					one.Apps = append(one.Apps, app.Title)
				}
			}
		}
	}
	for _, one := range list {
		if one.phone && !one.web && !one.Here {
			one.Title, one.Apps = on(strings.Join(one.Apps, ", "), one.system), []string{}
		}
	}
	slices.SortFunc(list, func(x, y *session) int {
		switch {
		case x.Here != y.Here && x.Here:
			return -1
		case x.Here != y.Here:
			return 1
		case x.Used != y.Used:
			return int(y.Used - x.Used)
		}
		return strings.Compare(x.ID, y.ID)
	})
	return list, used, nil
}

// on names a browser or an app and its system in words, without "Other".
func on(what, system string) string {
	unknown := func(s string) bool { return s == "" || s == "Other" || s == "Unknown" }
	switch what = strings.TrimSuffix(strings.TrimSpace(what), " Mobile"); {
	case unknown(what) && unknown(system):
		return "Unknown device"
	case unknown(what):
		return system
	case unknown(system):
		return what
	}
	return what + " on " + system
}

type myApp struct {
	Title string `json:"title"`
	About string `json:"about"`
	Icon  string `json:"icon"`
	URL   string `json:"url,omitempty"`

	Client string      `json:"client"`
	Name   string      `json:"name"`
	Learns []string    `json:"learns"`
	Can    [][2]string `json:"can"`
	After  string      `json:"after,omitempty"`
	Open   bool        `json:"open"`   // Signed in somewhere.
	Lasts  bool        `json:"lasts"`  // See app.
	Chosen bool        `json:"chosen"` // The person who runs this GoreeCloud gave it.
	Yours  bool        `json:"yours"`  // The person may give it up alone.
	// When the person's time with it began and ends, in milliseconds.
	Since int64 `json:"since,omitempty"`
	Until int64 `json:"until,omitempty"`
}

// holds says whether the person uses this app, and whether as somebody who looks after it.
func (p *person) holds(one *app) (any, more bool) {
	for _, role := range p.claims.Access[one.Client].Roles {
		if slices.Contains(one.Roles, role) {
			any, more = true, more || role != one.User
		}
	}
	return any, more
}

// signOutOf ends one app's sign-ins on every device. Other apps and this page stay signed in.
func (p *person) signOutOf(client string) error {
	one, _ := p.find(client)
	if one == nil || one.Client != client || client == phoneClient {
		return errGone
	}
	for _, each := range append([]string{client}, one.OnPhone...) {
		if err := p.ask(http.MethodDelete, "sessions/apps/"+each, nil); err != nil && !errors.Is(err, errGone) {
			return err
		}
	}
	return nil
}

// giveUp takes the person's own access to an app away. Only the person who runs this
// GoreeCloud can give it back, so it needs a fresh sign-in. Somebody who looks after
// the app keeps it: nobody may be left to do that.
func (p *person) giveUp(client string) (any, error) {
	one, _ := p.find(client)
	if one == nil || one.Client != client || len(one.Roles) == 0 {
		return nil, errGone
	}
	if _, err := p.askRecord(map[string]string{"give": client}); err != nil {
		return nil, err
	}
	// The access is gone. Identity lets nobody in any more, and an app that is still open stops within minutes.
	return map[string]bool{"everywhere": p.signOutOf(client) == nil}, nil
}

func (p *person) me() (any, error) {
	var profile struct {
		Username string `json:"username"`
		First    string `json:"firstName"`
		Last     string `json:"lastName"`
		Email    string `json:"email"`
		More     struct {
			Ends []string `json:"access-ends"`
		} `json:"attributes"`
	}
	if err := p.ask(http.MethodGet, "", &profile); err != nil {
		return nil, err
	}
	ends := windows(profile.More.Ends)
	ways, err := p.ways()
	if err != nil {
		return nil, err
	}
	sessions, used, err := p.sessions()
	if err != nil {
		return nil, err
	}
	apps := []myApp{}
	for _, one := range p.apps {
		allowed, chosen, more := used[one.Client], len(one.Roles) > 0, false
		if chosen {
			allowed, more = p.holds(&one)
		}
		w, limited := ends[one.Client]
		if allowed && !(limited && w.over(p.now())) {
			apps = append(apps, myApp{Since: w.Begin * 1000, Until: w.End * 1000, Title: one.Title, About: one.About, Icon: one.Icon, URL: one.URL, Client: one.Client, Name: one.Name, Learns: append([]string{}, one.Learns...), Can: append([][2]string{}, one.Can...),
				After: one.After, Open: used[one.Client], Lasts: one.Lasts, Chosen: chosen, Yours: chosen && !more && p.record != ""})
		}
	}
	return map[string]any{"username": profile.Username, "first": profile.First, "name": strings.TrimSpace(profile.First + " " + profile.Last), "email": profile.Email,
		"ways": ways, "allCodes": totalCodes, "sessions": sessions, "apps": apps, "contact": p.contact,
		"photos": p.photos.folder != "", "photo": p.photos.added(p.claims.ID)}, nil
}
