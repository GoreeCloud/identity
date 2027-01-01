// SPDX-License-Identifier: Apache-2.0

// Command entrance stands between the public web server and Identity.
//
// It lets through only what signing in needs, and limits how often one visitor
// can try a password. It keeps no names, passwords or addresses, and logs none.
// Services on the same machine have a door of their own; see services.go.
package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	visitorPort, servicePort = ":8080", ":8081"

	maxBody = 100 << 10
	maxOpen = 128 // Requests at the same time, for everyone together.

	// Pages and their files, for one visitor.
	requestBurst, requestRefill = 300, 100 * time.Millisecond
	// Passwords and recovery codes. Identity pauses an account after 10 wrong
	// ones, so one visitor alone cannot do that quickly.
	secretBurst, secretRefill = 8, 10 * time.Minute
	// Identity also pauses an account after two wrong tries within a second.
	secretGap = 1200 * time.Millisecond

	// How long a sign-in may take. Identity itself forgets it after this time.
	signInTime = 30 * time.Minute

	lastStep       = "CONFIGURE_RECOVERY_AUTHN_CODES" // The last step of a first sign-in.
	newPasskeyStep = "webauthn-register-passwordless"
)

// A phone may close the browser while its owner looks something up. Cookies
// without a lifetime are then gone, and the sign-in cannot go on. These two only
// find the sign-in that is under way. The one that keeps a person signed in is not here.
var underWay = map[string]bool{"AUTH_SESSION_ID": true, "KC_RESTART": true}

// keepSignIn gives those cookies a lifetime, unless Identity set or ended one.
func keepSignIn(answer *http.Response) error {
	lines := answer.Header["Set-Cookie"]
	for i, line := range lines {
		cookie, err := http.ParseSetCookie(line)
		if err == nil && underWay[cookie.Name] && cookie.Value != "" && cookie.MaxAge == 0 && cookie.RawExpires == "" {
			lines[i] = line + ";Max-Age=" + strconv.Itoa(int(signInTime.Seconds()))
		}
	}
	return nil
}

// finish changes where the last step of a first sign-in leads: to My account, which
// says that everything is ready and then opens the app. Identity has already kept
// the person signed in, so the app needs no second sign-in. A phone app waits for
// its own answer, so it gets that, and so does every page that is not known here.
func (e *entrance) finish(answer *http.Response) {
	r := answer.Request
	if e.account == nil || answer.StatusCode != http.StatusFound || r.Method != http.MethodPost ||
		r.URL.Path != "/realms/"+e.space+"/login-actions/required-action" || r.URL.Query().Get("execution") != lastStep {
		return
	}
	to, err := url.Parse(answer.Header.Get("Location"))
	// A step that somebody chose in My account comes back with its result.
	if err != nil || to.Scheme != "https" || !to.Query().Has("code") || to.Query().Has("kc_action_status") {
		return
	}
	if to.Host == e.host && to.Path == "/ready" {
		answer.Header.Set("Location", "https://"+e.host+accountRoot+"#ready")
		return
	}
	for _, one := range e.account.apps {
		if at, err := url.Parse(one.URL); err == nil && one.URL != "" && at.Host == to.Host {
			answer.Header.Set("Location", "https://"+e.host+accountRoot+"#ready="+one.Icon)
			return
		}
	}
}

type entrance struct {
	host, space  string
	proxy        *httputil.ReverseProxy
	allowed      func(*http.Request) bool
	account      *account // My account, only at the visitors' door.
	devices      *devices // Also only there.
	open         chan struct{}
	requests     *allowance
	secrets      *allowance
	mu           sync.Mutex
	next         map[netip.Prefix]time.Time
	now          func() time.Time
	pause        func(time.Duration)
	announcement func(string)
}

func newEntrance(host, space string, identity *url.URL) *entrance {
	e := &entrance{host: host, space: space, open: make(chan struct{}, maxOpen), requests: newAllowance(requestBurst, requestRefill),
		secrets: newAllowance(secretBurst, secretRefill), next: map[netip.Prefix]time.Time{}, now: time.Now, pause: time.Sleep,
		announcement: func(text string) { log.Print(text) }}
	e.allowed = e.signingIn
	e.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// Rewrite has already removed every forwarding header that a visitor sent.
			r.SetURL(identity)
			r.Out.Host = host
			for _, name := range []string{"X-Real-Ip", "X-Forwarded-Port", "X-Forwarded-Prefix"} {
				r.Out.Header.Del(name)
			}
			r.Out.Header.Set("X-Forwarded-For", visitor(r.In).String())
			r.Out.Header.Set("X-Forwarded-Proto", "https")
			r.Out.Header.Set("X-Forwarded-Host", host)
		},
		ModifyResponse: func(answer *http.Response) error {
			e.finish(answer)
			return keepSignIn(answer)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	return e
}

// visitor is the address that the web server saw. Only its own entry counts,
// which is the last one.
func visitor(r *http.Request) netip.Addr {
	lines := r.Header.Values("X-Forwarded-For")
	if len(lines) == 0 {
		return netip.Addr{}
	}
	entries := strings.Split(lines[len(lines)-1], ",")
	address, err := netip.ParseAddr(strings.TrimSpace(entries[len(entries)-1]))
	if err != nil {
		return netip.Addr{}
	}
	return address
}

// signingIn lists every address that signing in needs. Administration, the
// engine's own realm, registration and the account interface are not here.
func (e *entrance) signingIn(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodOptions:
	default:
		return false
	}
	at := r.URL.Path
	if !plain(r) {
		return false
	}
	realm := "/realms/" + e.space
	if at == realm+"/protocol/openid-connect/auth" && !plainStart(r.URL.RawQuery) || strings.HasPrefix(at, realm+"/protocol/openid-connect/ext/") {
		return false
	}
	return at == realm+"/.well-known/openid-configuration" || strings.HasPrefix(at, realm+"/protocol/openid-connect/") ||
		strings.HasPrefix(at, realm+"/login-actions/") || strings.HasPrefix(at, "/resources/")
}

// steps are the extra steps that an app or a page may ask for at a sign-in.
var steps = map[string]bool{"UPDATE_PASSWORD": true, newPasskeyStep: true, lastStep: true}

// plainStart refuses a sign-in that asks for any other step, above all for removing
// a sign-in method without My account's protection. It also refuses the ways to hand
// over a sign-in's settings that this program cannot read.
func plainStart(settings string) bool {
	given, err := url.ParseQuery(settings)
	if err != nil || given.Has("request") || given.Has("request_uri") {
		return false
	}
	return !slices.ContainsFunc(given["kc_action"], func(step string) bool { return !steps[step] })
}

// plain refuses every spelling that Identity might read differently.
func plain(r *http.Request) bool {
	at := r.URL.Path
	return r.URL.EscapedPath() == at && path.Clean(at) == strings.TrimSuffix(at, "/") && !strings.ContainsAny(at, ";\\%")
}

var errRefused = errors.New("refused")

// holdsSecret reports whether this request tries a password or recovery code.
// It returns errRefused for a password sent by an app, which the rules forbid.
func (e *entrance) holdsSecret(r *http.Request) (bool, error) {
	if r.Method != http.MethodPost {
		return false, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return false, err
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	r.TransferEncoding = nil
	if len(body) == 0 {
		return false, nil
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/x-www-form-urlencoded" {
		return false, errRefused
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth") && !plainStart(string(body)) {
		return false, errRefused
	}
	for _, grant := range form["grant_type"] {
		if grant == "password" {
			return false, errRefused
		}
	}
	return form.Has("password") || form.Has("recoveryCodeInput"), nil
}

// wait keeps two tries of one visitor apart, such as a double click.
func (e *entrance) wait(from netip.Prefix) {
	e.mu.Lock()
	now := e.now()
	at := now
	if next := e.next[from]; next.After(now) {
		at = next
	}
	for name, next := range e.next {
		if !next.After(now) {
			delete(e.next, name)
		}
	}
	e.next[from] = at.Add(secretGap)
	e.mu.Unlock()
	if at.After(now) {
		e.pause(at.Sub(now))
	}
}

func (e *entrance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	address := visitor(r)
	if !address.IsValid() {
		w.WriteHeader(http.StatusBadRequest) // Not from the web server.
		return
	}
	own := e.account != nil && plain(r) && e.account.owns(r.URL.Path)
	if !own && !e.allowed(r) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	from := home(address)
	if !e.requests.spend(from, e.now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	select {
	case e.open <- struct{}{}:
		defer func() { <-e.open }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if own {
		e.account.serve(w, r, address.String())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	secret, err := e.holdsSecret(r)
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if secret {
		if !e.secrets.spend(from, e.now()) {
			e.announcement("one visitor has used up all password tries")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		e.wait(from)
	}
	if e.devices != nil {
		e.devices.note(r)
	}
	e.proxy.ServeHTTP(w, r)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "admin" {
		runAdmin()
	}
	if len(os.Args) == 2 && os.Args[1] == "check-admin" {
		answers(adminPort, ownPort)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "check" {
		// Any answer shows that it runs. Without a visitor's address it is 400.
		answers(visitorPort, servicePort, devicePort)
		return
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	host, space := os.Getenv("ENTRANCE_HOST"), os.Getenv("ENTRANCE_SPACE")
	identity, err := url.Parse(os.Getenv("ENTRANCE_IDENTITY"))
	if host == "" || space == "" || err != nil || identity.Host == "" {
		log.Fatal("set ENTRANCE_HOST, ENTRANCE_SPACE and ENTRANCE_IDENTITY")
	}
	serve := func(at string, handler http.Handler) {
		server := &http.Server{Addr: at, Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: log.New(io.Discard, "", 0)}
		log.Fatal(server.ListenAndServe())
	}
	visitors := newEntrance(host, space, identity)
	if visitors.account, err = newAccount(host, space, os.Getenv("ENTRANCE_CONTACT"), os.Getenv("ENTRANCE_APPS"), identity); err != nil {
		log.Fatal("ENTRANCE_APPS is not a list of apps")
	}
	visitors.account.record = os.Getenv("ENTRANCE_RECORD")
	visitors.account.photos.folder = os.Getenv("ENTRANCE_PHOTOS")
	visitors.devices = newDevices()
	inside, err := prefixes(os.Getenv("ENTRANCE_INSIDE"))
	if err != nil {
		log.Fatal("ENTRANCE_INSIDE is not a list of networks")
	}
	go serve(devicePort, deviceDoor(visitors.devices, inside))
	go serve(servicePort, newServiceDoor(host, space, identity))
	serve(visitorPort, visitors)
}

// answers ends this program with an error if one of these doors does not answer.
func answers(ports ...string) {
	for _, port := range ports {
		response, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://127.0.0.1" + port + "/")
		if err != nil || response.StatusCode != http.StatusBadRequest {
			os.Exit(1)
		}
	}
}
