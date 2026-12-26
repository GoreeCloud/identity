// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
	"golang.org/x/oauth2"
)

// lasting is a gate whose sign-ins last for 14 days, and what it said.
type lasting struct {
	identity *standIn
	config   Config
	file     string
	said     []string
}

func setUpLasting(t *testing.T) *lasting {
	t.Helper()
	identity := newStandIn(t)
	identity.scope = "openid offline_access"
	key, err := accesstoken.NewClientKey()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(identity.server.Certificate())
	folder := filepath.Join(t.TempDir(), "kept")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	l := &lasting{identity: identity, file: filepath.Join(folder, keptName)}
	l.config = Config{Origin: app, Issuer: identity.issuer(), ClientID: "app-web", Key: key, RootCAs: pool, Days: 14, Keep: folder, Say: func(what string) { l.said = append(l.said, what) }}
	return l
}

// start is also what happens after a restart: nothing is left but the folder.
func (l *lasting) start(t *testing.T) *Gate {
	t.Helper()
	gate, err := New(context.Background(), l.config)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

// pass lets time go by for everybody.
func (l *lasting) pass(gate *Gate, by time.Duration) {
	later(gate, by)
	l.identity.ahead += by
}

func (l *lasting) read(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(l.file)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestALongSignInEndsAfterItsDays(t *testing.T) {
	l := setUpLasting(t)
	l.identity.somebody = ann
	gate := l.start(t)
	b := opens(gate, t)
	sent := b.send(Prefix+"start?to=/", nil)
	done := b.send(l.identity.visit(sent.Header.Get("Location")), nil)
	for _, c := range done.Cookies() {
		if c.Name == sessionCookie && c.MaxAge != 14*24*3600 {
			t.Error("the browser forgets it after", c.MaxAge)
		}
	}
	for range 13 {
		l.pass(gate, 24*time.Hour)
		b.is(b.page("/"), 204, ann)
	}
	l.pass(gate, 23*time.Hour) // A whole day without use is nothing.
	b.is(b.page("/"), 204, ann)
	l.pass(gate, 2*time.Hour)
	b.is(b.send(Prefix+"check", nil), 204, "") // Using it did not add any days.
}

func TestALongSignInSurvivesRestarts(t *testing.T) {
	l := setUpLasting(t)
	l.identity.somebody = ann
	b := opens(l.start(t), t)
	b.signIn(l.identity, "/")
	l.identity.somebody = "" // Nobody is signed in at Identity any more. Only the kept session counts.
	posts := l.identity.posts
	b.gate = l.start(t)
	b.is(b.page("/"), 204, ann)
	if l.identity.posts != posts {
		t.Error("a restart alone is no reason to ask Identity")
	}

	l.identity.hurried, l.identity.somebody = true, ben
	b = opens(l.start(t), t)
	b.signIn(l.identity, "/")
	l.identity.somebody = ""
	for range 3 { // Each time, Identity replaces the refresh token and refuses the earlier one.
		posts = l.identity.posts
		b.is(b.page("/"), 204, ben)
		if l.identity.posts != posts+1 {
			t.Error("did not ask Identity")
		}
		b.gate = l.start(t)
	}
	if len(l.said) != 0 {
		t.Error(l.said)
	}
}

func TestTheFileOpensNothing(t *testing.T) {
	l := setUpLasting(t)
	l.identity.somebody = ann
	b := opens(l.start(t), t)
	b.signIn(l.identity, "/")
	raw := l.read(t)
	if info, _ := os.Stat(l.file); info.Mode().Perm() != 0o600 {
		t.Error("others can read the file")
	}
	var all []kept
	if json.Unmarshal(raw, &all) != nil || len(all) != 1 {
		t.Fatal("not one session")
	}
	for token := range l.identity.refresh {
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(all[0].Sealed, []byte(token)) {
			t.Error("the refresh token is readable")
		}
	}
	if bytes.Contains(raw, []byte(b.cookies[sessionCookie])) {
		t.Error("the cookie is in the file")
	}
	for name, change := range map[string]func(*kept){
		"another person":      func(k *kept) { k.Subject = ben },
		"another beginning":   func(k *kept) { k.Began = k.Began.Add(-time.Hour) },
		"another browser":     func(k *kept) { h := key(random()); k.Key = h[:] },
		"a changed token":     func(k *kept) { k.Sealed[len(k.Sealed)-1] ^= 1 },
		"no token":            func(k *kept) { k.Sealed = nil },
		"a strange name":      func(k *kept) { k.Subject = "a\r\nX-Admin: 1" },
		"from the future":     func(k *kept) { k.Began = k.Began.Add(time.Hour) },
		"used in the future":  func(k *kept) { k.Active = k.Active.Add(time.Hour) },
		"older than its days": func(k *kept) { k.Began = k.Began.Add(-15 * 24 * time.Hour) },
	} {
		_ = json.Unmarshal(raw, &all)
		change(&all[0])
		changed, _ := json.Marshal(all)
		if err := os.WriteFile(l.file, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		if l.start(t).store.find(b.cookies[sessionCookie]) != nil {
			t.Errorf("%s: found a session", name)
		}
		if err := os.WriteFile(l.file, changed, 0o600); err != nil { // The look above took it out.
			t.Fatal(err)
		}
		thief := opens(l.start(t), t)
		thief.cookies[sessionCookie] = b.cookies[sessionCookie]
		if who := thief.send(Prefix+"check", nil).Header.Get(AccountHeader); who != "" {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := os.WriteFile(l.file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	b.gate = l.start(t)
	b.is(b.page("/"), 204, ann) // The unchanged file still works, so the refusals above mean something.
}

func TestAnEndedSessionLeavesTheFile(t *testing.T) {
	for name, end := range map[string]func(*lasting, *browser){
		"signed out": func(_ *lasting, b *browser) { b.send(Prefix+"out", map[string]string{"Sec-Fetch-Site": "same-origin"}) },
		"blocked": func(l *lasting, b *browser) {
			clear(l.identity.refresh)
			later(b.gate, almost)
			b.send(Prefix+"check", nil)
		},
		"over": func(_ *lasting, b *browser) { later(b.gate, 14*24*time.Hour); b.send(Prefix+"check", nil) },
	} {
		l := setUpLasting(t)
		l.identity.somebody = ann
		b := opens(l.start(t), t)
		b.signIn(l.identity, "/")
		old := b.cookies[sessionCookie]
		end(l, b)
		if left := string(l.read(t)); left != "[]" {
			t.Errorf("%s: the file still holds %.80s", name, left)
		}
		b.gate = l.start(t)
		b.cookies[sessionCookie] = old
		b.is(b.send(Prefix+"check", nil), 204, "")
	}
}

func TestSigningOutRightAfterARestartEndsItAtIdentityToo(t *testing.T) {
	l := setUpLasting(t)
	l.identity.somebody = ann
	b := opens(l.start(t), t)
	b.signIn(l.identity, "/")
	b.gate = l.start(t)
	b.send(Prefix+"out", map[string]string{"Sec-Fetch-Site": "same-origin"})
	if l.identity.revoked != 1 || len(l.identity.refresh) != 0 {
		t.Fatal("the long sign-in still works at Identity")
	}
}

func TestARenewalDoesNotBringASessionBack(t *testing.T) {
	l := setUpLasting(t)
	gate := l.start(t)
	id, _ := gate.store.open(ann, &oauth2.Token{RefreshToken: "one"})
	current := gate.store.find(id)
	gate.store.close(id) // Signed out while the renewal was on its way.
	gate.store.renewed(id, current, &oauth2.Token{RefreshToken: "two"})
	if left := string(l.read(t)); left != "[]" || gate.store.find(id) != nil {
		t.Fatal("it is back:", left)
	}
}

func TestADamagedFileOnlySignsPeopleOut(t *testing.T) {
	l := setUpLasting(t)
	l.identity.somebody = ann
	if err := os.WriteFile(l.file, []byte("{half"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := opens(l.start(t), t)
	if len(l.said) != 1 || !strings.Contains(l.said[0], "damaged") {
		t.Error("said:", l.said)
	}
	b.signIn(l.identity, "/")
	b.gate = l.start(t)
	b.is(b.page("/"), 204, ann)
}

func TestAFullDiskKeepsPeopleSignedInUntilARestart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can always write")
	}
	l := setUpLasting(t)
	l.identity.somebody = ann
	b := opens(l.start(t), t)
	_ = os.Chmod(l.config.Keep, 0o500)
	defer os.Chmod(l.config.Keep, 0o700)
	b.signIn(l.identity, "/")
	b.is(b.page("/"), 204, ann)
	if len(l.said) == 0 || strings.Contains(strings.Join(l.said, ""), ann) {
		t.Error("said:", l.said)
	}
	if _, err := New(context.Background(), l.config); err == nil {
		t.Error("started although nothing can be kept")
	}
}

func TestLongSignInsNeedAPrivateFolder(t *testing.T) {
	l := setUpLasting(t)
	shared := filepath.Join(t.TempDir(), "shared")
	_ = os.Mkdir(shared, 0o755)
	_ = os.Chmod(shared, 0o755)
	for name, change := range map[string]func(*Config){
		"no folder": func(c *Config) { c.Keep = "" }, "a missing folder": func(c *Config) { c.Keep += "x" }, "a folder for everybody": func(c *Config) { c.Keep = shared },
		"no days": func(c *Config) { c.Days = 0 }, "days before today": func(c *Config) { c.Days = -1 }, "a year": func(c *Config) { c.Days = 365 },
	} {
		c := l.config
		change(&c)
		if _, err := New(context.Background(), c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestWithoutDaysNothingIsWritten(t *testing.T) {
	identity, gate := setUp(t) // The stand-in also checks that no long sign-in is asked for.
	identity.somebody = ann
	b := opens(gate, t)
	sent := b.send(Prefix+"start?to=/", nil)
	for _, c := range b.send(identity.visit(sent.Header.Get("Location")), nil).Cookies() {
		if c.Name == sessionCookie && c.MaxAge != int(sessionLimit.Seconds()) {
			t.Error("lasts", c.MaxAge)
		}
	}
	if gate.store.find(b.cookies[sessionCookie]).sealed != nil {
		t.Error("sealed for a file that is not there")
	}
	b.is(b.page("/"), http.StatusNoContent, ann)
}
