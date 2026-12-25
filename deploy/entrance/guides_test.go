// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The last step of a first sign-in ends at My account. Everything else goes where Identity sends it.
func TestWhereAFirstSignInEnds(t *testing.T) {
	const step = "/realms/personal/login-actions/required-action?session_code=x&execution="
	const done = "https://identity.example.org/account/#ready"
	for _, one := range []struct{ name, method, at, to, want string }{
		{"Identity's own page", "POST", step + lastStep, "https://identity.example.org/ready?state=s&code=c", done},
		{"an app with a page", "POST", step + lastStep, "https://files.example.org/callback?code=c", done + "=drive"},
		{"an app on a phone", "POST", step + lastStep, "org.example.files:/callback?code=c", ""},
		{"an unknown page", "POST", step + lastStep, "https://other.example.org/callback?code=c", ""},
		{"a name that only looks alike", "POST", step + lastStep, "https://files.example.org.other.example/callback?code=c", ""},
		{"another step comes next", "POST", step + lastStep, "https://identity.example.org/realms/personal/login-actions/required-action?execution=y", ""},
		{"it was refused", "POST", step + lastStep, "https://files.example.org/callback?error=access_denied", ""},
		{"chosen in My account", "POST", step + lastStep, "https://identity.example.org/account/?code=c&kc_action_status=success", ""},
		{"a step that somebody chose", "POST", step + lastStep, "https://files.example.org/callback?code=c&kc_action_status=success", ""},
		{"an unprotected address", "POST", step + lastStep, "http://files.example.org/callback?code=c", ""},
		{"an earlier step", "POST", step + "UPDATE_PASSWORD", "https://files.example.org/callback?code=c", ""},
		{"only looked at", "GET", step + lastStep, "https://files.example.org/callback?code=c", ""},
		{"an ordinary sign-in", "POST", form + "&execution=" + lastStep, "https://files.example.org/callback?code=c", ""},
	} {
		identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", one.to)
			w.Header().Set("Set-Cookie", "KEYCLOAK_IDENTITY=mno;Path=/realms/personal/;Secure;HttpOnly")
			w.WriteHeader(http.StatusFound)
		}))
		at, _ := url.Parse(identity.URL)
		e := newEntrance("identity.example.org", "personal", at)
		e.account, _ = newAccount("identity.example.org", "personal", "", testApps, at)
		q := httptest.NewRequest(one.method, "http://web"+one.at, nil)
		q.Header.Set("X-Forwarded-For", me)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, q)
		identity.Close()
		if one.want == "" {
			one.want = one.to
		}
		if got := w.Header().Get("Location"); got != one.want || w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Set-Cookie"), "KEYCLOAK_IDENTITY=mno") {
			t.Errorf("%s: %d %s", one.name, w.Code, got)
		}
	}
}

func TestEachAdministratorSeesTheSetupOnce(t *testing.T) {
	d := newDesk(t)
	d.want(401, "sign-in", d.ask("POST", "/api/guide", `{"guide":"setup"}`, nil))
	d.signIn(alex)
	seen := func() (list []string) {
		var all struct {
			Guides []string `json:"guides"`
		}
		if json.Unmarshal(d.ask("GET", "/api/everything", "", nil).Body.Bytes(), &all) != nil || all.Guides == nil {
			t.Fatal("no list of guides")
		}
		return all.Guides
	}
	if got := seen(); len(got) != 0 {
		t.Error("seen before the first visit:", got)
	}
	d.want(400, "request", d.ask("POST", "/api/guide", `{"guide":"../known"}`, nil))
	for range 3 {
		d.want(200, "{}", d.ask("POST", "/api/guide", `{"guide":"setup"}`, nil))
	}
	if got := strings.Join(seen(), " "); got != "setup" {
		t.Error("got", got)
	}
	file := filepath.Join(d.admin.folder, guidesFile)
	text, err := os.ReadFile(file)
	if info, _ := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 || strings.Contains(string(text), "Alex") || strings.Contains(string(text), sam) {
		t.Errorf("%v %s", err, text)
	}
	if got := d.admin.guides.of(d.admin.folder, sam); len(got) != 0 {
		t.Error("another administrator has seen it:", got)
	}
	// A damaged file only means that it shows again.
	os.WriteFile(file, []byte("{"), 0o600)
	if got := seen(); len(got) != 0 {
		t.Error(got)
	}
	d.want(200, "{}", d.ask("POST", "/api/guide", `{"guide":"tips"}`, nil))
	if got := strings.Join(seen(), " "); got != "tips" {
		t.Error(got)
	}
}
