// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const lensApps = `[{"client":"files-app","title":"Files","name":"Made-Up Files","about":"Your files","icon":"drive","url":"https://files.example.org/","roles":["filesUser","filesAdmin"],"user":"filesUser","on_phone":["files-android"],
		"learns":["name","username","email"],"can":[["Open your own files","And nobody else's"]],"after":"Your files stay there."},
	{"client":"find-app1","title":"Find","name":"Made-Up Find","icon":"search","url":"https://find.example.org/","learns":[],"can":[],"lasts":true}]`

func lensPage(t *testing.T) *page {
	p := newPage(t)
	p.own.apps = nil
	if err := json.Unmarshal([]byte(lensApps), &p.own.apps); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *page) role(names ...string) string {
	return p.token(map[string]any{"resource_access": map[string]any{"files-app": map[string]any{"roles": names}}})
}

func TestMyAccountSaysWhatAnAppKnows(t *testing.T) {
	p := lensPage(t)
	p.own.record = "http://record.invalid/"
	apps := func(token string) []myApp {
		var got struct{ Apps []myApp }
		if w := p.call("GET", "me", token, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return got.Apps
	}
	got := apps(p.role("filesUser"))
	// Nobody has signed in to Find here, and it has no roles.
	if len(got) != 1 || got[0].Client != "files-app" || got[0].Name != "Made-Up Files" || !slices.Equal(got[0].Learns, []string{"name", "username", "email"}) || got[0].Can[0][0] != "Open your own files" ||
		got[0].After == "" || !got[0].Open || !got[0].Chosen || !got[0].Yours || got[0].Lasts {
		t.Errorf("%+v", got)
	}
	if got := apps(p.role("filesAdmin")); len(got) != 1 || got[0].Yours {
		t.Errorf("somebody who looks after the app may give it up: %+v", got)
	}
	p.own.record = ""
	if got := apps(p.role("filesUser")); got[0].Yours {
		t.Error("without the admin app nobody could write it down")
	}
	if w := p.call("GET", "me", p.token(nil), ""); strings.Contains(w.Body.String(), "filesUser") {
		t.Error("the page is told a role's name")
	}
}

func TestSigningOutOfOneApp(t *testing.T) {
	p := lensPage(t)
	if w := p.call("POST", "sign-out-app", p.token(nil), `{"id":"files-app"}`); w.Code != 204 || fmt.Sprint(p.engine.calls) != "[DELETE /sessions/apps/files-app DELETE /sessions/apps/files-android]" {
		t.Error(w.Code, p.engine.calls)
	}
	p.engine.calls = nil
	// Neither this page itself, nor a part of an app, nor a client that is no app of this list.
	for _, client := range []string{accountClient, phoneClient, "files-android", "somebody-else"} {
		if w := p.call("POST", "sign-out-app", p.token(nil), `{"id":"`+client+`"}`); w.Code != 404 {
			t.Error(client, w.Code)
		}
	}
	if len(p.engine.calls) != 0 {
		t.Error(p.engine.calls)
	}
	p.engine.refuse = 500
	if w := p.call("POST", "sign-out-app", p.token(nil), `{"id":"files-app"}`); w.Code != 503 {
		t.Error(w.Code)
	}
}

func TestGivingUpAnAppAsksTheRecordFirst(t *testing.T) {
	p, status, asked := lensPage(t), 200, []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, string(body))
		w.WriteHeader(status)
		fmt.Fprint(w, "null")
	}))
	defer server.Close()
	p.own.record = server.URL
	token := p.role("filesUser")
	for answers, want := range map[int]int{http.StatusPreconditionRequired: 403, 404: 404, 401: 401, 403: 503, 500: 503} {
		status = answers
		if w := p.call("POST", "give-up", token, `{"id":"files-app"}`); w.Code != want {
			t.Error("the record answers", answers, "and the page hears", w.Code)
		}
	}
	if len(p.engine.calls) != 0 {
		t.Error("signed out although nothing was given up", p.engine.calls)
	}
	status, asked = 200, nil
	if w := p.call("POST", "give-up", token, `{"id":"files-app"}`); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"everywhere":true}` || fmt.Sprint(asked) != `[{"give":"files-app"}]` || len(p.engine.calls) != 2 {
		t.Error(w.Code, w.Body, asked, p.engine.calls)
	}
	// The access is gone then, also when signing out fails.
	p.engine.refuse = 500
	if w := p.call("POST", "give-up", token, `{"id":"files-app"}`); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"everywhere":false}` {
		t.Error(w.Code, w.Body)
	}
	asked = nil
	for _, client := range []string{"find-app1", "files-android", phoneClient, "somebody-else"} {
		if w := p.call("POST", "give-up", token, `{"id":"`+client+`"}`); w.Code != 404 || len(asked) != 0 {
			t.Error(client, w.Code, asked)
		}
	}
}

func (d *desk) ticket(client, who string, signedIn time.Time) string {
	body, _ := json.Marshal(map[string]any{"azp": client, "sub": who, "sid": "sitting-" + who, "auth_time": signedIn.Unix()})
	return "e30." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
}

func TestAPersonGivesUpOnlyTheOwnAccess(t *testing.T) {
	d := newDesk(t)
	d.own(sam) // The first look.
	d.office.happened("LOGIN", sam, passkeyType, d.office.at, nil)
	mine, its := sam+" id-of-files-app", `{"give":"files-app"}`
	d.office.roles[mine], d.office.roles[alex+" id-of-files-app"] = []string{"filesUser"}, []string{"filesAdmin"}
	now := d.ticket(accountClient, sam, d.office.at)
	for name, c := range map[string]struct {
		status      int
		token, body string
	}{
		"an old sign-in":             {http.StatusPreconditionRequired, d.ticket(accountClient, sam, d.office.at.Add(-time.Hour)), its},
		"without a time":             {http.StatusPreconditionRequired, tokenOf(accountClient, sam), its},
		"another app's token":        {401, d.ticket("files-app", sam, d.office.at), its},
		"a refused token":            {401, d.ticket(accountClient, "nobody-at-all", d.office.at), its},
		"an app without permissions": {404, now, `{"give":"another-app"}`},
		"Identity Admin itself":      {404, d.ticket(accountClient, alex, d.office.at), `{"give":"` + adminClient + `"}`},
		"who looks after the app":    {404, d.ticket(accountClient, alex, d.office.at), its},
		"for somebody else":          {400, now, `{"give":"files-app","person":"` + alex + `"}`},
		"together with an answer":    {400, now, `{"give":"files-app","id":"change-of-a-word","mine":"yes"}`},
		"a way out of the address":   {400, now, `{"give":"../../../x"}`},
	} {
		if w := d.door(c.token, c.body, nil); w.Code != c.status {
			t.Errorf("%s: %d, want %d", name, w.Code, c.status)
		}
	}
	if !slices.Equal(d.office.roles[mine], []string{"filesUser"}) || !slices.Equal(d.office.roles[alex+" id-of-files-app"], []string{"filesAdmin"}) {
		t.Fatal("a refused request changed something", d.office.roles)
	}
	d.office.calls = nil
	d.want(200, "", d.door(now, its, nil))
	if len(d.office.roles[mine]) != 0 || len(d.office.calls) != 1 || !strings.HasPrefix(d.office.calls[0], "DELETE ") {
		t.Error(d.office.roles, d.office.calls)
	}
	c := d.own(sam)[0]
	if c.Kind != appChanged || c.By != byPerson || c.About != "Files" || c.Before != "user" || c.After != "" || c.Asks {
		t.Errorf("%+v", c)
	}
	// The administrator hears about it, with everything that is known.
	whole, _ := d.admin.record.find(c.ID)
	if whole.Seen != 0 || whole.Admin != "" || whole.How != passkeyType || whole.Where != accountClient || whole.Address != "203.0.113.24" {
		t.Errorf("%+v", whole)
	}
	d.want(404, "", d.door(now, its, nil))
}
