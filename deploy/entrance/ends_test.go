// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReadingAnEnd(t *testing.T) {
	for entry, want := range map[string]window{"an-app 200 100": {200, 100, false}, "an-app 200 100 let": {200, 100, true}, "an-app 200": {200, 0, false}, "an-app": {}, "an-app soon": {}, "an-app -5 3": {0, 3, false}} {
		if client, w := readWindow(entry); client != "an-app" || w != want {
			t.Errorf("%q: %s %+v", entry, client, w)
		}
	}
	got := windows([]string{"", "one 300 1", "one 200 1", "one 400 1", "two 100 1"})
	if len(got) != 2 || got["one"].End != 200 {
		t.Errorf("%+v", got)
	}
	if client, w := readWindow(window{5, 4, true}.entry("x")); client != "x" || w != (window{5, 4, true}) {
		t.Error(client, w)
	}
}

func (d *desk) ends(who string) []string {
	list, _ := d.office.people[who]["attributes"].(map[string]any)
	found := []string{}
	for _, one := range list[endsAttribute].([]any) {
		found = append(found, one.(string))
	}
	return found
}

// later lets time pass, and Alex sign in again with a passkey.
func (d *desk) later(by time.Duration) {
	d.office.at = d.office.at.Add(by)
	d.office.happened("LOGIN", alex, passkeyType, d.office.at, nil)
	d.signIn(alex)
}

func (d *desk) until(who, app string, at time.Time) string {
	return fmt.Sprintf(`{"id":%q,"app":%q,"until":%d}`, who, app, at.UnixMilli())
}

func TestAnEndIsSetMovedAndTakenAway(t *testing.T) {
	d := newDesk(t)
	d.admin.apps[0].Phones = []string{"files-android"}
	d.signIn(alex)
	now, week := d.office.at, d.office.at.Add(7*24*time.Hour)
	d.office.people[sam]["attributes"] = map[string]any{"locale": []any{"en"}, endsAttribute: []any{"another-app 99 1"}}
	// Who does not have the app gets no end, and nobody gets it by that.
	d.want(404, "not-found", d.ask("POST", "/api/until", d.until(sam, "files", week), nil))
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"`+sam+`","app":"files","as":"user"}`, nil))
	for name, body := range map[string]string{"the past": d.until(sam, "files", now.Add(-time.Hour)), "this moment": d.until(sam, "files", now), "far away": d.until(sam, "files", now.Add(3*366*24*time.Hour)),
		"before time began": `{"id":"` + sam + `","app":"files","until":-5}`, "no such app": d.until(sam, "nothing", week)} {
		if w := d.ask("POST", "/api/until", body, nil); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	d.want(200, "true", d.ask("POST", "/api/until", d.until(sam, "files", week), nil))
	want := []string{"another-app 99 1", fmt.Sprintf("files-app %d %d", week.Unix(), now.Unix()), fmt.Sprintf("files-android %d %d", week.Unix(), now.Unix())}
	if got := d.ends(sam); !slices.Equal(got, want) || d.office.people[sam]["attributes"].(map[string]any)["locale"] == nil || d.office.people[sam]["firstName"] != "Sam" {
		t.Error(got, d.office.people[sam])
	}
	d.want(200, fmt.Sprintf(`"until":{"files":{"begin":%d,"end":%d}}`, now.Unix()*1000, week.Unix()*1000), d.ask("GET", "/api/everything", "", nil))
	d.want(200, "true", d.ask("POST", "/api/let-end", `{"id":"`+sam+`","app":"files"}`, nil))
	d.want(200, `"let":true`, d.ask("GET", "/api/everything", "", nil))
	// More time begins where the first began, and the question comes back.
	more := week.Add(7 * 24 * time.Hour)
	d.later(24 * time.Hour)
	d.want(200, "true", d.ask("POST", "/api/until", d.until(sam, "files", more), nil))
	if got := d.ends(sam); got[1] != fmt.Sprintf("files-app %d %d", more.Unix(), now.Unix()) {
		t.Error(got)
	}
	c := d.admin.record.all()[0]
	if c.Kind != endChanged || c.About != "Files" || c.Until != more.Unix()*1000 || c.UntilBefore != week.Unix()*1000 || c.By != byAdmin {
		t.Errorf("%+v", c)
	}
	if mine := d.own(sam)[0]; mine.Kind != endChanged || mine.Until != more.Unix()*1000 || mine.Asks {
		t.Errorf("%+v", mine)
	}
	d.want(200, "true", d.ask("POST", "/api/until", `{"id":"`+sam+`","app":"files"}`, nil))
	if got := d.ends(sam); !slices.Equal(got, []string{"another-app 99 1"}) {
		t.Error(got)
	}
	// Somebody who administers the app has it without an end.
	d.want(200, "true", d.ask("POST", "/api/until", d.until(sam, "files", more), nil))
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"`+sam+`","app":"files","as":"admin"}`, nil))
	if got := d.ends(sam); len(got) != 1 {
		t.Error("the administrator of an app would lose it", got)
	}
	d.want(404, "", d.ask("POST", "/api/until", d.until(sam, "files", more), nil))
	// An old passkey is not enough to give more time, as for giving the app.
	d.office.at = d.office.at.Add(adminFresh + time.Minute)
	d.want(403, "sign-in-again", d.ask("POST", "/api/until", d.until(sam, "files", more), nil))
}

func TestAnEndThatIdentityDoesNotKeepIsNoEnd(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"`+sam+`","app":"files","as":"user"}`, nil))
	d.office.forgets = true
	before := len(d.admin.record.all())
	if w := d.ask("POST", "/api/until", d.until(sam, "files", d.office.at.Add(24*time.Hour)), nil); w.Code != 503 || len(d.admin.record.all()) != before {
		t.Error("the page would believe that there is an end", w.Code)
	}
}

func TestTheTimeIsOver(t *testing.T) {
	d := newDesk(t)
	d.admin.apps[0].Phones = []string{"files-android"}
	d.signIn(alex)
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"`+sam+`","app":"files","as":"user"}`, nil))
	d.want(200, "true", d.ask("POST", "/api/until", d.until(sam, "files", d.office.at.Add(2*time.Hour)), nil))
	sweep := func() {
		people, err := d.admin.look(context.Background())
		if err == nil {
			err = d.admin.sweep(context.Background(), people)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	role := sam + " id-of-files-app"
	d.office.calls = nil
	if sweep(); len(d.office.roles[role]) != 1 || len(d.office.calls) != 0 {
		t.Error("too early", d.office.calls)
	}
	d.later(2 * time.Hour)
	d.want(200, `"first":"Sam","email":"sam@example.org"`, d.ask("GET", "/api/everything", "", nil))
	var all struct{ People []shown }
	json.Unmarshal(d.ask("GET", "/api/everything", "", nil).Body.Bytes(), &all)
	for _, p := range all.People {
		if p.ID == sam && (p.Apps["files"] != "" || p.Until != nil) {
			t.Errorf("between the end and the next minute: %+v", p)
		}
	}
	d.office.calls = nil
	sweep()
	if calls := strings.Join(d.office.calls, "; "); len(d.office.roles[role]) != 0 || calls != "POST /users/"+sam+"/logout/files-app; POST /users/"+sam+"/logout/files-android; DELETE /users/"+sam+"/role-mappings/clients/id-of-files-app" {
		t.Error(d.office.roles[role], calls)
	}
	c := d.admin.record.all()[0]
	if c.Kind != appChanged || c.By != byServer || c.How != byTime || c.About != "Files" || c.Before != "user" || c.After != "" || c.Seen == 0 {
		t.Errorf("%+v", c)
	}
	// Once is enough. The entry stays for the sign-in page.
	d.office.calls = nil
	if sweep(); len(d.office.calls) != 0 || len(d.ends(sam)) != 2 {
		t.Error(d.office.calls, d.ends(sam))
	}
	d.want(404, "", d.ask("POST", "/api/until", d.until(sam, "files", d.office.at.Add(time.Hour)), nil))
	d.want(200, "true", d.ask("POST", "/api/app", `{"id":"`+sam+`","app":"files","as":"user"}`, nil))
	if len(d.ends(sam)) != 0 || len(d.office.roles[role]) != 1 {
		t.Error("the app does not come back", d.ends(sam))
	}
}

func TestMyAccountShowsTheEnd(t *testing.T) {
	p := lensPage(t)
	apps := func() (got struct{ Apps []myApp }) {
		if w := p.call("GET", "me", p.role("filesUser"), ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatal(w.Code, w.Body)
		}
		return got
	}
	p.engine.more = fmt.Sprintf(`"access-ends":["files-app %d 100","other 1 1"]`, p.clock.Unix()+60)
	if got := apps().Apps; len(got) != 1 || got[0].Until != (p.clock.Unix()+60)*1000 || got[0].Since != 100000 {
		t.Errorf("%+v", got)
	}
	p.engine.more = fmt.Sprintf(`"access-ends":["files-app %d 100"]`, p.clock.Unix())
	if got := apps().Apps; len(got) != 0 {
		t.Errorf("the time is over: %+v", got)
	}
}
