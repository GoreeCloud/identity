// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// tokenOf makes a token in the form that Identity makes. Only the pretended Identity decides what it is worth.
func tokenOf(client, who string) string {
	body, _ := json.Marshal(map[string]any{"azp": client, "sub": who})
	return "e30." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
}

// door asks the inner door of the record.
func (d *desk) door(token, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "http://admin-inside:8092/", strings.NewReader(body))
	r.RemoteAddr = "172.30.0.5:4444"
	r.Header.Set("Authorization", "Bearer "+token)
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	d.admin.ownDoor([]netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")}).ServeHTTP(w, r)
	return w
}

func (d *desk) own(who string) (list []ownChange) {
	d.Helper()
	w := d.door(tokenOf(phoneClient, who), `{}`, nil)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
		d.Fatal(w.Code, w.Body)
	}
	return list
}

// aPasskey lets Sam's account get a passkey from a device that was never seen before.
func aPasskey(d *desk) ownChange {
	d.Helper()
	d.own(sam) // The first look.
	d.office.at = d.office.at.Add(time.Hour)
	d.office.happened("UPDATE_CREDENTIAL", sam, passkeyType, d.office.at, map[string]string{"public_key_credential_label": "Pixel"})
	d.office.held[sam] = append(d.office.held[sam], map[string]any{"id": "key-of-the-pixel", "type": passkeyType, "userLabel": "Pixel", "createdDate": d.office.at.UnixMilli()})
	d.office.at = d.office.at.Add(time.Minute)
	list := d.own(sam)
	if len(list) == 0 || list[0].Kind != passkeyAdded || list[0].About != "Pixel" || !list[0].Asks || list[0].Key != "key-of-the-pixel" || list[0].By != byPerson {
		d.Fatalf("%+v", list)
	}
	return list[0]
}

func TestAPersonSeesOnlyTheOwnChanges(t *testing.T) {
	d := newDesk(t)
	one := aPasskey(d)
	for _, c := range d.own(alex) {
		if c.ID == one.ID {
			t.Error("Alex sees Sam's change in the own list")
		}
	}
	if w := d.door(tokenOf(phoneClient, sam), `{}`, nil); strings.Contains(w.Body.String(), "203.0.113.24") {
		t.Error("the answer holds a network address")
	}
	// Somebody else's change is not there, whatever the number says.
	d.want(404, "", d.door(tokenOf(phoneClient, alex), `{"id":"`+one.ID+`","mine":"yes"}`, nil))
	d.want(200, `"mine":"yes"`, d.door(tokenOf(phoneClient, sam), `{"id":"`+one.ID+`","mine":"yes"}`, nil))
	if again := d.own(sam)[0]; again.Asks || again.Mine != "yes" {
		t.Errorf("%+v", again)
	}
	for name, c := range map[string]struct {
		status      int
		token, body string
		change      func(*http.Request)
	}{
		"another app's token": {401, tokenOf("files-app", sam), `{}`, nil},
		"a refused token":     {401, tokenOf(phoneClient, "nobody-at-all"), `{}`, nil},
		"no token":            {400, "", `{}`, func(r *http.Request) { r.Header.Del("Authorization") }},
		"not a token":         {401, "x", `{}`, nil},
		"from elsewhere":      {403, tokenOf(phoneClient, sam), `{}`, func(r *http.Request) { r.RemoteAddr = "203.0.113.9:1" }},
		"for somebody else":   {400, tokenOf(phoneClient, sam), `{"person":"` + alex + `"}`, nil},
		"half an answer":      {400, tokenOf(phoneClient, sam), `{"id":"` + one.ID + `"}`, nil},
		"another answer":      {400, tokenOf(phoneClient, sam), `{"id":"` + one.ID + `","mine":"maybe"}`, nil},
		"by reading":          {400, tokenOf(phoneClient, sam), `{}`, func(r *http.Request) { r.Method = http.MethodGet }},
	} {
		if w := d.door(c.token, c.body, c.change); w.Code != c.status {
			t.Errorf("%s: %d, want %d", name, w.Code, c.status)
		}
	}
}

func TestNotMeStaysAndComesBackToTheAdministrator(t *testing.T) {
	d := newDesk(t)
	one := aPasskey(d)
	if _, err := d.admin.record.see(one.ID, "known"); err != nil {
		t.Fatal(err)
	}
	d.want(200, `"mine":"no"`, d.door(tokenOf(accountClient, sam), `{"id":"`+one.ID+`","mine":"no"}`, nil))
	c, _ := d.admin.record.find(one.ID)
	if c.Seen != 0 || c.Mine != "no" || c.Told == 0 {
		t.Errorf("the administrator does not get it back: %+v", c)
	}
	// Whoever is in the account cannot take it back.
	d.want(200, `"mine":"no"`, d.door(tokenOf(accountClient, sam), `{"id":"`+one.ID+`","mine":"yes"}`, nil))
	// It is still there after a restart and after the daily tidying.
	for range 2 {
		again, err := openRecord(d.admin.folder, d.admin.now)
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := again.find(one.ID); c.Mine != "no" || c.Seen != 0 || c.Key != "key-of-the-pixel" {
			t.Errorf("after a restart: %+v", c)
		}
	}
}

func TestWhatAPersonIsAsked(t *testing.T) {
	now := time.Now()
	at := func(ago time.Duration) int64 { return now.Add(-ago).UnixMilli() }
	began := at(30 * time.Hour)
	for name, c := range map[string]struct {
		change change
		want   bool
	}{
		"a new password":             {change{At: at(time.Hour), By: byPerson, Kind: newPassword}, true},
		"while setting up":           {change{At: at(29 * time.Hour), By: byPerson, Kind: newPassword}, false},
		"then from another device":   {change{At: at(29 * time.Hour), By: byPerson, Kind: passkeyAdded, NewDevice: true}, true},
		"by nobody known":            {change{At: at(29 * time.Hour), By: byNobodyKnown, Kind: newEmail}, true},
		"by the administrator":       {change{At: at(time.Hour), By: byAdmin, Kind: appChanged}, false},
		"by a command on the server": {change{At: at(time.Hour), By: byServer, Kind: startedOver}, false},
		"answered":                   {change{At: at(time.Hour), By: byPerson, Kind: newPassword, Told: 1}, false},
		"long ago":                   {change{At: at(8 * 24 * time.Hour), By: byPerson, Kind: newPassword, NewDevice: true}, false},
	} {
		if got := asks(&c.change, began, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// record pretends to be the other container.
type pretended struct {
	list   []ownChange
	told   []string
	tokens []string
	status int
}

func (r *pretended) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.tokens = append(r.tokens, q.Header.Get("Authorization"))
	if r.status != 0 {
		w.WriteHeader(r.status)
		return
	}
	body, _ := io.ReadAll(q.Body)
	var wanted struct{ ID, Mine string }
	json.Unmarshal(body, &wanted)
	if wanted.ID != "" {
		r.told = append(r.told, wanted.ID+" "+wanted.Mine)
	}
	json.NewEncoder(w).Encode(r.list)
}

func TestNotMeTakesThePasskeyAwayAndSignsOutTheRest(t *testing.T) {
	p, other := newPage(t), &pretended{list: []ownChange{{ID: "change-of-a-passkey", Kind: passkeyAdded, About: "Phone 1", Key: "passkey-two", Asks: true}, {ID: "change-of-a-word", Kind: newPassword, Asks: true}}}
	server := httptest.NewServer(other)
	defer server.Close()
	p.own.record = server.URL
	mine := p.token(map[string]any{"azp": phoneClient})
	w := p.call("GET", "changes", mine, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "passkey-two") || !strings.Contains(w.Body.String(), `"asks":true`) || other.tokens[0] != "Bearer "+mine {
		t.Fatal(w.Code, w.Body, other.tokens)
	}
	if w := p.call("GET", "changes", p.token(map[string]any{"azp": "files-app"}), ""); w.Code != 401 {
		t.Error("another app's token:", w.Code)
	}
	// Without a recent proof nothing happens at all.
	old := p.token(map[string]any{"azp": phoneClient, "auth_time": p.clock.Unix() - 3600})
	if w := p.call("POST", "not-me", old, `{"id":"change-of-a-passkey"}`); w.Code != 403 || !strings.Contains(w.Body.String(), "sign-in-again") || len(p.engine.passkeys) != 2 || len(other.told) != 0 {
		t.Error("with an old sign-in:", w.Code, w.Body, p.engine.passkeys, other.told)
	}
	if w := p.call("POST", "it-was-me", old, `{"id":"change-of-a-word"}`); w.Code != 200 || fmt.Sprint(other.told) != "[change-of-a-word yes]" {
		t.Error(w.Code, w.Body, other.told)
	}
	p.engine.calls = nil
	// The removal shows up as a change of its own. An older one of the same name does not belong to it.
	other.list = append(other.list, ownChange{ID: "removed-long-ago", Kind: passkeyRemoved, About: "Phone 1", Asks: true, At: p.clock.Add(-time.Hour).UnixMilli()},
		ownChange{ID: "removed-just-now", Kind: passkeyRemoved, About: "Phone 1", Asks: true, At: p.clock.UnixMilli()})
	w = p.call("POST", "not-me", mine, `{"id":"change-of-a-passkey"}`)
	if len(other.told) != 3 || other.told[2] != "removed-just-now yes" {
		t.Error("about the removal:", other.told)
	}
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"removed":true`) || fmt.Sprint(p.engine.passkeys) != "[passkey-one]" || other.told[1] != "change-of-a-passkey no" || !strings.Contains(fmt.Sprint(p.engine.calls), "DELETE /sessions") {
		t.Error(w.Code, w.Body, p.engine.passkeys, other.told, p.engine.calls)
	}
	// Again, after the passkey is gone: still everybody else is signed out.
	p.engine.calls = nil
	if w := p.call("POST", "not-me", mine, `{"id":"change-of-a-passkey"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"removed":false`) || !strings.Contains(fmt.Sprint(p.engine.calls), "DELETE /sessions") {
		t.Error(w.Code, w.Body, p.engine.calls)
	}
	// A change that is known only from an event has no number of a passkey.
	p.engine.passkeys = []string{"passkey-one", "passkey-two"}
	for at, want := range map[int64]string{2500: "[passkey-one]", 2000 + 60000: "[passkey-one passkey-two]"} {
		p.engine.passkeys = []string{"passkey-one", "passkey-two"}
		other.list[0].Key, other.list[0].At = "", at
		if w := p.call("POST", "not-me", mine, `{"id":"change-of-a-passkey"}`); w.Code != 200 || fmt.Sprint(p.engine.passkeys) != want {
			t.Error("found by name and moment:", at, w.Code, p.engine.passkeys)
		}
	}
	p.engine.passkeys = []string{"passkey-one"}
	if w := p.call("POST", "not-me", mine, `{"id":"change-of-nobody"}`); w.Code != 404 {
		t.Error("an unknown change:", w.Code)
	}
	// The last way in stays, and then nothing is written down either.
	p.engine.codes, other.list[0].Key, other.told = 0, "passkey-one", nil
	if w := p.call("POST", "not-me", mine, `{"id":"change-of-a-passkey"}`); w.Code != 409 || len(p.engine.passkeys) != 1 || len(other.told) != 0 {
		t.Error("the last way in:", w.Code, p.engine.passkeys, other.told)
	}
	for status, want := range map[int]int{401: 401, 404: 404, 500: 503, 403: 503} {
		if other.status = status; p.call("GET", "changes", mine, "").Code != want {
			t.Error("the record answers", status)
		}
	}
	p.own.record = "http://127.0.0.1:1/"
	if w := p.call("GET", "changes", mine, ""); w.Code != 503 {
		t.Error("while the record does not answer:", w.Code)
	}
	p.own.record = ""
	if w := p.call("GET", "changes", mine, ""); w.Code != 404 {
		t.Error("without the admin app:", w.Code)
	}
}

func TestThePhoneAppIsShownAsIdentity(t *testing.T) {
	p := newPage(t)
	if one, phone := p.own.find(phoneClient); one == nil || !phone || one.Title != "Identity" {
		t.Error(one, phone)
	}
	if w := p.call("GET", "me", p.token(map[string]any{"azp": phoneClient}), ""); w.Code != 200 {
		t.Error(w.Code)
	}
}
