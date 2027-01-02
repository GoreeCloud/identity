// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// A person's own changes, for the person alone.
//
// The record is in the admin app's container. This door of it answers the entrance,
// and only for a token that Identity itself accepts at that moment. The token says who
// asks, so the entrance can ask for nobody else, and neither can anything between them.

const (
	ownPort = ":8092"
	// A person is asked "Was this you?" for this long.
	askFor = 7 * 24 * time.Hour
	// While an account is being set up, its first password, passkey and codes are no surprise.
	settingUp = 24 * time.Hour
	mostOwn   = 200
)

// ownChange is what a person sees of a change to the own account.
type ownChange struct {
	ID        string `json:"id"`
	At        int64  `json:"at"`
	Kind      string `json:"kind"`
	By        string `json:"by"`
	Who       string `json:"who,omitempty"` // The administrator's first name.
	About     string `json:"about,omitempty"`
	Before    string `json:"before,omitempty"`
	After     string `json:"after,omitempty"`
	Device    string `json:"device,omitempty"`
	NewDevice bool   `json:"newDevice,omitempty"`
	Mine      string `json:"mine,omitempty"`
	Asks      bool   `json:"asks,omitempty"`
	Until     int64  `json:"until,omitempty"`
	Key       string `json:"key,omitempty"` // Only the entrance reads it.
}

// asks says whether a person should still say if a change was their own.
func asks(c *change, began int64, now time.Time) bool {
	return c.Told == 0 && (c.By == byPerson || c.By == byNobodyKnown) && c.Kind != deleted && now.Sub(time.UnixMilli(c.At)) < askFor &&
		(c.NewDevice || c.By == byNobodyKnown || c.At-began > settingUp.Milliseconds())
}

// own returns copies of one person's changes, newest first.
func (r *record) own(person string) (list []change, began int64) {
	for _, one := range r.all() {
		if one.Person != person {
			continue
		}
		if list = append(list, one); one.Kind == created || one.Kind == startedOver {
			began = max(began, one.At)
		}
	}
	return list, began
}

// tell writes down what a person says about an own change.
func (r *record) tell(person, id, mine string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	one := r.byID[id]
	if one == nil || one.Person != person {
		return errGone
	}
	if one.Told != 0 && (one.Mine == mine || one.Mine == "no") {
		return nil // "It was not me" stays, whatever somebody says later.
	}
	return r.write(line{Told: id, At: r.now().UnixMilli(), Answer: mine})
}

// ticket is what a token says about itself. Only Identity's answer makes that true.
type ticket struct {
	Client   string `json:"azp"`
	Sitting  string `json:"sid"`
	SignedIn int64  `json:"auth_time"`
}

func inside(token string) (claims ticket, ok bool) {
	parts := strings.Split(token, ".")
	if len(token) > 8192 || len(parts) != 3 {
		return claims, false
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(body, &claims) != nil {
		return claims, false
	}
	return claims, true
}

// owner asks Identity whose token this is. Another app's token is not enough.
func (a *admin) owner(ctx context.Context, token string) (string, error) {
	if claims, ok := inside(token); !ok || !slices.Contains(ownClients, claims.Client) {
		return "", errSignIn
	}
	var who struct {
		ID string `json:"sub"`
	}
	err := a.engine.send(ctx, http.MethodGet, "/realms/"+a.engine.space+"/protocol/openid-connect/userinfo", "", token, nil, &who)
	var no refused
	switch {
	case errors.As(err, &no) && no < http.StatusInternalServerError:
		return "", errSignIn
	case err != nil:
		return "", errIdentity
	case !plainID.MatchString(who.ID):
		return "", errSignIn
	}
	return who.ID, nil
}

// ownDoor answers only the network that the entrance is on.
func (a *admin) ownDoor(inside []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !near(r, inside) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var wanted struct {
			ID   string `json:"id"`
			Mine string `json:"mine"`
			Give string `json:"give"` // The app that the person gives up.
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 1024))
		decoder.DisallowUnknownFields()
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.Method != http.MethodPost || !ok || decoder.Decode(&wanted) != nil || (wanted.ID == "") != (wanted.Mine == "") ||
			wanted.ID != "" && (!plainID.MatchString(wanted.ID) || wanted.Mine != "yes" && wanted.Mine != "no") ||
			wanted.Give != "" && (wanted.ID != "" || !plainID.MatchString(wanted.Give)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var answer any
		var err error
		if wanted.Give != "" {
			err = a.givenUp(r.Context(), token, wanted.Give)
		} else {
			answer, err = a.ownAnswer(r.Context(), token, wanted.ID, wanted.Mine)
		}
		if err != nil {
			var no refusal
			if !errors.As(err, &no) {
				no = errIdentity
			}
			if no == errAgain {
				// "Forbidden" already says that somebody asks from elsewhere.
				no.status = http.StatusPreconditionRequired
			}
			w.WriteHeader(no.status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(answer)
	})
}

// givenUp takes one app away from the person whose token this is, and from nobody else.
func (a *admin) givenUp(ctx context.Context, token, client string) error {
	person, err := a.owner(ctx, token)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(a.apps, func(one offered) bool { return one.Client == client && len(one.Roles) > 0 })
	if i < 0 {
		return errGone
	}
	// Whoever holds this phone for a moment must not be able to do that.
	claims, _ := inside(token)
	if a.now().Sub(time.Unix(claims.SignedIn, 0)) > freshFor {
		return errAgain
	}
	// What is older gets into the record first.
	if _, err := a.look(ctx); err != nil {
		return errIdentity
	}
	if a.record.ready() != nil {
		return errNoRecord
	}
	app := a.apps[i]
	at, holds, err := a.rolesOf(ctx, person, app)
	if err != nil {
		return err
	}
	role := holds[app.Roles["user"]]
	// Somebody who looks after an app keeps it. Otherwise nobody might be left to do that.
	if role == nil || slices.ContainsFunc(slices.Collect(maps.Keys(holds)), func(name string) bool { return name != app.Roles["user"] }) {
		return errGone
	}
	if err := a.engine.ask(ctx, http.MethodDelete, at, []any{role}, nil); err != nil {
		return err
	}
	h, err := a.engine.human(ctx, person)
	if err != nil {
		return errHalf
	}
	if a.setWindow(ctx, person, app, nil) != nil {
		// Without the role, the end says nothing. Only the sign-in page would name it later on.
		log.Print("the end of an access that was given up stays noted")
	}
	device := a.record.devices(ctx, []string{claims.Sitting})[claims.Sitting]
	logins, _ := a.engine.events(ctx, 0, person, "LOGIN")
	return a.record.add(h, appChanged, "", func(c *change) {
		c.By, c.About, c.Before, c.Where, c.Device = byPerson, app.Title, "user", claims.Client, device
		c.How, _ = proven(logins, person, claims.Sitting, c.At)
		for _, one := range logins {
			if one.sitting() == claims.Sitting {
				c.Address = one.Address
			}
		}
		if k := a.record.memory.People[person]; k != nil {
			c.NewDevice, c.NewAddress = fresh(k.Devices, c.Device, c.At), fresh(k.Addresses, network(c.Address), c.At)
		}
		// The administrator has not seen it yet. The person needs no question about it: it took a fresh sign-in.
		c.Seen, c.Told, c.Mine = 0, c.At, "yes"
	})
}

func (a *admin) ownAnswer(ctx context.Context, token, id, mine string) (any, error) {
	person, err := a.owner(ctx, token)
	if err != nil {
		return nil, err
	}
	if id != "" {
		if err := a.record.tell(person, id, mine); err != nil {
			if errors.Is(err, errRecord) {
				return nil, errNoRecord
			}
			return nil, err
		}
	}
	// The newest change may be seconds old.
	if _, err := a.look(ctx); err != nil {
		return nil, errIdentity
	}
	list, began := a.record.own(person)
	found, names := []ownChange{}, map[string]string{}
	for _, c := range list[:min(len(list), mostOwn)] {
		one := ownChange{ID: c.ID, At: c.At, Kind: c.Kind, By: c.By, About: c.About, Before: c.Before, After: c.After, Device: c.Device, NewDevice: c.NewDevice,
			Mine: c.Mine, Asks: asks(&c, began, a.now()), Until: c.Until, Key: c.Key}
		if c.By == byAdmin && c.Admin != "" && c.Admin != person {
			if _, known := names[c.Admin]; !known {
				names[c.Admin] = ""
				if h, err := a.engine.human(ctx, c.Admin); err == nil {
					names[c.Admin] = cmp.Or(h.First, h.Username)
				}
			}
			one.Who = names[c.Admin]
		}
		found = append(found, one)
	}
	return found, nil
}

// --- The entrance's side ------------------------------------------------------

// changes asks the record, with the person's own token. Without the admin app nobody writes one.
func (p *person) changes(id, mine string) ([]ownChange, error) {
	found := []ownChange{}
	text, err := p.askRecord(map[string]string{"id": id, "mine": mine})
	if err == nil && json.Unmarshal(text, &found) != nil {
		err = errIdentity
	}
	if err != nil {
		return nil, err
	}
	return found, nil
}

func (p *person) askRecord(what map[string]string) ([]byte, error) {
	if p.record == "" {
		return nil, errGone
	}
	body, err := json.Marshal(what)
	if err != nil {
		return nil, errRequest
	}
	request, err := http.NewRequestWithContext(p.ctx, http.MethodPost, p.record, strings.NewReader(string(body)))
	if err != nil {
		return nil, errIdentity
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	response, err := p.client.Do(request)
	if err != nil {
		return nil, errIdentity
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, errSignIn
	case http.StatusPreconditionRequired:
		return nil, errAgain
	case http.StatusNotFound:
		return nil, errGone
	default:
		return nil, errIdentity
	}
	text, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return nil, errIdentity
	}
	return text, nil
}

// keyOf finds the passkey that a change is about. A change that the record knows only from
// Identity's events has no number. Then the name and the moment say which one it is.
func (p *person) keyOf(c ownChange) (string, error) {
	if c.Key != "" {
		return c.Key, nil
	}
	ways, err := p.ways()
	if err != nil {
		return "", err
	}
	for _, k := range ways.Passkeys {
		if k.Name == c.About && max(k.Added-c.At, c.At-k.Added) < together.Milliseconds() {
			return k.ID, nil
		}
	}
	return "", nil
}

func shownChanges(list []ownChange) any {
	for i := range list {
		list[i].Key = ""
	}
	return map[string]any{"changes": list}
}

// notMe is for "It was not me": what was added goes, every other device is signed out,
// and the administrator has to look at the change. The password may be known to somebody,
// so the page asks for a new one next.
func (p *person) notMe(id string) (any, error) {
	list, err := p.changes("", "")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(c ownChange) bool { return c.ID == id })
	if i < 0 {
		return nil, errGone
	}
	// Whoever holds this phone for a moment must not be able to do that.
	if p.now().Sub(time.Unix(p.claims.SignedIn, 0)) > freshFor {
		return nil, errAgain
	}
	removed, c := false, list[i]
	if c.Kind == passkeyAdded {
		key, err := p.keyOf(c)
		if err != nil {
			return nil, err
		}
		switch err := p.removePasskey(key); {
		case err == nil:
			removed = true
		case !errors.Is(err, errGone): // Already gone is good enough.
			return nil, err
		}
	}
	if !removed {
		if err := p.ask(http.MethodDelete, "sessions", nil); err != nil {
			return nil, err
		}
	}
	if list, err = p.changes(id, "no"); err != nil {
		return nil, err
	}
	// The removal that this just made is a change, too. Nobody has to be asked about it.
	if j := slices.IndexFunc(list, func(one ownChange) bool {
		return one.Kind == passkeyRemoved && one.Asks && one.About == c.About && p.now().Sub(time.UnixMilli(one.At)) < 2*time.Minute
	}); removed && j >= 0 {
		if again, err := p.changes(list[j].ID, "yes"); err == nil {
			list = again
		}
	}
	answer := shownChanges(list).(map[string]any)
	answer["removed"] = removed
	return answer, nil
}
