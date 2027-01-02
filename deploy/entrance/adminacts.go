// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// What an administrator can do. Each of these does the same as the command of
// identity.py with that meaning, and is written down in the record of changes.

var (
	goodUsername = regexp.MustCompile(`^[a-z][a-z0-9-]{2,63}$`)
	goodEmail    = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,63}$`)
)

func goodName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 60 &&
		!strings.ContainsFunc(name, func(c rune) bool { return !unicode.IsPrint(c) || strings.ContainsRune(`<>&"$%!`, c) })
}

type wayIn struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Added int64  `json:"added"`
}

type shown struct {
	ID       string            `json:"id"`
	Username string            `json:"username"`
	Name     string            `json:"name"`
	First    string            `json:"first"`
	Email    string            `json:"email"`
	Passkeys []wayIn           `json:"passkeys"`
	Password int64             `json:"password"`
	Codes    int               `json:"codes"`
	Setup    bool              `json:"setup,omitempty"` // Has not finished setting up.
	Ends     int64             `json:"ends,omitempty"`  // When an unused first password ends.
	Ended    bool              `json:"ended,omitempty"`
	Paused   bool              `json:"paused,omitempty"`
	Tries    int               `json:"tries,omitempty"`
	TriedAt  int64             `json:"triedAt,omitempty"`
	Closed   bool              `json:"closed,omitempty"`
	Apps     map[string]string `json:"apps"`
	Until    map[string]ending `json:"until,omitempty"`
	You      bool              `json:"you,omitempty"`
}

// ending is when somebody's time with an app began and when it ends, in milliseconds.
type ending struct {
	Begin int64 `json:"begin"`
	End   int64 `json:"end"`
	Let   bool  `json:"let,omitempty"`
}

func (a *admin) show(ctx context.Context, h *human, you string) (*shown, error) {
	one := &shown{ID: h.ID, Username: h.Username, Name: h.name(), First: firstOf(h), Email: h.Email, Passkeys: []wayIn{}, Codes: h.codes(),
		Setup: len(h.Steps) > 0, Closed: !h.Enabled, Apps: map[string]string{}, You: h.ID == you}
	for _, c := range h.of(passkeyType) {
		one.Passkeys = append(one.Passkeys, wayIn{c.ID, c.Label, c.Created})
	}
	passwords := h.of(passwordType)
	if len(passwords) > 0 {
		one.Password = passwords[len(passwords)-1].Created
	}
	if slices.Contains(h.Steps, "UPDATE_PASSWORD") {
		if one.Ended = len(passwords) == 0; !one.Ended {
			one.Ends = one.Password + int64(a.days)*24*time.Hour.Milliseconds()
		}
	}
	var pause struct {
		Off   bool  `json:"disabled"`
		Tries int   `json:"numFailures"`
		Last  int64 `json:"lastFailure"`
	}
	if err := a.engine.get(ctx, "/attack-detection/brute-force/users/"+h.ID, &pause); err != nil {
		return nil, err
	}
	if one.Paused = pause.Off; pause.Off {
		one.Tries, one.TriedAt = pause.Tries, pause.Last
	}
	for _, app := range a.apps {
		if len(app.Roles) == 0 {
			continue
		}
		// An app that registers itself may not be here.
		if _, err := a.client(ctx, app.Client); errors.Is(err, errGone) {
			continue
		}
		_, held, err := a.rolesOf(ctx, h.ID, app)
		if err != nil {
			return nil, err
		}
		one.Apps[app.Name] = ""
		for as, role := range app.Roles {
			// "admin" says more than "user".
			if held[role] != nil && one.Apps[app.Name] != "admin" {
				one.Apps[app.Name] = as
			}
		}
		if w, ok := h.window(app); ok && one.Apps[app.Name] != "" {
			if w.over(a.now()) {
				one.Apps[app.Name] = "" // Identity lets nobody in any more. The role goes within a minute.
				continue
			}
			if one.Until == nil {
				one.Until = map[string]ending{}
			}
			one.Until[app.Name] = ending{w.Begin * 1000, w.End * 1000, w.Let}
		}
	}
	return one, nil
}

func firstOf(h *human) string {
	if first := strings.TrimSpace(h.First); first != "" {
		return first
	}
	return h.Username
}

// rolesOf returns where a person's roles in an app are kept, and which ones the person has.
func (a *admin) rolesOf(ctx context.Context, person string, app offered) (string, map[string]map[string]any, error) {
	client, err := a.client(ctx, app.Client)
	if err != nil {
		return "", nil, err
	}
	at := "/users/" + person + "/role-mappings/clients/" + client
	var roles []map[string]any
	if err := a.engine.get(ctx, at, &roles); err != nil {
		return "", nil, err
	}
	return at, byName(roles), nil
}

func byName(roles []map[string]any) map[string]map[string]any {
	found := map[string]map[string]any{}
	for _, one := range roles {
		if name, ok := one["name"].(string); ok {
			found[name] = one
		}
	}
	return found
}

func (a *admin) everything(ctx context.Context, s *sittingHere) (any, error) {
	// An app can have come or gone since the last look.
	a.mu.Lock()
	clear(a.clients)
	a.mu.Unlock()
	people, err := a.look(ctx)
	if err != nil {
		return nil, err
	}
	list := []*shown{}
	for _, h := range people {
		one, err := a.show(ctx, h, s.person)
		if err != nil {
			return nil, err
		}
		list = append(list, one)
	}
	slices.SortFunc(list, func(x, y *shown) int {
		if x.You != y.You {
			return map[bool]int{true: -1, false: 1}[x.You]
		}
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
	// An app that registers itself may not be here.
	here := []offered{}
	for _, app := range a.apps {
		if _, err := a.client(ctx, app.Client); err == nil {
			here = append(here, app)
		} else if !errors.Is(err, errGone) {
			return nil, err
		}
	}
	health := json.RawMessage("null")
	// The machine itself writes this file. See identity.py.
	if text, err := os.ReadFile(filepath.Join(a.folder, "health.json")); err == nil && json.Valid(text) {
		health = text
	}
	return map[string]any{"people": list, "changes": a.record.all(), "apps": here, "health": health, "contact": a.contact(), "identity": a.engine.host,
		"days": a.days, "allCodes": totalCodes, "now": a.now().UnixMilli(), "guides": a.guides.of(a.folder, s.person)}, nil
}

// person adds where somebody is signed in.
func (a *admin) person(ctx context.Context, id string) (any, error) {
	if !plainID.MatchString(id) {
		return nil, errRequest
	}
	type open struct {
		ID      string            `json:"id"`
		Used    int64             `json:"lastAccess"`
		Clients map[string]string `json:"clients"`
	}
	var sessions []open
	if err := a.engine.get(ctx, "/users/"+id+"/sessions", &sessions); err != nil {
		return nil, err
	}
	for _, app := range a.apps {
		for _, name := range append(slices.Clone(app.Phones), map[bool][]string{true: {app.Client}}[app.Phone]...) {
			client, err := a.client(ctx, name)
			if err != nil {
				continue
			}
			var lasting []open
			if err := a.engine.get(ctx, "/users/"+id+"/offline-sessions/"+client, &lasting); err != nil {
				return nil, err
			}
			for _, one := range lasting {
				one.Clients = map[string]string{client: name}
				sessions = append(sessions, one)
			}
		}
	}
	ids := []string{}
	for _, one := range sessions {
		ids = append(ids, one.ID)
	}
	devices := a.record.devices(ctx, ids)
	type place struct {
		Device string   `json:"device"`
		Apps   []string `json:"apps"`
		Used   int64    `json:"used"`
	}
	list, byID := []*place{}, map[string]*place{}
	for _, one := range sessions {
		at := byID[one.ID]
		if at == nil {
			at = &place{Device: devices[one.ID], Apps: []string{}}
			byID[one.ID], list = at, append(list, at)
		}
		at.Used = max(at.Used, one.Used)
		for _, client := range one.Clients {
			title := map[string]string{accountClient: "My account", adminClient: "Identity Admin"}[client]
			for _, app := range a.apps {
				if app.Client == client || slices.Contains(app.Phones, client) {
					title = app.Title
				}
			}
			if title != "" && !slices.Contains(at.Apps, title) {
				at.Apps = append(at.Apps, title)
			}
		}
		slices.Sort(at.Apps)
	}
	slices.SortFunc(list, func(x, y *place) int { return int(y.Used - x.Used) })
	return map[string]any{"sessions": list}, nil
}

// --- Changes ------------------------------------------------------------------

func firstWord() string {
	const letters = "abcdefghjkmnpqrstuvwxyz23456789"
	var word strings.Builder
	for i := range 20 {
		if i > 0 && i%4 == 0 {
			word.WriteByte('-')
		}
		at, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters)))) // Never fails.
		word.WriteByte(letters[at.Int64()])
	}
	return word.String()
}

// handOver is what the page shows once. It is stored nowhere.
func (a *admin) handOver(h *human, word string) map[string]any {
	return map[string]any{"first": firstOf(h), "username": h.Username, "password": word, "address": a.engine.host, "ends": a.now().Add(time.Duration(a.days) * 24 * time.Hour).UnixMilli()}
}

func temporary(word string) map[string]any {
	return map[string]any{"type": passwordType, "value": word, "temporary": true}
}

func (a *admin) addPerson(ctx context.Context, s *sittingHere, w wish) (any, error) {
	if !goodUsername.MatchString(w.Username) || !goodEmail.MatchString(w.Email) || !goodName(w.First) || !goodName(w.Last) {
		return nil, errRequest
	}
	for name, as := range w.Apps {
		if app := a.app(name); app == nil || as != "" && app.Roles[as] == "" {
			return nil, errRequest
		}
	}
	word := firstWord()
	err := a.engine.ask(ctx, http.MethodPost, "/users", map[string]any{"username": w.Username, "enabled": true, "email": w.Email, "emailVerified": true,
		"firstName": w.First, "lastName": w.Last, "credentials": []any{temporary(word)}}, nil)
	if errors.Is(err, refused(http.StatusConflict)) {
		return nil, errTaken
	}
	if err != nil {
		return nil, err
	}
	var found []*human
	if err := a.engine.get(ctx, "/users?"+url.Values{"username": {w.Username}, "exact": {"true"}}.Encode(), &found); err != nil || len(found) != 1 {
		return nil, errHalf
	}
	h := found[0]
	if err := a.finish(ctx, h.ID, created, s, nil); err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(w.Apps)) {
		if as := w.Apps[name]; as != "" {
			if err := a.give(ctx, s, h, *a.app(name), as); err != nil {
				return nil, errHalf
			}
		}
	}
	// The set-up steps protect the account. Without them, the password alone would be enough.
	if now, err := a.engine.human(ctx, h.ID); err != nil || !a.hasSteps(now) {
		return nil, errHalf
	}
	return a.handOver(h, word), nil
}

func (a *admin) hasSteps(h *human) bool {
	return !slices.ContainsFunc(a.steps, func(step string) bool { return !slices.Contains(h.Steps, step) })
}

// finish writes the change down and takes over how the account looks now.
func (a *admin) finish(ctx context.Context, id, kind string, s *sittingHere, fill func(*change)) error {
	h, err := a.engine.human(ctx, id)
	if err != nil {
		return errHalf
	}
	if err := a.record.add(h, kind, s.person, fill); err != nil {
		return err
	}
	return a.record.settle(h)
}

func (a *admin) app(name string) *offered {
	for i := range a.apps {
		if a.apps[i].Name == name && len(a.apps[i].Roles) > 0 {
			return &a.apps[i]
		}
	}
	return nil
}

func (a *admin) setApp(ctx context.Context, s *sittingHere, w wish) (any, error) {
	app := a.app(w.App)
	if app == nil || w.As != "" && app.Roles[w.As] == "" {
		return nil, errRequest
	}
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	return true, a.give(ctx, s, h, *app, w.As)
}

func (a *admin) give(ctx context.Context, s *sittingHere, h *human, app offered, as string) error {
	at, holds, err := a.rolesOf(ctx, h.ID, app)
	if err != nil {
		return err
	}
	client, err := a.client(ctx, app.Client)
	if err != nil {
		return err
	}
	var list []map[string]any
	if err := a.engine.get(ctx, "/clients/"+client+"/roles", &list); err != nil {
		return err
	}
	roles, wanted := byName(list), app.Roles[as]
	if as != "" && roles[wanted] == nil {
		return errIdentity
	}
	// A choice made now has no end, until somebody sets one. After an end, this is what gives the app again.
	ended := false
	if w, ok := h.window(app); ok {
		ended = w.over(a.now())
		if err := a.setWindow(ctx, h.ID, app, nil); err != nil {
			return err
		}
	}
	before, old := "", []map[string]any{}
	for name, role := range holds {
		for word, one := range app.Roles {
			if one == name && before != "admin" {
				before = word
			}
		}
		if name != wanted {
			old = append(old, role)
		}
	}
	if ended {
		before = "" // Identity let nobody in any more, only the role was still there.
	}
	if before == as && len(old) == 0 {
		return nil
	}
	// Take away first, so that nobody holds more than intended if this stops halfway.
	if len(old) > 0 {
		if err := a.engine.ask(ctx, http.MethodDelete, at, old, nil); err != nil {
			return err
		}
		if err := a.logout(ctx, h.ID); err != nil {
			return errHalf
		}
	}
	if as != "" && holds[wanted] == nil {
		if err := a.engine.ask(ctx, http.MethodPost, at, []any{roles[wanted]}, nil); err != nil {
			return errHalf
		}
	}
	return a.finish(ctx, h.ID, appChanged, s, func(c *change) { c.About, c.Before, c.After = app.Title, before, as })
}

func (a *admin) logout(ctx context.Context, id string) error {
	return a.engine.ask(ctx, http.MethodPost, "/users/"+id+"/logout", nil, nil)
}

func (a *admin) lostDevice(ctx context.Context, s *sittingHere, w wish) (any, error) {
	if w.ID == s.person {
		return nil, errSelf // My account does that, and keeps this browser signed in.
	}
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	keys := h.of(passkeyType)
	i := slices.IndexFunc(keys, func(c credential) bool { return c.ID == w.Passkey })
	if i < 0 {
		return nil, errGone
	}
	if len(keys) == 1 && h.codes() == 0 {
		return nil, errLastWay
	}
	if err := a.engine.ask(ctx, http.MethodDelete, "/users/"+h.ID+"/credentials/"+url.PathEscape(keys[i].ID), nil, nil); err != nil {
		return nil, err
	}
	if err := a.logout(ctx, h.ID); err != nil {
		return nil, errHalf
	}
	return true, a.finish(ctx, h.ID, passkeyRemoved, s, func(c *change) { c.About = keys[i].Label })
}

func (a *admin) signOut(ctx context.Context, s *sittingHere, w wish) (any, error) {
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	if err := a.logout(ctx, h.ID); err != nil {
		return nil, err
	}
	return true, a.finish(ctx, h.ID, signedOut, s, nil)
}

func (a *admin) unpause(ctx context.Context, s *sittingHere, w wish) (any, error) {
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	if err := a.endPause(ctx, h.ID); err != nil {
		return nil, err
	}
	return true, a.finish(ctx, h.ID, unpaused, s, nil)
}

func (a *admin) endPause(ctx context.Context, id string) error {
	return a.engine.ask(ctx, http.MethodDelete, "/attack-detection/brute-force/users/"+id, nil, nil)
}

// afresh ends every way in and makes a new first password. The set-up steps come
// first, so that the account is never without them.
func (a *admin) afresh(ctx context.Context, h *human, back map[string]any) (string, error) {
	var record map[string]any
	if err := a.engine.get(ctx, "/users/"+h.ID, &record); err != nil {
		return "", err
	}
	record["requiredActions"] = append([]string{"UPDATE_PASSWORD"}, a.steps...)
	maps.Copy(record, back)
	if err := a.engine.ask(ctx, http.MethodPut, "/users/"+h.ID, record, nil); err != nil {
		if errors.Is(err, refused(http.StatusConflict)) {
			return "", errTaken
		}
		return "", err
	}
	for _, one := range h.held {
		if err := a.engine.ask(ctx, http.MethodDelete, "/users/"+h.ID+"/credentials/"+url.PathEscape(one.ID), nil, nil); err != nil && !errors.Is(err, refused(http.StatusNotFound)) {
			return "", errHalf
		}
	}
	if err := errors.Join(a.logout(ctx, h.ID), a.endPause(ctx, h.ID)); err != nil {
		return "", errHalf
	}
	word := firstWord()
	if err := a.engine.ask(ctx, http.MethodPut, "/users/"+h.ID+"/reset-password", temporary(word), nil); err != nil {
		return "", errHalf
	}
	if now, err := a.engine.human(ctx, h.ID); err != nil || !a.hasSteps(now) || !slices.Contains(now.Steps, "UPDATE_PASSWORD") {
		return "", errHalf // Do not hand this password over.
	}
	return word, nil
}

func (a *admin) startOver(ctx context.Context, s *sittingHere, w wish) (any, error) {
	if !w.Sure {
		return nil, errRequest
	}
	if w.ID == s.person {
		return nil, errSelf
	}
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	word, err := a.afresh(ctx, h, nil)
	if err != nil {
		return nil, err
	}
	if err := a.forgetWatchersOf(h.ID); err != nil {
		return nil, errHalf
	}
	return a.handOver(h, word), a.finish(ctx, h.ID, startedOver, s, nil)
}

// protect is for "This was not Sam": start over, and take the change back.
func (a *admin) protect(ctx context.Context, s *sittingHere, w wish) (any, error) {
	c, err := a.record.find(w.Change)
	if err != nil {
		return nil, err
	}
	if c.Person == s.person {
		return nil, errSelf
	}
	h, err := a.engine.human(ctx, c.Person)
	if err != nil {
		return nil, err
	}
	back := map[string]any{}
	switch c.Kind {
	case newEmail:
		if c.Before != "" {
			back["email"], back["emailVerified"] = c.Before, true
		}
	case newUsername:
		back["username"] = c.Before
	case renamed:
		if len(c.Was) == 2 {
			back["firstName"], back["lastName"] = c.Was[0], c.Was[1]
		}
	}
	word, err := a.afresh(ctx, h, back)
	if err != nil {
		return nil, err
	}
	if h, err = a.engine.human(ctx, h.ID); err != nil {
		return nil, errHalf
	}
	if err := a.forgetWatchersOf(h.ID); err != nil {
		return nil, errHalf
	}
	if err := a.finish(ctx, h.ID, protected, s, func(one *change) { one.About = c.Kind }); err != nil {
		return nil, err
	}
	if _, err := a.record.see(c.ID, "protected"); err != nil {
		return nil, err
	}
	return a.handOver(h, word), nil
}

func (a *admin) knownChange(_ context.Context, _ *sittingHere, w wish) (any, error) {
	_, err := a.record.see(w.Change, "known")
	return true, err
}

// --- What only the machine itself can do --------------------------------------

// want leaves a wish for identity.py, which knows exactly these three. So this
// program needs no power over the machine.
func (a *admin) want(name, text string) (any, error) {
	folder := filepath.Join(a.folder, "wishes")
	part := filepath.Join(a.folder, "wish.part")
	if err := os.WriteFile(part, []byte(text), 0o600); err != nil {
		return nil, errNoRecord
	}
	if err := os.Rename(part, filepath.Join(folder, name)); err != nil {
		return nil, errNoRecord
	}
	return map[string]any{"asked": a.now().UnixMilli()}, nil
}

// contact is who gets a report from My account. The machine itself writes this file. See identity.py.
func (a *admin) contact() string {
	text, err := os.ReadFile(filepath.Join(a.folder, "contact"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(text))
}

func (a *admin) setContact(_ context.Context, _ *sittingHere, w wish) (any, error) {
	if w.Email != "" && !goodEmail.MatchString(w.Email) {
		return nil, errRequest
	}
	if w.Email == "" {
		w.Email = "none"
	}
	return a.want("contact", w.Email)
}

func (a *admin) wantBackup(context.Context, *sittingHere, wish) (any, error) {
	return a.want("backup", "")
}
func (a *admin) wantCheck(context.Context, *sittingHere, wish) (any, error) {
	return a.want("check", "")
}
