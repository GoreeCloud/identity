// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Until when somebody has an app.
//
// The engine itself turns somebody away after that moment, at a sign-in, a renewal and each
// check of a token, see PersonAccess there. So nothing depends on this program running. A
// minute later it also takes the role away, ends the sign-ins of that app and writes it down.
// The entry stays, so that the sign-in page can say that the time is over.

const (
	endsAttribute = "access-ends"
	longestEnd    = 2 * 366 * 24 * time.Hour
	// How a change came about that nobody made at that moment.
	byTime = "time"
)

// window is one entry: "CLIENT END BEGIN", in seconds, and "let" once an administrator said to let it end.
type window struct {
	End, Begin int64
	Let        bool
}

func readWindow(entry string) (client string, w window) {
	parts := strings.Fields(entry)
	if len(parts) == 0 {
		return "", w
	}
	number := func(n int) (found int64) {
		if len(parts) > n {
			found, _ = strconv.ParseInt(parts[n], 10, 64) // What cannot be read has ended, as in the engine.
		}
		return max(0, found)
	}
	return parts[0], window{End: number(1), Begin: number(2), Let: len(parts) > 3 && parts[3] == "let"}
}

func (w window) entry(client string) string {
	text := fmt.Sprintf("%s %d %d", client, w.End, w.Begin)
	if w.Let {
		text += " let"
	}
	return text
}

func (w window) over(now time.Time) bool { return w.End <= now.Unix() }

// windows returns the entries by client. Of two for one client, the earlier end counts.
func windows(entries []string) map[string]window {
	found := map[string]window{}
	for _, entry := range entries {
		client, w := readWindow(entry)
		if old, twice := found[client]; client != "" && (!twice || w.End < old.End) {
			found[client] = w
		}
	}
	return found
}

func (h *human) window(app offered) (window, bool) {
	w, ok := windows(h.More[endsAttribute])[app.Client]
	return w, ok
}

func (app offered) clients() []string { return append([]string{app.Client}, app.Phones...) }

// setWindow writes the end for an app and its phone app, or takes it away, and makes sure that Identity kept it.
func (a *admin) setWindow(ctx context.Context, person string, app offered, w *window) error {
	var record map[string]any
	if err := a.engine.get(ctx, "/users/"+person, &record); err != nil {
		return err
	}
	more, _ := record["attributes"].(map[string]any)
	if more == nil {
		more = map[string]any{}
	}
	had, kept := []string{}, []string{}
	list, _ := more[endsAttribute].([]any)
	for _, one := range list {
		entry, _ := one.(string)
		had = append(had, entry)
		if client, _ := readWindow(entry); !slices.Contains(app.clients(), client) {
			kept = append(kept, entry)
		}
	}
	if w != nil {
		for _, client := range app.clients() {
			kept = append(kept, w.entry(client))
		}
	}
	if slices.Equal(had, kept) {
		return nil
	}
	more[endsAttribute] = kept
	record["attributes"] = more
	if err := a.engine.ask(ctx, http.MethodPut, "/users/"+person, record, nil); err != nil {
		return err
	}
	// An installation that does not know this attribute yet would drop it without a word.
	now, err := a.engine.human(ctx, person)
	if err != nil {
		return errHalf
	}
	got, is := now.window(app)
	if is != (w != nil) || w != nil && got != *w {
		return errIdentity
	}
	return nil
}

// setUntil gives somebody's access an end, moves it or takes it away.
func (a *admin) setUntil(ctx context.Context, s *sittingHere, w wish) (any, error) {
	app, now := a.app(w.App), a.now()
	if app == nil || w.Until < 0 || w.Until != 0 && (w.Until < now.Add(time.Minute).UnixMilli() || w.Until > now.Add(longestEnd).UnixMilli()) {
		return nil, errRequest
	}
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	_, holds, err := a.rolesOf(ctx, h.ID, *app)
	if err != nil {
		return nil, err
	}
	old, had := h.window(*app)
	// Somebody who administers an app has it without an end, so that it never has nobody.
	if holds[app.Roles["user"]] == nil || len(holds) != 1 || had && old.over(now) {
		return nil, errGone
	}
	if w.Until == 0 && !had {
		return true, nil
	}
	var next *window
	if w.Until != 0 {
		if next = (&window{End: w.Until / 1000, Begin: now.Unix()}); had {
			next.Begin = old.Begin
		}
	}
	if err := a.setWindow(ctx, h.ID, *app, next); err != nil {
		return nil, err
	}
	return true, a.finish(ctx, h.ID, endChanged, s, func(c *change) {
		c.About = app.Title
		if next != nil {
			c.Until = next.End * 1000
		}
		if had {
			c.UntilBefore = old.End * 1000
		}
	})
}

// letEnd only remembers that no administrator has to be asked about this end again.
func (a *admin) letEnd(ctx context.Context, _ *sittingHere, w wish) (any, error) {
	app := a.app(w.App)
	if app == nil {
		return nil, errRequest
	}
	h, err := a.engine.human(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	old, had := h.window(*app)
	if !had || old.over(a.now()) {
		return nil, errGone
	}
	old.Let = true
	return true, a.setWindow(ctx, h.ID, *app, &old)
}

// sweep finishes what the engine already enforces: the role goes, and the app's sign-ins end.
func (a *admin) sweep(ctx context.Context, people []*human) error {
	var wrong error
	for _, h := range people {
		for _, app := range a.apps {
			if w, ok := h.window(app); ok && w.over(a.now()) && len(app.Roles) > 0 {
				wrong = errors.Join(wrong, a.endNow(ctx, h.ID, app))
			}
		}
	}
	return wrong
}

func (a *admin) endNow(ctx context.Context, person string, app offered) error {
	a.working.Lock()
	defer a.working.Unlock()
	// An administrator may have given more time a moment ago.
	h, err := a.engine.human(ctx, person)
	if err != nil {
		return err
	}
	if w, ok := h.window(app); !ok || !w.over(a.now()) {
		return nil
	}
	at, holds, err := a.rolesOf(ctx, person, app)
	if errors.Is(err, errGone) || err == nil && len(holds) == 0 {
		return nil // The app is gone, or this is done already.
	}
	if err != nil {
		return err
	}
	if err := a.record.ready(); err != nil {
		return err
	}
	roles := []any{}
	for _, role := range holds {
		roles = append(roles, role)
	}
	for _, client := range app.clients() {
		if err := a.engine.ask(ctx, http.MethodPost, "/users/"+person+"/logout/"+client, nil, nil); err != nil && !errors.Is(err, refused(http.StatusNotFound)) {
			return err
		}
	}
	if err := a.engine.ask(ctx, http.MethodDelete, at, roles, nil); err != nil {
		return err
	}
	// It happened as an administrator had said, so nobody has to look at it.
	return a.record.add(h, appChanged, "", func(c *change) { c.By, c.How, c.About, c.Before = byServer, byTime, app.Title, "user" })
}
