// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Every change to an account, for the person who runs this GoreeCloud.
//
// Two sources are compared. Identity's own events say who, from where and how. The
// accounts themselves say what is different since the last look. So a change is
// still found when its event is missing, and is then marked as unexplained.

const (
	keepChange  = 365 * 24 * time.Hour
	keepAddress = 30 * 24 * time.Hour
	// A device or an address counts as new for this long after it was first seen.
	stillNew = 24 * time.Hour
	lookEach = time.Minute
	// An event and the change that it belongs to are written at almost the same moment.
	together = 30 * time.Second
)

// Kinds of change.
const (
	created, renamed, newUsername, newEmail   = "created", "name", "username", "email"
	newPassword, passkeyAdded, passkeyRemoved = "password", "passkey-added", "passkey-removed"
	newCodes, appChanged, startedOver         = "codes", "app", "started-over"
	protected, signedOut, unpaused, deleted   = "protected", "signed-out", "unpaused", "deleted"
	endChanged                                = "until"
)

// Who made it.
const (
	byPerson, byAdmin, byServer, byNobodyKnown = "person", "admin", "server", "unknown"
)

type change struct {
	ID     string   `json:"id"`
	At     int64    `json:"at"` // Milliseconds.
	Person string   `json:"person"`
	Name   string   `json:"name"` // As it was then.
	Kind   string   `json:"kind"`
	By     string   `json:"by"`
	Admin  string   `json:"admin,omitempty"`
	Before string   `json:"before,omitempty"`
	After  string   `json:"after,omitempty"`
	About  string   `json:"about,omitempty"` // The passkey or the app.
	Was    []string `json:"was,omitempty"`   // First and last name before.
	// When somebody's time with an app ends, in milliseconds. Nothing: it has no end.
	Until       int64 `json:"until,omitempty"`
	UntilBefore int64 `json:"untilBefore,omitempty"`

	Where      string `json:"where,omitempty"`
	Device     string `json:"device,omitempty"`
	Address    string `json:"address,omitempty"`
	How        string `json:"how,omitempty"`
	NewDevice  bool   `json:"newDevice,omitempty"`
	NewAddress bool   `json:"newAddress,omitempty"`

	Seen   int64  `json:"seen,omitempty"`
	Answer string `json:"answer,omitempty"` // "known" or "protected"

	// What the person says: it was me, or it was not.
	Told int64  `json:"told,omitempty"`
	Mine string `json:"mine,omitempty"` // "yes" or "no"
	Key  string `json:"key,omitempty"`  // Identity's number of the passkey that was added.

	Event string `json:"event,omitempty"`
}

// line is one line of the file. The file only grows, apart from what is too old.
type line struct {
	Add    *change `json:"add,omitempty"`
	Seen   string  `json:"seen,omitempty"`
	Told   string  `json:"told,omitempty"`
	At     int64   `json:"at,omitempty"`
	Answer string  `json:"answer,omitempty"`
}

type held struct {
	Type    string `json:"type"`
	Label   string `json:"label,omitempty"`
	Created int64  `json:"created"`
}

// known is what an account looked like at the last look.
type known struct {
	Username  string           `json:"username"`
	First     string           `json:"first"`
	Last      string           `json:"last"`
	Email     string           `json:"email"`
	Held      map[string]held  `json:"held"`
	Devices   map[string]int64 `json:"devices"`   // When each was first seen.
	Addresses map[string]int64 `json:"addresses"` // When each was first seen.
	Used      map[string]int64 `json:"used"`      // When each address was last seen.
	Changes   int              `json:"changes"`   // Makes the numbers of two equal changes different.
}

type memory struct {
	People map[string]*known `json:"people"`
	Looked int64             `json:"looked"` // Up to when events were read.
}

type record struct {
	mu      sync.Mutex
	folder  string
	now     func() time.Time
	list    []*change
	byID    map[string]*change
	memory  memory
	tidied  time.Time
	broken  error // The record cannot be written, so nothing may be changed.
	devices func(context.Context, []string) map[string]string
}

var errRecord = errors.New("the record of changes cannot be written")

func (r *record) file(name string) string { return filepath.Join(r.folder, name) }

func openRecord(folder string, now func() time.Time) (*record, error) {
	r := &record{folder: folder, now: now, byID: map[string]*change{}, memory: memory{People: map[string]*known{}},
		devices: func(context.Context, []string) map[string]string { return nil }}
	file, err := os.Open(r.file("changes.jsonl"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, errRecord
	default:
		defer file.Close()
		reader := bufio.NewReader(file)
		for {
			text, err := reader.ReadBytes('\n')
			if errors.Is(err, io.EOF) {
				// Half a line at the end means that the machine stopped while it was written.
				break
			}
			var one line
			if err != nil || json.Unmarshal(text, &one) != nil {
				return nil, errors.New("the record of changes is damaged")
			}
			r.take(one)
		}
	}
	text, err := os.ReadFile(r.file("known.json"))
	if err == nil {
		err = json.Unmarshal(text, &r.memory)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("the last look is damaged")
	}
	return r, r.tidy()
}

func (r *record) take(one line) {
	switch {
	case one.Add != nil && r.byID[one.Add.ID] == nil:
		r.list = append(r.list, one.Add)
		r.byID[one.Add.ID] = one.Add
	case one.Seen != "" && r.byID[one.Seen] != nil:
		r.byID[one.Seen].Seen, r.byID[one.Seen].Answer = one.At, one.Answer
	case one.Told != "" && r.byID[one.Told] != nil:
		c := r.byID[one.Told]
		if c.Told, c.Mine = one.At, one.Answer; c.Mine == "no" && c.Answer != "protected" {
			c.Seen, c.Answer = 0, "" // The administrator has to look at it again.
		}
	}
}

// write adds lines and waits until they are on the disk.
func (r *record) write(lines ...line) error {
	if len(lines) == 0 {
		return nil
	}
	var text []byte
	for _, one := range lines {
		part, err := json.Marshal(one)
		if err != nil {
			return errRecord
		}
		text = append(append(text, part...), '\n')
	}
	file, err := os.OpenFile(r.file("changes.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err == nil {
		_, err = file.Write(text)
		err = errors.Join(err, file.Sync(), file.Close())
	}
	if r.broken = nil; err != nil {
		r.broken = errRecord
		return errRecord
	}
	for _, one := range lines {
		r.take(one)
	}
	return nil
}

// replace writes a whole file and only then gives it its name.
func (r *record) replace(name string, text []byte) error {
	part := r.file(name + ".part")
	file, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_, err = file.Write(text)
		err = errors.Join(err, file.Sync(), file.Close())
	}
	if err = errors.Join(err, os.Rename(part, r.file(name))); err != nil {
		return errRecord
	}
	return nil
}

// tidy drops changes after a year and network addresses after 30 days.
func (r *record) tidy() error {
	now := r.now()
	r.tidied = now
	kept := []*change{}
	var text []byte
	for _, one := range r.list {
		age := now.Sub(time.UnixMilli(one.At))
		if age > keepChange {
			delete(r.byID, one.ID)
			continue
		}
		if age > keepAddress {
			one.Address = ""
		}
		kept = append(kept, one)
		part, err := json.Marshal(line{Add: one})
		if err != nil {
			return errRecord
		}
		text = append(append(text, part...), '\n')
	}
	r.list = kept
	for _, one := range r.memory.People {
		for address, at := range one.Used {
			if now.Sub(time.UnixMilli(at)) > keepAddress {
				delete(one.Used, address)
				delete(one.Addresses, address)
			}
		}
	}
	return r.replace("changes.jsonl", text)
}

func (r *record) remember() error {
	text, err := json.Marshal(r.memory)
	if err != nil {
		return errRecord
	}
	return r.replace("known.json", text)
}

// network makes one entry of the addresses that one home can have.
func network(address string) string {
	at, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	return home(at).String()
}

func picture(h *human) map[string]held {
	all := map[string]held{}
	for _, c := range h.held {
		all[c.ID] = held{c.Type, c.Label, c.Created}
	}
	return all
}

func (k *known) take(h *human) {
	k.Username, k.First, k.Last, k.Email, k.Held = h.Username, h.First, h.Last, h.Email, picture(h)
}

func newKnown(h *human) *known {
	k := &known{Devices: map[string]int64{}, Addresses: map[string]int64{}, Used: map[string]int64{}}
	k.take(h)
	return k
}

func number(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:12])
}

var watched = []string{"LOGIN", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL", "UPDATE_EMAIL"}

// look compares the accounts with the last look and writes down every change.
func (r *record) look(ctx context.Context, e *keeper) ([]*human, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookNow(ctx, e)
}

func (r *record) lookNow(ctx context.Context, e *keeper) ([]*human, error) {
	first, now := r.memory.Looked == 0, r.now()
	since := r.memory.Looked - time.Minute.Milliseconds()
	if first {
		since = now.Add(-keepAddress).UnixMilli()
	}
	// The accounts first. Identity writes a change and its event together, so every change
	// that is seen here also has its event below.
	people, err := e.people(ctx)
	if err != nil {
		return nil, err
	}
	events, err := e.events(ctx, since, "", watched...)
	if err != nil {
		return nil, err
	}
	sittings := []string{}
	for _, one := range events {
		if id := one.sitting(); id != "" && !slices.Contains(sittings, id) {
			sittings = append(sittings, id)
		}
	}
	devices := r.devices(ctx, sittings)
	done := map[string]bool{} // Events that already belong to a change.
	for _, one := range r.list {
		if one.Event != "" {
			done[one.Event] = true
		}
	}
	hands := r.hands()
	here := map[string]*human{}
	found := []*change{}
	for _, one := range people {
		here[one.ID] = one
		k := r.memory.People[one.ID]
		if k == nil {
			if k = newKnown(one); !first {
				found = append(found, r.entry(one, k, created, now.UnixMilli()))
			}
			r.memory.People[one.ID] = k
		}
	}
	// Where each person was seen, before anything is called new.
	for _, one := range events {
		k := r.memory.People[one.User]
		if k == nil || one.Type != "LOGIN" {
			continue
		}
		k.meet(devices[one.sitting()], network(one.Address), one.At)
	}
	logins := events
	if !first {
		// A sign-in can be older than the last look.
		for _, one := range events {
			if one.Type != "LOGIN" && one.User != "" {
				if older, err := e.events(ctx, 0, one.User, "LOGIN"); err == nil {
					logins = append(slices.Clone(logins), older...)
					slices.SortStableFunc(logins, func(x, y event) int { return cmp.Compare(x.At, y.At) })
				}
			}
		}
	}
	for _, one := range people {
		k := r.memory.People[one.ID]
		mine, before := []event{}, []event{}
		for _, of := range events {
			switch {
			case of.User != one.ID || of.Type == "LOGIN":
			case !done[of.ID]:
				mine = append(mine, of)
			case of.At > r.memory.Looked:
				// Written down already, but the account did not show it yet, or this program
				// stopped before it could remember that.
				before = append(before, of)
			}
		}
		if first {
			// What happened before the first look is shown, but not as new.
			for _, of := range mine {
				if c := r.fromEvent(one, k, of); c != nil {
					c.Seen = now.UnixMilli()
					found = append(found, r.explain(c, k, of, logins, devices))
				}
			}
			continue
		}
		for _, c := range r.compare(one, k, now) {
			if i := closest(c, before); i >= 0 {
				before = slices.Delete(before, i, i+1)
				continue
			}
			if i := closest(c, mine); i >= 0 {
				r.explain(c, k, mine[i], logins, devices)
				mine = slices.Delete(mine, i, i+1)
			}
			found = append(found, c)
		}
		// Changed and changed back between two looks: only the events know.
		for _, of := range mine {
			if c := r.fromEvent(one, k, of); c != nil {
				found = append(found, r.explain(c, k, of, logins, devices))
			}
		}
		k.take(one)
	}
	for id, k := range r.memory.People {
		if here[id] == nil {
			gone := &human{ID: id, Username: k.Username, First: k.First, Last: k.Last}
			found = append(found, r.entry(gone, k, deleted, now.UnixMilli()))
			delete(r.memory.People, id)
		}
	}
	for _, did := range hands {
		h := here[did.person]
		if h == nil {
			continue
		}
		// What the comparison found is the same change, unless it is only a consequence.
		i := slices.IndexFunc(found, func(one *change) bool {
			return one.Person == did.person && one.By == byNobodyKnown && one.Kind == did.kind
		})
		if i < 0 {
			found = append(found, r.entry(h, r.memory.People[did.person], did.kind, did.at))
			i = len(found) - 1
		}
		found[i].By, found[i].At, found[i].ID = byServer, did.at, number("hand", did.file)
	}
	slices.SortStableFunc(found, func(x, y *change) int { return cmp.Compare(x.At, y.At) })
	lines := []line{}
	for _, one := range found {
		lines = append(lines, line{Add: one})
	}
	if err := r.write(lines...); err != nil {
		return nil, err
	}
	// Only now, so that a change is rather found twice than never. Its number stays the same then.
	r.memory.Looked = now.UnixMilli()
	if err := r.remember(); err != nil {
		return nil, err
	}
	for _, did := range hands {
		os.Remove(did.file)
	}
	if now.Sub(r.tidied) > 24*time.Hour {
		return people, r.tidy()
	}
	return people, nil
}

// hand is something that a command on the server did to an account. identity.py leaves
// an empty file for each, named after the account and the kind of change.
type hand struct {
	person, kind, file string
	at                 int64
}

func (r *record) hands() (found []hand) {
	list, _ := os.ReadDir(r.file("by-hand"))
	for _, one := range list {
		parts := strings.Split(one.Name(), ".")
		info, err := one.Info()
		if len(parts) == 3 && err == nil && info.Mode().IsRegular() && plainID.MatchString(parts[0]) && slices.Contains([]string{created, startedOver, passkeyRemoved}, parts[1]) {
			found = append(found, hand{parts[0], parts[1], r.file("by-hand/" + one.Name()), info.ModTime().UnixMilli()})
		}
	}
	return found
}

func (k *known) meet(device, address string, at int64) {
	if device != "" && k.Devices[device] == 0 {
		k.Devices[device] = at
	}
	if address != "" {
		if k.Addresses[address] == 0 {
			k.Addresses[address] = at
		}
		k.Used[address] = max(k.Used[address], at)
	}
}

// fresh says whether something was first seen shortly before, while others were known earlier.
func fresh(all map[string]int64, one string, at int64) bool {
	began := all[one]
	if one == "" || began != 0 && at-began > stillNew.Milliseconds() {
		return false
	}
	for _, other := range all {
		if at-other > stillNew.Milliseconds() {
			return true
		}
	}
	return false // Everything is new at the beginning.
}

func (r *record) entry(h *human, k *known, kind string, at int64) *change {
	k.Changes++
	return &change{ID: number(h.ID, kind, time.UnixMilli(r.memory.Looked).UTC().String(), strconv.Itoa(k.Changes)), At: at,
		Person: h.ID, Name: h.name(), Kind: kind, By: byNobodyKnown}
}

// compare says what is different since the last look.
func (r *record) compare(h *human, k *known, now time.Time) []*change {
	found := []*change{}
	values := func(kind, before, after string) {
		if before != after {
			c := r.entry(h, k, kind, now.UnixMilli())
			c.Before, c.After = before, after
			found = append(found, c)
		}
	}
	values(renamed, strings.TrimSpace(k.First+" "+k.Last), strings.TrimSpace(h.First+" "+h.Last))
	if len(found) == 1 {
		found[0].Was = []string{k.First, k.Last}
	}
	values(newUsername, k.Username, h.Username)
	values(newEmail, k.Email, h.Email)
	is := picture(h)
	lately := func(kind string) (at int64, changed bool) {
		for id, c := range is {
			if c.Type == kind && k.Held[id].Created != c.Created {
				at, changed = max(at, c.Created), true
			}
		}
		return at, changed
	}
	gone := []*change{}
	for id, c := range k.Held {
		if _, still := is[id]; !still && c.Type == passkeyType {
			one := r.entry(h, k, passkeyRemoved, now.UnixMilli())
			one.About = c.Label
			gone = append(gone, one)
		}
	}
	password, changed := lately(passwordType)
	if changed && slices.Contains(h.Steps, "UPDATE_PASSWORD") {
		// Only the server's own command does this.
		c := r.entry(h, k, startedOver, password)
		return append(found, c)
	}
	found = append(found, gone...)
	if changed {
		found = append(found, r.entry(h, k, newPassword, password))
	}
	if at, changed := lately(codesType); changed {
		found = append(found, r.entry(h, k, newCodes, at))
	}
	for id, c := range is {
		if _, before := k.Held[id]; !before && c.Type == passkeyType {
			one := r.entry(h, k, passkeyAdded, c.Created)
			one.About, one.Key = c.Label, id
			found = append(found, one)
		}
	}
	return found
}

func kindOf(of event) string {
	of.Type += " " + of.Details["credential_type"]
	return map[string]string{"UPDATE_CREDENTIAL " + passwordType: newPassword, "UPDATE_CREDENTIAL " + passkeyType: passkeyAdded, "UPDATE_CREDENTIAL " + codesType: newCodes,
		"REMOVE_CREDENTIAL " + passkeyType: passkeyRemoved, "UPDATE_EMAIL ": newEmail}[of.Type]
}

func belongs(c *change, of event) bool {
	if kindOf(of) != c.Kind {
		return false
	}
	// Two passkeys can be made within seconds. Their names tell them apart.
	if label := of.Details["public_key_credential_label"]; c.Kind == passkeyAdded && label != "" && c.About != "" && label != c.About {
		return false
	}
	// The account does not say when a passkey was removed or an address changed.
	return c.Kind == passkeyRemoved || c.Kind == newEmail || max(c.At-of.At, of.At-c.At) < together.Milliseconds()
}

// closest finds the event of this change: the one nearest in time.
func closest(c *change, events []event) int {
	best := -1
	for i, of := range events {
		if belongs(c, of) && (best < 0 || max(c.At-of.At, of.At-c.At) < max(c.At-events[best].At, events[best].At-c.At)) {
			best = i
		}
	}
	return best
}

func (r *record) fromEvent(h *human, k *known, of event) *change {
	kind := kindOf(of)
	if kind == "" {
		return nil
	}
	c := r.entry(h, k, kind, of.At)
	c.About = of.Details["public_key_credential_label"]
	c.Before, c.After = of.Details["previous_email"], of.Details["updated_email"]
	return c
}

// explain adds who, from where and how.
func (r *record) explain(c *change, k *known, of event, logins []event, devices map[string]string) *change {
	c.ID, c.At, c.Event, c.By, c.Where, c.Address = number("event", of.ID), of.At, of.ID, byPerson, of.Client, of.Address
	c.Device = devices[of.sitting()]
	c.How, _ = proven(logins, of.User, of.sitting(), of.At)
	c.NewDevice, c.NewAddress = fresh(k.Devices, c.Device, of.At), fresh(k.Addresses, network(of.Address), of.At)
	return c
}

// ready refuses a change that could not be written down.
func (r *record) ready() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	file, err := os.OpenFile(r.file("changes.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return errRecord
	}
	return errors.Join(file.Sync(), file.Close())
}

// add writes down what an administrator did here. The admin has seen it by that.
func (r *record) add(h *human, kind, admin string, fill func(*change)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UnixMilli()
	c := &change{ID: number(random()), At: now, Person: h.ID, Name: h.name(), Kind: kind, By: byAdmin, Admin: admin, Seen: now}
	if fill != nil {
		fill(c)
	}
	return r.write(line{Add: c})
}

// settle takes over how an account looks after an administrator changed it here,
// so that the next look does not report the same change again.
func (r *record) settle(h *human) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k := r.memory.People[h.ID]; k != nil {
		k.take(h)
	} else {
		r.memory.People[h.ID] = newKnown(h)
	}
	return r.remember()
}

func (r *record) find(id string) (change, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if one := r.byID[id]; one != nil {
		return *one, nil
	}
	return change{}, errGone
}

func (r *record) see(id, answer string) (*change, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	one := r.byID[id]
	if one == nil {
		return nil, errGone
	}
	if one.Seen != 0 && one.Answer == answer {
		return one, nil
	}
	return one, r.write(line{Seen: id, At: r.now().UnixMilli(), Answer: answer})
}

// all returns copies, newest first.
func (r *record) all() []change {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := make([]change, 0, len(r.list))
	for _, one := range slices.Backward(r.list) {
		list = append(list, *one)
	}
	slices.SortStableFunc(list, func(x, y change) int { return cmp.Compare(y.At, x.At) })
	return list
}
