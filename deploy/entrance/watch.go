// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The phone app of an administrator shows alerts and widgets while nobody is signed in there. For that it gets a
// key that can only ask whether something is new. The key opens nothing, changes nothing and tells no email
// address, username or network address. It works only on the private network, like everything else here, and only
// while its owner is an administrator. The server keeps nothing but the key's fingerprint.

const (
	watchFile = "watchers.json"
	watchLock = "watchers.lock"
	// A phone that never asks for this long has to be signed in again to get a new key.
	watchIdle   = 60 * 24 * time.Hour
	mostWatches = 5 // For each administrator. A sixth phone replaces the one that asked longest ago.
	watchPrefix = "Bearer "
)

type watcher struct {
	Key    string `json:"key"` // The fingerprint.
	Person string `json:"person"`
	Used   int64  `json:"used"`
}

type watchers struct{ mu sync.Mutex }

// The operator CLI and the admin service share this folder. Lock a separate, stable inode;
// locking watchers.json itself would stop protecting it when an atomic replacement renames it.
func (g *watchers) lock(folder string) (func(), error) {
	g.mu.Lock()
	file, err := os.OpenFile(filepath.Join(folder, watchLock), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		g.mu.Unlock()
		return nil, errors.Join(errRecord, err)
	}
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		file.Close()
		g.mu.Unlock()
		return nil, errors.Join(errRecord, err)
	}
	return func() {
		file.Close() // Closing releases the advisory lock, even after an error.
		g.mu.Unlock()
	}, nil
}

func (g *watchers) read(folder string) (list []watcher) {
	if text, err := os.ReadFile(filepath.Join(folder, watchFile)); err != nil || json.Unmarshal(text, &list) != nil {
		return nil // Without the file, the phones ask for a new key at the next sign-in.
	}
	return list
}

func (g *watchers) keep(folder string, list []watcher) error {
	if list == nil {
		list = []watcher{}
	}
	text, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return (&record{folder: folder}).replace(watchFile, text)
}

func fingerprint(key string) string {
	sum := hidden(key)
	return hex.EncodeToString(sum[:])
}

func bearer(r *http.Request) string {
	if key, ok := strings.CutPrefix(r.Header.Get("Authorization"), watchPrefix); ok && len(key) == 43 {
		return key
	}
	return ""
}

// startWatching gives this phone a key. It takes the place of the one that the phone had before.
func (a *admin) startWatching(ctx context.Context, s *sittingHere, w wish) (any, error) {
	unlock, err := a.watchers.lock(a.folder)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// The operator might have logged this session out while the request was waiting.
	if err := a.still(ctx, s); err != nil {
		return nil, err
	}
	if a.now().Sub(s.proven) > adminFresh {
		return nil, errAgain
	}
	now, own, list := a.now(), 0, a.watchers.read(a.folder)
	slices.SortFunc(list, func(x, y watcher) int { return int(min(1, max(-1, y.Used-x.Used))) })
	list = slices.DeleteFunc(list, func(one watcher) bool {
		if now.Sub(time.UnixMilli(one.Used)) > watchIdle || w.Key != "" && one.Key == fingerprint(w.Key) {
			return true
		}
		if one.Person != s.person {
			return false
		}
		own++
		return own >= mostWatches
	})
	key := random()
	if err := a.watchers.keep(a.folder, append(list, watcher{fingerprint(key), s.person, now.UnixMilli()})); err != nil {
		return nil, err
	}
	return map[string]string{"key": key}, nil
}

// forgetWatchersOf ends the keys of an account that is started over.
func (a *admin) forgetWatchersOf(person string) error {
	unlock, err := a.watchers.lock(a.folder)
	if err != nil {
		return err
	}
	defer unlock()
	list := a.watchers.read(a.folder)
	if !slices.ContainsFunc(list, func(one watcher) bool { return one.Person == person }) {
		return nil
	}
	return a.watchers.keep(a.folder, slices.DeleteFunc(list, func(one watcher) bool { return one.Person == person }))
}

func (a *admin) forgetWatcher(key string) error {
	unlock, err := a.watchers.lock(a.folder)
	if err != nil {
		return err
	}
	defer unlock()
	list := a.watchers.read(a.folder)
	return a.watchers.keep(a.folder, slices.DeleteFunc(list, func(one watcher) bool { return one.Key == fingerprint(key) }))
}

// watcherOf says whose key this is, and remembers the day on which it was used.
func (a *admin) watcherOf(key string) (string, error) {
	unlock, err := a.watchers.lock(a.folder)
	if err != nil {
		return "", err
	}
	defer unlock()
	list, now := a.watchers.read(a.folder), a.now()
	i := slices.IndexFunc(list, func(one watcher) bool { return one.Key == fingerprint(key) })
	if i < 0 || now.Sub(time.UnixMilli(list[i].Used)) > watchIdle {
		return "", errSignIn
	}
	if now.Sub(time.UnixMilli(list[i].Used)) > 24*time.Hour {
		list[i].Used = now.UnixMilli()
		if err := a.watchers.keep(a.folder, list); err != nil {
			return "", err
		}
	}
	return list[i].Person, nil
}

type glimpse struct {
	ID       string `json:"id"`
	First    string `json:"first"`
	Passkeys int    `json:"passkeys"`
	Codes    int    `json:"codes"`
	Password bool   `json:"password,omitempty"`
	Setup    bool   `json:"setup,omitempty"`
	Ended    bool   `json:"ended,omitempty"`
	Paused   bool   `json:"paused,omitempty"`
	Closed   bool   `json:"closed,omitempty"`
	You      bool   `json:"you,omitempty"`
}

type unseen struct {
	ID         string `json:"id"`
	At         int64  `json:"at"`
	Kind       string `json:"kind"`
	First      string `json:"first"`
	By         string `json:"by"`
	NewDevice  bool   `json:"newDevice,omitempty"`
	NewAddress bool   `json:"newAddress,omitempty"`
	Mine       string `json:"mine,omitempty"`
}

// news is everything that such a key can see.
func (a *admin) news(ctx context.Context, key string) (any, error) {
	person, err := a.watcherOf(key)
	if err != nil {
		return nil, err
	}
	if _, err := a.administrator(ctx, person); err != nil {
		// Not when Identity only does not answer.
		if errors.Is(err, errNotAllowed) || errors.Is(err, errSignIn) {
			return nil, errors.Join(errSignIn, a.forgetWatcher(key))
		}
		return nil, err
	}
	people, err := a.record.look(ctx, a.engine)
	if err != nil {
		return nil, err
	}
	list, names := []glimpse{}, map[string]string{}
	for _, h := range people {
		one, err := a.show(ctx, h, person)
		if err != nil {
			return nil, err
		}
		names[one.ID] = one.First
		list = append(list, glimpse{one.ID, one.First, len(one.Passkeys), one.Codes, one.Password > 0, one.Setup, one.Ended, one.Paused, one.Closed, one.You})
	}
	slices.SortFunc(list, func(x, y glimpse) int {
		if x.You != y.You {
			return map[bool]int{true: -1, false: 1}[x.You]
		}
		return strings.Compare(strings.ToLower(x.First), strings.ToLower(y.First))
	})
	open := []unseen{}
	for _, c := range a.record.all() {
		if c.Seen > 0 {
			continue
		}
		first := names[c.Person]
		if first == "" {
			first, _, _ = strings.Cut(c.Name, " ")
		}
		open = append(open, unseen{c.ID, c.At, c.Kind, first, c.By, c.NewDevice, c.NewAddress, c.Mine})
	}
	var health struct {
		Checked int64               `json:"checked"`
		Backup  *int64              `json:"backup"`
		Areas   map[string][]string `json:"areas"`
	}
	answer := map[string]any{"people": list, "changes": open, "now": a.now().UnixMilli(), "health": nil}
	if text, err := os.ReadFile(filepath.Join(a.folder, "health.json")); err == nil && json.Unmarshal(text, &health) == nil {
		wrong := []string{}
		for name, found := range health.Areas {
			if len(found) > 0 {
				wrong = append(wrong, name)
			}
		}
		slices.Sort(wrong)
		answer["health"] = map[string]any{"checked": health.Checked, "backup": health.Backup, "wrong": wrong}
	}
	return answer, nil
}

// withKey answers what a phone may ask with its key alone. A browser never sends this header by itself.
func (a *admin) withKey(r *http.Request, action string) (any, error) {
	key := bearer(r)
	switch {
	case key == "":
		return nil, errSignIn
	case action == "news" && r.Method == http.MethodGet:
		return a.news(r.Context(), key)
	case action == "unwatch" && r.Method == http.MethodPost:
		return true, a.forgetWatcher(key)
	}
	return nil, errGone
}
