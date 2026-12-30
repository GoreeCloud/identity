// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (d *desk) watch(old string) string {
	d.Helper()
	var got struct{ Key string }
	w := d.ask("POST", "/api/watch", `{"key":"`+old+`"}`, nil)
	if json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || len(got.Key) != 43 {
		d.Fatal("no key:", w.Code, w.Body)
	}
	return got.Key
}

// alone asks with the key and without a sign-in, as the phone does while nobody uses the app.
func (d *desk) alone(method, action, key string) (int, string) {
	d.Helper()
	kept := d.cookie
	d.cookie = ""
	defer func() { d.cookie = kept }()
	w := d.ask(method, "/api/"+action, "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key) })
	return w.Code, w.Body.String()
}

func TestAPhoneSeesOnlyThatSomethingIsNew(t *testing.T) {
	d := newDesk(t)
	d.want(401, "sign-in", d.ask("POST", "/api/watch", `{}`, nil))
	d.signIn(alex)
	d.ask("GET", "/api/everything", "", nil) // The first look only remembers.
	key := d.watch("")
	d.office.at = d.office.at.Add(2 * time.Minute)
	d.office.people[sam]["email"] = "stranger@example.net"
	d.office.at = d.office.at.Add(2 * time.Minute)
	os.WriteFile(filepath.Join(d.admin.folder, "health.json"), []byte(`{"checked":5,"backup":4,"since":1,"areas":{"rules":[],"apps":["a secret detail"],"backup":[],"first":[],"closed":[]}}`), 0o600)
	status, text := d.alone("GET", "news", key)
	if status != 200 || !strings.Contains(text, `"kind":"email"`) || !strings.Contains(text, `"first":"Sam"`) || !strings.Contains(text, `"wrong":["apps"]`) {
		t.Fatal(status, text)
	}
	for _, hidden := range []string{"example.net", "example.org", "username", "Morgan", "a secret detail", "203.0.113", "address"} {
		if strings.Contains(text, hidden) {
			t.Error("the key shows", hidden, "in", text)
		}
	}
	// Everything else stays closed for the key.
	for _, action := range []string{"everything", "person?id=" + sam} {
		if status, text := d.alone("GET", action, key); status != 401 {
			t.Error(action, status, text)
		}
	}
	for _, action := range []string{"add", "start-over", "protect", "known", "watch", "sign-out"} {
		if status, text := d.alone("POST", action, key); status != 401 {
			t.Error(action, status, text)
		}
	}
	if len(d.office.calls) != 0 {
		t.Error("something changed:", d.office.calls)
	}
	if status, _ := d.alone("POST", "news", key); status != 404 {
		t.Error("news took a POST", status)
	}
	// Outside the private network the key is worth nothing.
	d.want(403, "", d.ask("GET", "/api/news", "", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
	}))
	kept, _ := os.ReadFile(filepath.Join(d.admin.folder, watchFile))
	if strings.Contains(string(kept), key) {
		t.Error("the key itself is on the disk")
	}
}

func TestAPhonesKeyEnds(t *testing.T) {
	for name, end := range map[string]func(*desk, string){
		"role taken away":    func(d *desk, _ string) { d.office.roles[alex+" id-of-"+adminClient] = nil },
		"account closed":     func(d *desk, _ string) { d.office.people[alex]["enabled"] = false },
		"account deleted":    func(d *desk, _ string) { delete(d.office.people, alex) },
		"signed out here":    func(d *desk, key string) { d.alone("POST", "unwatch", key) },
		"a new key replaces": func(d *desk, key string) { d.watch(key) },
		"never used":         func(d *desk, _ string) { d.office.at = d.office.at.Add(watchIdle + time.Minute) },
		"started over":       func(d *desk, _ string) { d.admin.forgetWatchersOf(alex) },
	} {
		d := newDesk(t)
		d.signIn(alex)
		key := d.watch("")
		if status, text := d.alone("GET", "news", key); status != 200 {
			t.Fatal(name, status, text)
		}
		end(d, key)
		if status, text := d.alone("GET", "news", key); status != 401 || !strings.Contains(text, "sign-in") {
			t.Error(name, status, text)
		}
	}
}

func TestAPhonesKeyOutlivesASilentIdentity(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	key := d.watch("")
	d.office.silent = true
	if status, _ := d.alone("GET", "news", key); status != 503 && status != 502 {
		t.Error("a silent Identity gives", status)
	}
	d.office.silent = false
	if status, text := d.alone("GET", "news", key); status != 200 {
		t.Error("the key is gone after a silent Identity:", status, text)
	}
}

func TestOnlyAFewPhonesAndAFreshPasskey(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	var keys []string
	for range mostWatches + 1 {
		keys = append(keys, d.watch(""))
		d.office.at = d.office.at.Add(time.Second)
	}
	for i, key := range keys {
		if status, _ := d.alone("GET", "news", key); (status == 200) != (i > 0) {
			t.Error("phone", i, status)
		}
	}
	d.office.at = d.office.at.Add(adminFresh)
	d.want(403, "sign-in-again", d.ask("POST", "/api/watch", `{}`, nil))
}

// The actual deployment CLI and the service must take the same lock. Use only
// a synthetic watcher in a private temporary folder, never an installed service.
func TestOperatorRevocationSerializesWithPhoneNews(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("deployment CLI requires Python 3")
	}
	home := t.TempDir()
	folder := filepath.Join(home, "state", "admin")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := &admin{folder: folder, now: func() time.Time { return now }}
	key := random()
	if err := a.watchers.keep(folder, []watcher{{fingerprint(key), "fixture", now.Add(-25 * time.Hour).UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, "python3", "-c", `import sys
from pathlib import Path
sys.path.insert(0, "..")
import identity
identity.HOME = Path(sys.argv[1])
with identity.watcher_lock():
    print("locked", flush=True)
    if not sys.stdin.readline():
        raise SystemExit("missing release")
    identity.private(identity.state("admin/watchers.json"), "[]")`, home)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "locked\n" {
		t.Fatalf("operator did not take the lock: %q (%v)", line, err)
	}
	answer := make(chan error, 1)
	go func() {
		_, err := a.watcherOf(key)
		answer <- err
	}()
	select {
	case err := <-answer:
		t.Fatalf("phone read while operator held the lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := input.Write([]byte("release\n")); err != nil {
		t.Fatal(err)
	}
	input.Close()
	select {
	case err := <-answer:
		if !errors.Is(err, errSignIn) {
			t.Fatalf("revoked key was accepted: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("phone did not release the lock", ctx.Err())
	}
	if err := child.Wait(); err != nil {
		t.Fatal("operator failed", err)
	}
	if len(a.watchers.read(folder)) != 0 {
		t.Fatal("a revoked key returned")
	}
}

func TestWaitingWatchCannotReopenAnEndedSession(t *testing.T) {
	d := newDesk(t)
	d.signIn(alex)
	session := &sittingHere{person: alex, id: "sitting-" + alex, proven: d.office.at}
	d.office.sessions[alex] = nil
	if _, err := d.admin.startWatching(context.Background(), session, wish{}); !errors.Is(err, errSignIn) {
		t.Fatal("ended session could obtain a fresh key", err)
	}
	if len(d.admin.watchers.read(d.admin.folder)) != 0 {
		t.Fatal("key stored for an ended session")
	}
}
