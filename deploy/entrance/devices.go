// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Identity records from which address a change came, but not from which device.
// The entrance sees that, so it remembers it for a day, by the number of the
// sign-in alone: no name, no address, only in memory. The admin app asks for it.

const (
	devicePort  = ":8082"
	keepDevice  = 24 * time.Hour
	mostDevices = 20000
)

type sighting struct {
	name string
	at   time.Time
}

type devices struct {
	mu   sync.Mutex
	seen map[string]sighting
	now  func() time.Time
}

func newDevices() *devices { return &devices{seen: map[string]sighting{}, now: time.Now} }

// sittingOf reads the number of the sign-in from Identity's cookie. The rest of the
// cookie is a signature, which only Identity can check. A made-up number does no harm:
// it belongs to no sign-in that Identity knows.
func sittingOf(r *http.Request) string {
	cookie, err := r.Cookie("AUTH_SESSION_ID")
	if err != nil || len(cookie.Value) > 512 {
		return ""
	}
	value := cookie.Value
	if text, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "=")); err == nil {
		value = string(text)
	}
	value, _, _ = strings.Cut(value, ".")
	if !plainID.MatchString(value) {
		return ""
	}
	return value
}

func (d *devices) note(r *http.Request) {
	id := sittingOf(r)
	if id == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if len(d.seen) >= mostDevices {
		for old, one := range d.seen {
			if now.Sub(one.at) > keepDevice {
				delete(d.seen, old)
			}
		}
		if len(d.seen) >= mostDevices {
			return
		}
	}
	d.seen[id] = sighting{deviceName(r.UserAgent()), now}
}

func (d *devices) find(id string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	one, ok := d.seen[id]
	if !ok || d.now().Sub(one.at) > keepDevice {
		return ""
	}
	return one.name
}

// near says whether somebody asks from this machine or from one of these networks.
func near(r *http.Request, inside []netip.Prefix) bool {
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	address := from.Addr().Unmap()
	return address.IsLoopback() || slices.ContainsFunc(inside, func(network netip.Prefix) bool { return network.Contains(address) })
}

// deviceDoor answers only the network that Identity and the admin app are on.
func deviceDoor(d *devices, inside []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !near(r, inside) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var wanted []string
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&wanted) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		found := map[string]string{}
		for _, id := range wanted {
			if name := d.find(id); name != "" {
				found[id] = name
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(found)
	})
}

// deviceName says in a few words what a browser claims to be. It can be made up.
func deviceName(agent string) string {
	first := func(choices ...string) string {
		for i := 0; i < len(choices); i += 2 {
			if strings.Contains(agent, choices[i]) {
				return choices[i+1]
			}
		}
		return ""
	}
	browser := first("Firefox/", "Firefox", "FxiOS/", "Firefox", "Edg", "Edge", "OPR/", "Opera", "SamsungBrowser/", "Samsung Internet", "Vivaldi/", "Vivaldi",
		"CriOS/", "Chrome", "Chrome/", "Chrome", "Chromium/", "Chromium", "Safari/", "Safari")
	system := first("Android", "Android", "iPhone", "iPhone", "iPad", "iPad", "CrOS", "ChromeOS", "Windows", "Windows", "Macintosh", "Mac", "Linux", "Linux")
	return on(browser, system)
}
