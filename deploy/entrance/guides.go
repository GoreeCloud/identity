// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// guides remembers which administrator has been through the setup and the tips, so
// that nobody is asked again on another device. It holds the account's number and
// one or two words. Without the file, everything simply shows once more.
type guides struct{ mu sync.Mutex }

const guidesFile = "guides.json"

var guideNames = []string{"setup", "tips"}

func (g *guides) read(folder string) map[string][]string {
	all := map[string][]string{}
	if text, err := os.ReadFile(filepath.Join(folder, guidesFile)); err != nil || json.Unmarshal(text, &all) != nil || all == nil {
		return map[string][]string{}
	}
	return all
}

func (g *guides) of(folder, person string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string{}, g.read(folder)[person]...)
}

func (g *guides) seen(folder, person, name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	all := g.read(folder)
	if slices.Contains(all[person], name) {
		return nil
	}
	if len(all) >= mostAdmins && all[person] == nil {
		return nil // Only a convenience, so it never grows without an end.
	}
	all[person] = append(all[person], name)
	text, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return (&record{folder: folder}).replace(guidesFile, text)
}

func (a *admin) seenGuide(_ context.Context, s *sittingHere, w wish) (any, error) {
	if !slices.Contains(guideNames, w.Guide) {
		return nil, errRequest
	}
	return map[string]any{}, a.guides.seen(a.folder, s.person, w.Guide)
}
