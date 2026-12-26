// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/oauth2"
)

const (
	keptName = "sessions.json"
	maxKept  = 32 << 20
)

// kept is a session on disk. It shows who is signed in and since when. What
// Identity accepts is sealed with a key made from the browser's own cookie,
// which is not on this server. So the file, or a copy in a backup, opens nothing.
type kept struct {
	Key     []byte    `json:"key"` // Hash of the cookie.
	Subject string    `json:"subject"`
	Began   time.Time `json:"began"`
	Active  time.Time `json:"active"`
	Sealed  []byte    `json:"sealed"`
}

// token is what is needed to ask Identity again.
type token struct {
	Refresh string    `json:"r"`
	Until   time.Time `json:"u"`
}

func sealer(cookie string) (cipher.AEAD, error) {
	secret, err := hkdf.Key(sha256.New, []byte(cookie), nil, "goreecloud sign-in gate, kept session, 1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// about ties the sealed part to its person and its beginning, so that neither can be changed.
func about(subject string, began time.Time) []byte {
	return []byte(subject + "\n" + began.UTC().Format(time.RFC3339Nano))
}

func seal(cookie, subject string, began time.Time, t *oauth2.Token) ([]byte, error) {
	s, err := sealer(cookie)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(token{t.RefreshToken, t.Expiry})
	if err != nil {
		return nil, err
	}
	return s.Seal(nil, nil, plain, about(subject, began)), nil
}

func unseal(cookie, subject string, began time.Time, sealed []byte) *oauth2.Token {
	s, err := sealer(cookie)
	if err != nil {
		return nil
	}
	plain, err := s.Open(nil, nil, sealed, about(subject, began))
	var t token
	if err != nil || json.Unmarshal(plain, &t) != nil || t.Refresh == "" {
		return nil
	}
	return &oauth2.Token{RefreshToken: t.Refresh, Expiry: t.Until}
}

// load reads the sessions from before a restart. It reports a folder that
// cannot be used, because people would lose their sign-in without a warning.
// A damaged file only means that everybody signs in again.
func (s *store) load(folder string) (damaged bool, err error) {
	info, err := os.Lstat(folder)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return false, errors.New("the folder for kept sessions must be private")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.folder = folder
	file, err := os.Open(filepath.Join(folder, keptName))
	if err == nil {
		defer file.Close()
		var all []kept
		raw, err := io.ReadAll(io.LimitReader(file, maxKept))
		if err != nil || json.Unmarshal(raw, &all) != nil {
			all, damaged = nil, true
		}
		now := s.now()
		for _, k := range all {
			v := &session{subject: k.Subject, began: k.Began, active: k.Active, sealed: k.Sealed, asleep: true}
			if len(k.Key) != sha256.Size || !account.MatchString(k.Subject) || k.Active.After(now) || s.expired(v, now) || len(s.sessions) >= maxSessions {
				continue
			}
			s.sessions[[sha256.Size]byte(k.Key)] = v
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("the kept sessions cannot be read")
	}
	if s.save() != nil { // Find out now, and not when somebody signs in.
		return false, errors.New("the kept sessions cannot be written")
	}
	return damaged, nil
}

// save replaces the file as a whole. The caller holds store.mu.
func (s *store) save() error {
	if s.folder == "" {
		return nil
	}
	all := make([]kept, 0, len(s.sessions))
	for k, v := range s.sessions {
		if v.sealed != nil {
			all = append(all, kept{k[:], v.subject, v.began, v.active, v.sealed})
		}
	}
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.folder, ".new-*") // Only this user can read it.
	if err != nil {
		return err
	}
	_, err = file.Write(raw)
	err = errors.Join(err, file.Sync(), file.Close())
	if err == nil {
		err = os.Rename(file.Name(), filepath.Join(s.folder, keptName))
	}
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}
