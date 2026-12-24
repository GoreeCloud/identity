// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	attemptLimit = 10 * time.Minute // Long enough for a passkey or recovery.
	idleLimit    = 30 * time.Minute
	sessionLimit = 8 * time.Hour
	maxSessions  = 2048 // For everyone together.
	maxPerPerson = 32   // Beyond that, a person's own oldest session ends.
)

func random() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand never returns an error.
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// attempt is one browser's way to Identity and back. It travels encrypted in the
// address, so visitors cannot fill this program's memory. It only works in the
// browser that began it, and Identity accepts each code once.
type attempt struct {
	Nonce    string    `json:"n"`
	Verifier string    `json:"v"`
	To       string    `json:"t"` // Where the person wanted to go. Always a path of this app.
	Until    time.Time `json:"u"`
}

// envelope seals attempts with a key that exists only in this program's memory.
type envelope struct{ seal cipher.AEAD }

func newEnvelope() (*envelope, error) {
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	block, err := aes.NewCipher(secret[:])
	if err != nil {
		return nil, err
	}
	// The random nonce is part of the result.
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &envelope{seal}, nil
}

func (e *envelope) close(a attempt, browser string) (string, error) {
	plain, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(e.seal.Seal(nil, nil, plain, []byte(browser))), nil
}

func (e *envelope) open(state, browser string, now time.Time) (a attempt, ok bool) {
	sealed, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil || browser == "" {
		return attempt{}, false
	}
	plain, err := e.seal.Open(nil, nil, sealed, []byte(browser))
	if err != nil || json.Unmarshal(plain, &a) != nil || !now.Before(a.Until) {
		return attempt{}, false
	}
	return a, true
}

// session is one signed-in browser. Tokens stay here and never reach the app or the browser.
type session struct {
	subject       string
	began, active time.Time // Guarded by store.mu.

	mu    sync.Mutex // Guards token, and lets only one request renew it.
	token *oauth2.Token
}

// store keeps sessions in memory. After a restart, Identity is asked again,
// which people do not notice. Only a hash of each cookie is kept.
type store struct {
	mu       sync.Mutex
	now      func() time.Time
	sessions map[[32]byte]*session
}

func newStore(now func() time.Time) *store {
	return &store{now: now, sessions: map[[32]byte]*session{}}
}

func key(cookie string) [32]byte { return sha256.Sum256([]byte(cookie)) }

func (s *session) expired(now time.Time) bool {
	return now.Sub(s.active) >= idleLimit || now.Sub(s.began) >= sessionLimit
}

func (s *store) open(subject string, token *oauth2.Token) (id string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, own := s.now(), 0
	var oldest [32]byte
	for k, v := range s.sessions {
		if v.expired(now) {
			delete(s.sessions, k)
		} else if v.subject == subject {
			if own++; own == 1 || v.active.Before(s.sessions[oldest].active) {
				oldest = k
			}
		}
	}
	if own >= maxPerPerson {
		delete(s.sessions, oldest)
	}
	if len(s.sessions) >= maxSessions {
		return "", false
	}
	id = random()
	s.sessions[key(id)] = &session{subject: subject, token: token, began: now, active: now}
	return id, true
}

// find returns a live session and counts this as activity.
func (s *store) find(cookie string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, now := s.sessions[key(cookie)], s.now()
	if found == nil {
		return nil
	}
	if found.expired(now) {
		delete(s.sessions, key(cookie))
		return nil
	}
	found.active = now
	return found
}

func (s *store) close(cookie string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, key(cookie))
}
