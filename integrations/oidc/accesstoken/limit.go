// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"sync"
	"time"
)

// Limits on requests to Identity about callers' tokens. One protected read can
// need three: two online checks and an exchange.
const (
	MaxRequestBurst  = 60 // For one caller at once.
	MaxRequestRate   = 20 // For one caller each second after that.
	MaxOpenRequests  = 32 // For this service at the same time.
	forgetIdleBeyond = 1024
)

// limiter keeps one caller from using up Identity for everyone. Only a caller
// with a properly signed token is counted, so nobody can invent callers here.
type limiter struct {
	open    chan struct{}
	mu      sync.Mutex
	callers map[string]*allowance
}

type allowance struct {
	left float64
	at   time.Time
}

func newLimiter() *limiter {
	return &limiter{open: make(chan struct{}, MaxOpenRequests), callers: map[string]*allowance{}}
}

func (a *allowance) refill(now time.Time) {
	// A clock that moves back adds nothing.
	if passed := now.Sub(a.at).Seconds(); passed > 0 {
		a.left = min(MaxRequestBurst, a.left+passed*MaxRequestRate)
	}
	a.at = now
}

// admit reserves one request for subject, or refuses it without waiting. Call
// the returned function when the request is done.
func (l *limiter) admit(subject string, now time.Time) (func(), bool) {
	select {
	case l.open <- struct{}{}:
	default:
		return nil, false
	}
	done := func() { <-l.open }
	if !l.spend(subject, now) {
		done()
		return nil, false
	}
	return done, true
}

func (l *limiter) spend(subject string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.callers[subject]
	if a == nil {
		if len(l.callers) >= forgetIdleBeyond {
			// A caller with a full allowance is the same as an unknown one.
			for name, other := range l.callers {
				if other.refill(now); other.left >= MaxRequestBurst {
					delete(l.callers, name)
				}
			}
		}
		a = &allowance{MaxRequestBurst, now}
		l.callers[subject] = a
	}
	a.refill(now)
	if a.left < 1 {
		return false
	}
	a.left--
	return true
}
