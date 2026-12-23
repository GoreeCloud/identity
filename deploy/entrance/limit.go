// SPDX-License-Identifier: Apache-2.0
package main

import (
	"net/netip"
	"sync"
	"time"
)

// maxVisitors bounds the memory. Beyond it, newcomers share one allowance.
const maxVisitors = 20000

// allowance is a number of tries at once, and how fast they come back.
type allowance struct {
	burst   float64
	refill  time.Duration // For one try.
	mu      sync.Mutex
	visitor map[netip.Prefix]*tries
}

type tries struct {
	left float64
	at   time.Time
}

func newAllowance(burst int, refill time.Duration) *allowance {
	return &allowance{burst: float64(burst), refill: refill, visitor: map[netip.Prefix]*tries{}}
}

// home groups addresses that one connection usually has. An IPv6 home has a
// whole /64, so counting single addresses there would limit nobody.
func home(address netip.Addr) netip.Prefix {
	bits := 32
	if address = address.Unmap(); address.Is6() {
		bits = 64
	}
	prefix, _ := address.WithZone("").Prefix(bits)
	return prefix
}

func (a *allowance) refresh(t *tries, now time.Time) {
	// A clock that moves back adds nothing.
	if passed := now.Sub(t.at); passed > 0 {
		t.left = min(a.burst, t.left+float64(passed)/float64(a.refill))
	}
	t.at = now
}

// spend takes one try, or refuses.
func (a *allowance) spend(from netip.Prefix, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.visitor[from]
	if t == nil {
		if len(a.visitor) >= maxVisitors {
			// A visitor with a full allowance is the same as an unknown one.
			for name, other := range a.visitor {
				if a.refresh(other, now); other.left >= a.burst {
					delete(a.visitor, name)
				}
			}
			if len(a.visitor) >= maxVisitors {
				from = netip.Prefix{}
			}
		}
		if t = a.visitor[from]; t == nil {
			t = &tries{a.burst, now}
			a.visitor[from] = t
		}
	}
	a.refresh(t, now)
	if t.left < 1 {
		return false
	}
	t.left--
	return true
}
