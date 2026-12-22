// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestOneCallerCannotUseUpIdentity(t *testing.T) {
	i := newIssuer(t)
	v := i.connect(t)
	base := time.Now()
	v.now = func() time.Time { return base }
	person, service := i.person(), i.service()
	busy, other := sign(t, person, nil, signingKey), sign(t, service, nil, signingKey)
	live := func(c claims) { i.set(func() { i.live = with(c, claims{"active": true}) }) }
	live(person)
	for n := range MaxRequestBurst {
		if _, err := v.VerifyOnline(t.Context(), busy, scope); err != nil {
			t.Fatal(n, err)
		}
	}
	asked := i.checks.Load()
	_, err := v.VerifyOnline(t.Context(), busy, scope)
	denied(t, err, Unavailable, "busy")
	if i.checks.Load() != asked {
		t.Fatal("a refused request reached Identity")
	}
	if _, err := v.Verify(t.Context(), busy, scope); err != nil {
		t.Fatal("offline checks need no request", err)
	}
	live(service)
	if _, err := v.VerifyOnline(t.Context(), other, scope); err != nil {
		t.Fatal("another caller was refused", err)
	}
	live(person)
	v.now = func() time.Time { return base.Add(time.Second) }
	for n := range MaxRequestRate {
		if _, err := v.VerifyOnline(t.Context(), busy, scope); err != nil {
			t.Fatal("no recovery", n, err)
		}
	}
	_, err = v.VerifyOnline(t.Context(), busy, scope)
	denied(t, err, Unavailable, "busy")
}

func TestExchangeSharesTheLimit(t *testing.T) {
	i := newIssuer(t)
	person := i.person()
	forms := i.swaps(t, swapped(person), nil)
	v := i.connect(t)
	e, err := v.Exchange(scope, ownerScope)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }
	for range MaxRequestBurst {
		if !v.limit.spend(person["sub"].(string), now) {
			t.Fatal("burst too small")
		}
	}
	_, err = e.Token(t.Context(), sign(t, person, nil, signingKey))
	denied(t, err, Unavailable, "busy")
	if len(*forms) != 0 {
		t.Fatal("a refused exchange reached Identity")
	}
}

func TestOpenRequestsAreBoundedAndReleased(t *testing.T) {
	l, now := newLimiter(), time.Now()
	var open []func()
	for n := range MaxOpenRequests {
		done, ok := l.admit(fmt.Sprint("caller-", n), now)
		if !ok {
			t.Fatal(n)
		}
		open = append(open, done)
	}
	if _, ok := l.admit("one-more", now); ok {
		t.Fatal("too many open requests")
	}
	open[0]()
	if _, ok := l.admit("one-more", now); !ok {
		t.Fatal("a finished request kept its place")
	}

	// A failed request gives its place back too.
	i := newIssuer(t)
	v := i.connect(t)
	v.now = func() time.Time { return now } // No refill while this runs.
	i.set(func() {
		i.override["introspect"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	})
	token := sign(t, i.person(), nil, signingKey)
	for range 3 {
		_, err := v.VerifyOnline(t.Context(), token, scope)
		denied(t, err, Unavailable, "introspection")
	}
	if len(v.limit.open) != 0 {
		t.Fatal("places leaked", len(v.limit.open))
	}
	// So does a caller who is over the limit.
	for range MaxRequestBurst {
		v.limit.spend("subject-1", v.now())
	}
	_, err := v.VerifyOnline(t.Context(), token, scope)
	denied(t, err, Unavailable, "busy")
	if len(v.limit.open) != 0 {
		t.Fatal("a refused caller kept a place")
	}
}

func TestIdleCallersAreForgotten(t *testing.T) {
	l, now := newLimiter(), time.Now()
	for n := range forgetIdleBeyond {
		l.spend(fmt.Sprint("caller-", n), now)
	}
	for range MaxRequestBurst {
		l.spend("caller-0", now.Add(time.Minute))
	}
	l.spend("newcomer", now.Add(time.Minute))
	if len(l.callers) != 2 {
		t.Fatal("remembered", len(l.callers))
	}
	if l.spend("caller-0", now.Add(time.Minute)) {
		t.Fatal("forgetting reset a busy caller")
	}
	if !l.spend("newcomer", now) {
		t.Fatal("a clock that moved back refused a caller")
	}
}
