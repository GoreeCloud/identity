// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"time"
)

// Trusted access: people whom somebody chose to reach the own content after a death, a critical
// illness or injury, or when that person is missing.
//
// These are only the rules. No page, app or server uses them yet. Two things always hold:
//
//   - A claim opens nothing. Access begins after a wait in which the owner was warned on every
//     single day, and the owner can refuse until the last moment.
//   - The answer is no unless everything below says yes.
//
// Everybody here is an account's number in Identity, never a name, because a name can be given away.

type reason string

const (
	died    reason = "died"
	ill     reason = "ill"
	hurt    reason = "hurt"
	missing reason = "missing"
)

type right string

const (
	toLook   right = "look" // Look and save copies. Always included.
	toChange right = "change"
	toDelete right = "delete"
	toSend   right = "send"
)

const (
	day           = 24 * time.Hour
	usualWait     = 7
	shortestWait  = 2
	longestWait   = 30
	usualSilence  = 60
	shortestQuiet = 14
	longestQuiet  = 365
	// Then the trusted person has to ask again.
	openFor = 30 * day
	// Whoever was refused can ask again after this, so that nobody is flooded with warnings.
	askAgain = day
	// Opening somebody's content to another person takes a sign-in this recent.
	trustFresh = 5 * time.Minute
	mostTrust  = 10
)

// How a request ended.
const (
	refusedByOwner = "refused"
	takenBack      = "taken-back"
	ended          = "ended"
	timeOver       = "time-over"
	ownerIsHere    = "owner-is-here"
	trustTaken     = "trust-taken"
	accountUnsafe  = "account-unsafe"
)

// trust is what an owner decided about one person.
type trust struct {
	Owner   string   `json:"owner"`
	Person  string   `json:"person"`
	Reasons []reason `json:"reasons"`
	Apps    []string `json:"apps"`
	Rights  []right  `json:"rights,omitempty"` // Beyond looking.
	Wait    int      `json:"wait"`             // Days.
	Silence int      `json:"silence"`          // Days without a sign of the owner, for "missing".
	Second  bool     `json:"second,omitempty"` // Another trusted person has to agree.
	Since   int64    `json:"since"`            // Milliseconds.
	Held    bool     `json:"held,omitempty"`   // The owner's account was in danger. Nothing counts until the owner says so again.
	Gone    bool     `json:"gone,omitempty"`
}

// request is one claim of a trusted person, from asking to the end.
type request struct {
	ID     string `json:"id"`
	Owner  string `json:"owner"`
	Person string `json:"person"`
	Reason reason `json:"reason"` // Health information. Only for the owner and this person.
	Asked  int64  `json:"asked"`
	Warned []int  `json:"warned,omitempty"` // The days of the wait on which a warning was handed over.
	Agreed string `json:"agreed,omitempty"` // Who was the second person.
	Opened int64  `json:"opened,omitempty"`
	Until  int64  `json:"until,omitempty"`
	Ended  int64  `json:"ended,omitempty"`
	How    string `json:"how,omitempty"`
}

var (
	errNotTrusted  = errors.New("nobody allowed that")
	errNotYet      = errors.New("not yet")
	errTrustAgain  = errors.New("sign in again first")
	errTrustWish   = errors.New("that cannot be chosen")
	errOpenRequest = errors.New("a request has to be answered first")
)

// trustStep is for the record of changes. It never holds the reason.
type trustStep struct {
	Owner, Person, Kind string
	At                  int64
}

type trustLine struct {
	Trust   *trust   `json:"trust,omitempty"`
	Request *request `json:"request,omitempty"`
}

type trusting struct {
	mu   sync.Mutex
	file string
	now  func() time.Time
	// note writes a step into the record of changes. A step that cannot be written is not done.
	note func(trustStep) error
	// apps are the apps that understand Trusted access. Never an app that administers something.
	apps     []string
	trusts   map[[2]string]*trust
	requests map[string]*request
}

func openTrusting(file string, apps []string, now func() time.Time, note func(trustStep) error) (*trusting, error) {
	t := &trusting{file: file, now: now, note: note, apps: apps, trusts: map[[2]string]*trust{}, requests: map[string]*request{}}
	text, err := os.OpenFile(file, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	defer text.Close()
	var part []byte
	whole := int64(0)
	for reader := bufio.NewReader(text); ; whole += int64(len(part)) {
		part, err = reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			// Half a line at the end was never confirmed to anybody. It must not run into the next one.
			if len(part) > 0 {
				err = errors.Join(text.Truncate(whole), text.Sync())
				return t, err
			}
			return t, nil
		}
		var one trustLine
		if err != nil || json.Unmarshal(part, &one) != nil {
			return nil, errors.New("the list of trusted people is damaged")
		}
		t.take(one)
	}
}

func (t *trusting) take(one trustLine) {
	if one.Trust != nil {
		t.trusts[[2]string{one.Trust.Owner, one.Trust.Person}] = one.Trust
	}
	if one.Request != nil {
		t.requests[one.Request.ID] = one.Request
	}
}

// keep writes the step down, then the new state, and only then lets it count.
func (t *trusting) keep(kind string, lines ...trustLine) error {
	var text []byte
	for _, one := range lines {
		part, err := json.Marshal(one)
		if err != nil {
			return errRecord
		}
		text = append(append(text, part...), '\n')
	}
	step := trustStep{Kind: kind, At: t.now().UnixMilli()}
	if one := lines[0]; one.Trust != nil {
		step.Owner, step.Person = one.Trust.Owner, one.Trust.Person
	} else {
		step.Owner, step.Person = one.Request.Owner, one.Request.Person
	}
	if kind != "" && t.note(step) != nil {
		return errRecord
	}
	file, err := os.OpenFile(t.file, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err == nil {
		before, _ := file.Seek(0, io.SeekEnd)
		if _, err = file.Write(text); err == nil {
			err = file.Sync()
		}
		if err != nil {
			// What is only half written must not stand in front of the next line.
			err = errors.Join(err, file.Truncate(before))
		}
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		return errRecord
	}
	for _, one := range lines {
		t.take(one)
	}
	return nil
}

func (t *trusting) recent(signedIn time.Time) bool {
	age := t.now().Sub(signedIn)
	return age >= -time.Minute && age <= trustFresh
}

func (t *trusting) trust(owner, person string) *trust {
	if one := t.trusts[[2]string{owner, person}]; one != nil && !one.Gone {
		return one
	}
	return nil
}

// running returns the requests that are waiting or open, of an owner, a person or both.
func (t *trusting) running(owner, person string) (found []*request) {
	for _, one := range t.requests {
		if one.Ended == 0 && (owner == "" || one.Owner == owner) && (person == "" || one.Person == person) {
			found = append(found, one)
		}
	}
	return found
}

func within[T comparable](some, all []T) bool {
	for i, one := range some {
		if !slices.Contains(all, one) || slices.Contains(some[:i], one) {
			return false
		}
	}
	return true
}

// choose turns Trusted access on for one person, or changes it. The owner is whoever signed in, and nobody else.
func (t *trusting) choose(owner string, wanted trust, signedIn time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.recent(signedIn) {
		return errTrustAgain
	}
	wanted.Owner, wanted.Held, wanted.Gone = owner, false, false
	if wanted.Wait == 0 {
		wanted.Wait = usualWait
	}
	if wanted.Silence == 0 {
		wanted.Silence = usualSilence
	}
	if owner == "" || wanted.Person == "" || wanted.Person == owner || len(wanted.Reasons) == 0 || len(wanted.Apps) == 0 ||
		!within(wanted.Reasons, []reason{died, ill, hurt, missing}) || !within(wanted.Rights, []right{toChange, toDelete, toSend}) || !within(wanted.Apps, t.apps) ||
		wanted.Wait < shortestWait || wanted.Wait > longestWait || wanted.Silence < shortestQuiet || wanted.Silence > longestQuiet {
		return errTrustWish
	}
	// Somebody else could be waiting for exactly this change. Whoever is here can answer first.
	if len(t.running(owner, "")) > 0 {
		return errOpenRequest
	}
	others := 0
	for _, one := range t.trusts {
		if one.Owner == owner && !one.Gone && one.Person != wanted.Person {
			others++
		}
	}
	if others >= mostTrust || wanted.Second && others == 0 {
		return errTrustWish
	}
	wanted.Since = t.now().UnixMilli()
	return t.keep("chosen", trustLine{Trust: &wanted})
}

// forget takes the trust away at once. It needs no fresh sign-in, because it only closes something.
// The person is not told, so that nobody can be put under pressure over it.
func (t *trusting) forget(owner, person string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.trust(owner, person)
	if old == nil {
		return errNotTrusted
	}
	next := *old
	next.Gone = true
	lines := []trustLine{{Trust: &next}}
	for _, one := range t.running(owner, "") {
		// Without this person nobody may be left who could agree.
		if one.Person == person || one.Agreed == person && one.Opened == 0 {
			lines = append(lines, t.closed(one, trustTaken))
		}
	}
	return t.keep("forgotten", lines...)
}

func (t *trusting) closed(one *request, how string) trustLine {
	next := *one
	next.Ended, next.How = t.now().UnixMilli(), how
	return trustLine{Request: &next}
}

// ask begins the wait. seen is when the owner last gave a sign of life.
func (t *trusting) ask(id, person, owner string, why reason, signedIn, seen time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.recent(signedIn) {
		return errTrustAgain
	}
	// One answer for everybody who was not chosen, so that nobody learns who chose whom.
	allowed := t.trust(owner, person)
	if allowed == nil || allowed.Held || !slices.Contains(allowed.Reasons, why) {
		return errNotTrusted
	}
	now := t.now()
	if why == missing && now.Sub(seen) < time.Duration(allowed.Silence)*day {
		return errNotYet
	}
	if id == "" || t.requests[id] != nil || len(t.running(owner, person)) > 0 {
		return errOpenRequest
	}
	for _, one := range t.requests {
		if one.Owner == owner && one.Person == person && one.How == refusedByOwner && now.Sub(time.UnixMilli(one.Ended)) < askAgain {
			return errNotYet
		}
	}
	return t.keep("asked", trustLine{Request: &request{ID: id, Owner: owner, Person: person, Reason: why, Asked: now.UnixMilli()}})
}

// warned notes that a warning was really handed over to one of the owner's own ways, such as Notify or mail.
// A day without one does not count. So the wait grows while the server is off or nothing can be sent,
// and a wrong clock or an old backup cannot skip it.
func (t *trusting) warned(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	one := t.requests[id]
	if one == nil || one.Ended != 0 || one.Opened != 0 {
		return errNotTrusted
	}
	since := t.now().Sub(time.UnixMilli(one.Asked))
	if since < 0 {
		return errNotYet
	}
	today := int(since / day)
	if slices.Contains(one.Warned, today) {
		return nil
	}
	next := *one
	next.Warned = append(slices.Clone(one.Warned), today)
	return t.keep("", trustLine{Request: &next})
}

// agree is the second person's yes.
func (t *trusting) agree(id, person string, signedIn time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.recent(signedIn) {
		return errTrustAgain
	}
	one := t.requests[id]
	if one == nil || one.Ended != 0 || one.Opened != 0 || one.Person == person || one.Agreed != "" {
		return errNotTrusted
	}
	if other := t.trust(one.Owner, person); other == nil || other.Held {
		return errNotTrusted
	}
	next := *one
	next.Agreed = person
	return t.keep("agreed", trustLine{Request: &next})
}

// refuse is the owner's no, before or after the access began. Any sign-in of the owner is enough, because it only closes something.
func (t *trusting) refuse(id, owner string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	one := t.requests[id]
	if one == nil || one.Owner != owner || one.Ended != 0 {
		return errNotTrusted
	}
	if one.Opened != 0 {
		return t.keep("ended", t.closed(one, ended))
	}
	return t.keep("refused", t.closed(one, refusedByOwner))
}

// allow is the owner's yes before the wait is over.
func (t *trusting) allow(id, owner string, signedIn time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.recent(signedIn) {
		return errTrustAgain
	}
	one := t.requests[id]
	if one == nil || one.Owner != owner || one.Ended != 0 || one.Opened != 0 {
		return errNotTrusted
	}
	if allowed := t.trust(owner, one.Person); allowed == nil || allowed.Held {
		return errNotTrusted
	}
	return t.open(one, "allowed")
}

func (t *trusting) open(one *request, kind string) error {
	next := *one
	next.Opened = t.now().UnixMilli()
	next.Until = t.now().Add(openFor).UnixMilli()
	return t.keep(kind, trustLine{Request: &next})
}

// takeBack is the trusted person's own end of it.
func (t *trusting) takeBack(id, person string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	one := t.requests[id]
	if one == nil || one.Person != person || one.Ended != 0 {
		return errNotTrusted
	}
	return t.keep("taken-back", t.closed(one, takenBack))
}

// here tells that an owner signed in with the own passkey. Nobody who does that is dead or missing.
// Somebody who is ill or hurt may still do it, and decides about the request.
func (t *trusting) here(owner string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var wrong error
	for _, one := range t.running(owner, "") {
		if one.Opened == 0 && (one.Reason == died || one.Reason == missing) {
			wrong = errors.Join(wrong, t.keep("owner-is-here", t.closed(one, ownerIsHere)))
		}
	}
	return wrong
}

// unsafe is for an account that was protected, started over, switched off or deleted. Whoever had it may have chosen
// or asked. So everything that runs ends, and what this owner decided counts only after the owner has said it again.
func (t *trusting) unsafe(account string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var wrong error
	for _, one := range t.running("", "") {
		if one.Owner == account || one.Person == account || one.Agreed == account && one.Opened == 0 {
			wrong = errors.Join(wrong, t.keep("account-unsafe", t.closed(one, accountUnsafe)))
		}
	}
	for _, one := range t.trusts {
		if one.Owner == account && !one.Gone && !one.Held {
			next := *one
			next.Held = true
			wrong = errors.Join(wrong, t.keep("held", trustLine{Trust: &next}))
		}
	}
	return wrong
}

// restored is for a server that came back from a backup. The owner may have refused or ended something since then.
func (t *trusting) restored() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var wrong error
	for _, one := range t.running("", "") {
		if one.Opened != 0 {
			wrong = errors.Join(wrong, t.keep("ended", t.closed(one, ended)))
			continue
		}
		next := *one
		next.Asked, next.Warned = t.now().UnixMilli(), nil
		wrong = errors.Join(wrong, t.keep("wait-begins-again", trustLine{Request: &next}))
	}
	return wrong
}

// ready says whether the wait of a request is over.
func (t *trusting) ready(one *request) bool {
	allowed := t.trust(one.Owner, one.Person)
	if allowed == nil || allowed.Held || !slices.Contains(allowed.Reasons, one.Reason) || allowed.Second && one.Agreed == "" {
		return false
	}
	return len(one.Warned) >= allowed.Wait && t.now().Sub(time.UnixMilli(one.Asked)) >= time.Duration(allowed.Wait)*day
}

// sweep opens what has waited long enough and ends what is over. It runs every minute.
func (t *trusting) sweep() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var wrong error
	for _, one := range t.running("", "") {
		switch {
		case one.Opened != 0 && one.Until <= t.now().UnixMilli():
			wrong = errors.Join(wrong, t.keep("time-over", t.closed(one, timeOver)))
		case one.Opened == 0 && t.ready(one):
			wrong = errors.Join(wrong, t.open(one, "opened"))
		}
	}
	return wrong
}

// may is the only question that an app asks. It does not depend on sweep for an end.
func (t *trusting) may(person, owner, app string, what right) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	allowed := t.trust(owner, person)
	if allowed == nil || allowed.Held || !slices.Contains(allowed.Apps, app) || !slices.Contains(t.apps, app) || what != toLook && !slices.Contains(allowed.Rights, what) {
		return false
	}
	now := t.now().UnixMilli()
	return slices.ContainsFunc(t.running(owner, person), func(one *request) bool { return one.Opened != 0 && one.Opened <= now && now < one.Until })
}

// seenBy returns copies of the requests that an account may see. Only these hold the reason.
// Somebody who administers the server gets nothing here, except for the own account.
func (t *trusting) seenBy(account string) (found []request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, one := range t.requests {
		if one.Owner == account || one.Person == account {
			found = append(found, *one)
		}
	}
	slices.SortFunc(found, func(x, y request) int { return int(min(1, max(-1, y.Asked-x.Asked))) })
	return found
}
