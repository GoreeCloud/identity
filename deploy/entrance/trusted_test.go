// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Made-up accounts: Robin owns, Sam and Jo are trusted, Kim is nobody.
const theOwner, theTrusted, theSecond, theStranger = "robin-1", "sam-2", "jo-3", "kim-4"

type trustTest struct {
	*testing.T
	*trusting
	at     time.Time
	steps  []trustStep
	broken bool
	asked  int
}

func newTrustTest(t *testing.T) *trustTest {
	test := &trustTest{T: t, at: time.Date(2027, 1, 5, 9, 12, 0, 0, time.UTC)}
	test.reopen(filepath.Join(t.TempDir(), "trusted.jsonl"))
	return test
}

func (t *trustTest) reopen(file string) {
	t.Helper()
	found, err := openTrusting(file, []string{"drive", "dav"}, func() time.Time { return t.at }, func(step trustStep) error {
		if t.broken {
			return errors.New("the disk is full")
		}
		t.steps = append(t.steps, step)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.trusting = found
}

func (t *trustTest) want(err, want error) {
	t.Helper()
	if !errors.Is(err, want) || want == nil && err != nil {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func usual(person string) trust {
	return trust{Person: person, Reasons: []reason{died, ill, hurt, missing}, Apps: []string{"drive"}}
}

func (t *trustTest) chosen(people ...string) {
	t.Helper()
	for _, one := range people {
		t.want(t.choose(theOwner, usual(one), t.at), nil)
	}
}

// claim asks as Sam, for an owner who was last seen yesterday.
func (t *trustTest) claim(why reason) string {
	t.Helper()
	t.asked++
	id := fmt.Sprintf("request-%d", t.asked)
	t.want(t.ask(id, theTrusted, theOwner, why, t.at, t.at.Add(-day)), nil)
	return id
}

// live lets days pass. On each, the warning goes out first and the sweep runs.
func (t *trustTest) live(id string, days int) {
	t.Helper()
	for range days {
		t.want(t.warned(id), nil)
		t.at = t.at.Add(day)
		t.want(t.sweep(), nil)
	}
}

func (t *trustTest) closedFor(person string) {
	t.Helper()
	for _, app := range []string{"drive", "dav", "identity-admin", ""} {
		for _, what := range []right{toLook, toChange, toDelete, toSend, ""} {
			if t.may(person, theOwner, app, what) {
				t.Fatalf("%s may %q in %q", person, what, app)
			}
		}
	}
}

func TestTrustOpensOnlyAfterTheWholeWait(t *testing.T) {
	test := newTrustTest(t)
	test.closedFor(theTrusted)
	test.chosen(theTrusted)
	test.closedFor(theTrusted)
	id := test.claim(hurt)
	for range usualWait {
		// The last day has to pass as well, not only to be warned about.
		test.want(test.warned(id), nil)
		test.want(test.sweep(), nil)
		test.closedFor(theTrusted)
		test.live(id, 1)
	}
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("closed after the wait")
	}
	// Nothing beyond what was allowed, and for nobody else.
	if test.may(theTrusted, theOwner, "drive", toChange) || test.may(theTrusted, theOwner, "drive", toDelete) || test.may(theTrusted, theOwner, "drive", toSend) || test.may(theTrusted, theOwner, "dav", toLook) ||
		test.may(theTrusted, theOwner, "identity-admin", toLook) || test.may(theOwner, theTrusted, "drive", toLook) {
		t.Fatal("more than was allowed")
	}
	test.closedFor(theStranger)
	test.closedFor(theSecond)
	// It ends at that second, even if nothing sweeps.
	test.at = test.at.Add(openFor - time.Millisecond)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("ended too early")
	}
	test.at = test.at.Add(time.Millisecond)
	test.closedFor(theTrusted)
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
	// The trusted person asks again and waits again.
	id = test.claim(hurt)
	test.live(id, usualWait-1)
	test.closedFor(theTrusted)
}

func TestTrustIsOffAndOnlyTheOwnerTurnsItOn(t *testing.T) {
	test := newTrustTest(t)
	for _, why := range []reason{died, ill, hurt, missing, "", "holiday"} {
		test.want(test.ask("x", theTrusted, theOwner, why, test.at, time.Time{}), errNotTrusted)
	}
	// The owner in the wish is not believed. Kim can only ever open Kim's own account.
	wish := usual(theStranger)
	wish.Owner = theOwner
	test.want(test.choose(theStranger, wish, test.at), errTrustWish) // Kim for Kim.
	wish.Person = theTrusted
	test.want(test.choose(theStranger, wish, test.at), nil)
	test.want(test.ask("x", theTrusted, theOwner, died, test.at, time.Time{}), errNotTrusted)
	// It takes a sign-in a moment ago, not one from before and not one from the future.
	for _, signedIn := range []time.Time{{}, test.at.Add(-trustFresh - time.Second), test.at.Add(time.Hour)} {
		test.want(test.choose(theOwner, usual(theTrusted), signedIn), errTrustAgain)
	}
	test.closedFor(theTrusted)
}

func TestTrustRefusesWhatCannotBeChosen(t *testing.T) {
	test := newTrustTest(t)
	for name, spoil := range map[string]func(*trust){
		"nobody":           func(one *trust) { one.Person = "" },
		"oneself":          func(one *trust) { one.Person = theOwner },
		"no reason":        func(one *trust) { one.Reasons = nil },
		"a made-up reason": func(one *trust) { one.Reasons = []reason{"holiday"} },
		"no app":           func(one *trust) { one.Apps = nil },
		"administration":   func(one *trust) { one.Apps = []string{"drive", "identity-admin"} },
		"an app twice":     func(one *trust) { one.Apps = []string{"drive", "drive"} },
		"a made-up right":  func(one *trust) { one.Rights = []right{"change-sign-in"} },
		"no wait":          func(one *trust) { one.Wait = -1 },
		"a short wait":     func(one *trust) { one.Wait = shortestWait - 1 },
		"a long wait":      func(one *trust) { one.Wait = longestWait + 1 },
		"a short silence":  func(one *trust) { one.Silence = shortestQuiet - 1 },
		"a long silence":   func(one *trust) { one.Silence = longestQuiet + 1 },
		"no second person": func(one *trust) { one.Second = true },
	} {
		wish := usual(theTrusted)
		spoil(&wish)
		if err := test.choose(theOwner, wish, test.at); !errors.Is(err, errTrustWish) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for i := range mostTrust {
		test.chosen(fmt.Sprintf("person-%d", i))
	}
	test.want(test.choose(theOwner, usual(theTrusted), test.at), errTrustWish)
}

func TestTrustAnswersOfTheOwner(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted, theSecond)
	id := test.claim(ill)
	test.live(id, usualWait-1)
	// Nobody else answers for Robin.
	for _, other := range []string{theTrusted, theSecond, theStranger, ""} {
		test.want(test.refuse(id, other), errNotTrusted)
		test.want(test.allow(id, other, test.at), errNotTrusted)
	}
	// Not even somebody who chose the same person for another account.
	test.want(test.choose(theStranger, usual(theTrusted), test.at), nil)
	test.want(test.allow(id, theStranger, test.at), errNotTrusted)
	test.closedFor(theTrusted)
	test.want(test.refuse(id, theOwner), nil)
	test.live2(id)
	test.closedFor(theTrusted)
	test.want(test.allow(id, theOwner, test.at), errNotTrusted)
	// No flood of warnings.
	test.want(test.ask("soon", theTrusted, theOwner, ill, test.at.Add(0), test.at), nil)
	test.want(test.ask("twice", theTrusted, theOwner, hurt, test.at, test.at), errOpenRequest)
	test.want(test.refuse("soon", theOwner), nil)
	test.want(test.ask("sooner", theTrusted, theOwner, ill, test.at, test.at), errNotYet)
	test.at = test.at.Add(askAgain)
	// The owner can say yes at once, with a fresh sign-in.
	id = test.claim(ill)
	test.want(test.allow(id, theOwner, test.at.Add(-time.Hour)), errTrustAgain)
	test.closedFor(theTrusted)
	test.want(test.allow(id, theOwner, test.at), nil)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("the owner's yes opened nothing")
	}
	// And end it in one step.
	test.want(test.refuse(id, theStranger), errNotTrusted)
	test.want(test.refuse(id, theOwner), nil)
	test.closedFor(theTrusted)
}

// live2 tries to go on with a request that has ended.
func (t *trustTest) live2(id string) {
	t.Helper()
	for range longestWait {
		t.want(t.warned(id), errNotTrusted)
		t.at = t.at.Add(day)
		t.want(t.sweep(), nil)
	}
}

func TestTrustCountsOnlyDaysWithAWarning(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted)
	id := test.claim(died)
	// Nothing could be sent for a year.
	test.at = test.at.Add(365 * day)
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
	// Many warnings on one day are one day.
	for range 50 {
		test.want(test.warned(id), nil)
	}
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
	// A clock that jumps ahead gives one day, not a month. One that goes back gives none.
	test.at = test.at.Add(30 * day)
	test.want(test.warned(id), nil)
	test.at = test.at.Add(-500 * day)
	test.want(test.warned(id), errNotYet)
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
}

func TestTrustMissing(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted)
	test.want(test.ask("a", theTrusted, theOwner, missing, test.at, test.at.Add(-usualSilence*day+time.Second)), errNotYet)
	test.want(test.ask("a", theTrusted, theOwner, missing, test.at, test.at.Add(-usualSilence*day)), nil)
	// There is still the wait.
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
	test.live("a", usualWait-1)
	test.want(test.here(theOwner), nil)
	test.live2("a")
	test.closedFor(theTrusted)
	// Somebody who signs in has not died either, but can be ill.
	for _, why := range []reason{died, ill} {
		test.at = test.at.Add(day)
		id := test.claim(why)
		test.want(test.here(theStranger), nil)
		test.want(test.here(theOwner), nil)
		if got := test.warned(id); (why == died) != errors.Is(got, errNotTrusted) {
			t.Fatalf("%s: %v", why, got)
		}
	}
}

func TestTrustSecondPerson(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theSecond)
	wish := usual(theTrusted)
	wish.Second = true
	test.want(test.choose(theOwner, wish, test.at), nil)
	id := test.claim(hurt)
	test.live(id, usualWait+2)
	test.closedFor(theTrusted)
	for _, other := range []string{theTrusted, theOwner, theStranger, ""} {
		test.want(test.agree(id, other, test.at), errNotTrusted)
	}
	test.want(test.agree(id, theSecond, test.at.Add(-time.Hour)), errTrustAgain)
	test.want(test.agree(id, theSecond, test.at), nil)
	test.want(test.sweep(), nil)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("closed although both agreed")
	}
	test.closedFor(theSecond) // Agreeing gives nothing to the one who agrees.
}

func TestTrustEndsWithTheTrust(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted, theSecond)
	id := test.claim(hurt)
	test.want(test.choose(theOwner, usual(theTrusted), test.at), errOpenRequest)
	test.live(id, usualWait)
	test.want(test.forget(theStranger, theTrusted), errNotTrusted)
	test.want(test.forget(theOwner, theTrusted), nil)
	test.closedFor(theTrusted)
	test.want(test.ask("again", theTrusted, theOwner, hurt, test.at, test.at), errNotTrusted)
	test.want(test.forget(theOwner, theTrusted), errNotTrusted)
	// Chosen again: the old request does not come back.
	test.chosen(theTrusted)
	test.want(test.sweep(), nil)
	test.closedFor(theTrusted)
	// The trusted person ends it as well, and nobody else does it for them.
	id = test.claim(hurt)
	test.live(id, usualWait)
	test.want(test.takeBack(id, theSecond), errNotTrusted)
	test.want(test.takeBack(id, theTrusted), nil)
	test.closedFor(theTrusted)
}

func TestTrustAfterAnAccountWasInDanger(t *testing.T) {
	for _, account := range []string{theOwner, theTrusted} {
		test := newTrustTest(t)
		test.chosen(theTrusted)
		id := test.claim(hurt)
		test.live(id, usualWait)
		test.want(test.unsafe(account), nil)
		test.closedFor(theTrusted)
		got := test.ask("next", theTrusted, theOwner, hurt, test.at, test.at)
		if account == theOwner {
			// A thief may have chosen Sam. Robin has to say it again.
			test.want(got, errNotTrusted)
			test.chosen(theTrusted)
			test.want(test.ask("next", theTrusted, theOwner, hurt, test.at, test.at), nil)
		} else {
			test.want(got, nil)
		}
		test.closedFor(theTrusted)
	}
}

func TestTrustAfterARestore(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted, theSecond)
	id := test.claim(hurt)
	test.live(id, usualWait-1)
	test.want(test.ask("jo", theSecond, theOwner, ill, test.at, test.at), nil)
	test.want(test.allow("jo", theOwner, test.at), nil)
	test.want(test.restored(), nil)
	test.closedFor(theSecond)
	test.live(id, usualWait-1)
	test.closedFor(theTrusted)
	test.live(id, 1)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("closed after a whole new wait")
	}
}

func TestTrustIsNotDoneWithoutTheRecord(t *testing.T) {
	test := newTrustTest(t)
	test.broken = true
	test.want(test.choose(theOwner, usual(theTrusted), test.at), errRecord)
	test.broken = false
	test.want(test.ask("x", theTrusted, theOwner, hurt, test.at, test.at), errNotTrusted)
	test.chosen(theTrusted)
	id := test.claim(hurt)
	test.live(id, usualWait-1)
	test.want(test.warned(id), nil)
	test.at = test.at.Add(day)
	test.broken = true
	test.want(test.sweep(), errRecord)
	test.closedFor(theTrusted)
	test.broken = false
	test.want(test.sweep(), nil)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("closed after the record could be written again")
	}
}

func TestTrustKeepsTheReasonPrivate(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0))
	test := newTrustTest(t)
	test.chosen(theTrusted, theSecond)
	id := test.claim(ill)
	test.live(id, usualWait)
	for _, step := range test.steps {
		if text := fmt.Sprint(step); strings.Contains(text, string(ill)) {
			t.Fatalf("the record of changes names the reason: %s", text)
		}
	}
	if len(test.seenBy(theOwner)) != 1 || len(test.seenBy(theTrusted)) != 1 || len(test.seenBy(theSecond)) != 0 || len(test.seenBy(theStranger)) != 0 {
		t.Fatal("somebody else sees the request")
	}
	if info, err := os.Stat(test.file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("others on the server can read the file", err)
	}
}

func TestTrustSurvivesARestart(t *testing.T) {
	test := newTrustTest(t)
	test.chosen(theTrusted)
	id := test.claim(hurt)
	for range usualWait {
		test.reopen(test.file)
		test.closedFor(theTrusted)
		test.live(id, 1)
	}
	test.reopen(test.file)
	if !test.may(theTrusted, theOwner, "drive", toLook) {
		t.Fatal("the restart lost the access")
	}
	test.want(test.refuse(id, theOwner), nil)
	// The machine stopped while the next line was written.
	file, err := os.OpenFile(test.file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteString(`{"request":{"id":"` + id + `","owner":"robin-1","person":"sam-2","opened":1`)
	file.Close()
	test.reopen(test.file)
	test.closedFor(theTrusted)
	test.want(test.forget(theOwner, theTrusted), nil)
	test.reopen(test.file)
	test.want(test.forget(theOwner, theTrusted), errNotTrusted)
	// Damage in the middle is never read as a yes, nor as an empty list.
	os.WriteFile(test.file, []byte("{broken}\n"), 0o600)
	if _, err := openTrusting(test.file, nil, time.Now, nil); err == nil {
		t.Fatal("a damaged list was accepted")
	}
}
