package status

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The bytes that the gateway gets: they are the contract, version 2.
func TestTheMessageOfACorrection(t *testing.T) {
	now := store.Change{State: not, Number: 42, Hash: hash("b1"), Found: hash("b9")}
	about := `"txHash":"` + strings.Repeat("aa", 32) + `","legIndex":1,"legCount":2,"chainId":84532,"kernel":"0x` + strings.Repeat("5a", 20) + `","kind":"EXECUTE","payloadHash":"0xab` + strings.Repeat("0", 62) + `","notAfter":1797811199,`
	h := func(b string) string { return strings.Repeat(b, 32) }
	first := `{` + about + `"phase":"corrected","outcome":"not_executed","reason":"window_passed","blockNumber":43,"blockHash":"0x` + h("b2") + `","evidenceSha256":"` + h("e2") + `",`
	rest := `"version":2,"correction":1,"was":{"outcome":"executed","blockNumber":42,"blockHash":"0x` + h("b1") + `","executeTx":"0x` + h("c1") + `","evidenceSha256":"` + h("e1") +
		`"},"replacedBlock":{"number":42,"hash":"0x` + h("b1") + `","foundHash":"0x` + h("b9") + `"}}`
	for entry, want := range map[string]string{"": first + rest, hash("f1"): first + `"entryTx":"` + h("f1") + `",` + rest} {
		if got := Correction(leg("aa"), legs, ran, now, 1, entry); len(got) != 1 || string(got[0]) != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	far := append(legs[:1:1], legs[1])
	far[1].NotAfter = MaxNumber + 1
	if Correction(leg("aa"), far, ran, now, 1, "") != nil {
		t.Error("a number that the gateway cannot read")
	}
}

// What the gateway refuses for good stays in the store, and a person is called. It keeps nothing back, least of all the correction that the gateway needs to hear: also
// after a start, and when an older version of this program has stopped the leg there. What got no answer still keeps back what comes after it.
func TestWhatIsRefusedKeepsNothingBack(t *testing.T) {
	is := not
	is.Phase, is.File = store.Verified, hash("f0")
	for name, x := range map[string]struct {
		codes       map[string]int
		stopped     bool // the message was refused before this program started
		want, later string
		refused     string
	}{
		"a refused outcome":                          {map[string]int{"aa observed": 409, "aa evidence_built": 409}, false, "aa seen,aa observed,aa evidence_built,aa corrected,aa corrected", "", "observed evidence_built"},
		"a leg that was stopped by an older version": {map[string]int{"aa evidence_built": 409}, true, "aa evidence_built,aa corrected,aa corrected", "", "observed evidence_built"},
		"one that is refused, and the next is taken": {map[string]int{"aa observed": 409}, false, "aa seen,aa observed,aa evidence_built,aa corrected,aa corrected", "", "observed"},
		"a refused correction":                       {map[string]int{"aa corrected": 409}, false, "aa seen,aa observed,aa evidence_built,aa corrected,aa corrected", "", "corrected corrected"},
		"one that is not understood":                 {map[string]int{"aa observed": 400}, false, "aa seen,aa observed,aa corrected,aa corrected", "aa observed,aa evidence_built", ""},
		"one without an answer":                      {map[string]int{"aa observed": 503}, false, "aa seen,aa observed", "aa observed,aa evidence_built,aa corrected,aa corrected", ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := &gateway{codes: x.codes, seen: map[string]bool{}}
			srv := httptest.NewServer(g)
			defer srv.Close()
			s, now, heard := store.NewMemory(), time.Now(), []string{}
			l := leg("aa")
			put(t, s, l, ran)
			if err := s.PutFile(ctx, is.File, []byte("x")); err != nil {
				t.Fatal(err)
			}
			for n := 1; n <= 2; n++ {
				if err := s.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is},
					Correction(l, legs, ran, store.Change{State: is, Number: 42, Hash: hash("b1"), Found: hash("b9")}, n, "")...); err != nil {
					t.Fatal(err)
				}
			}
			if all, _ := s.Pushes(ctx, l.Key); x.stopped {
				if err := errors.Join(s.EndPush(ctx, all[0].ID, store.Taken), s.EndPush(ctx, all[1].ID, store.Refused)); err != nil {
					t.Fatal(err)
				}
			}
			sender, err := NewSender(srv.URL, "k", s, func(f string, a ...any) { heard = append(heard, fmt.Sprintf(f, a...)) })
			if err != nil {
				t.Fatal(err)
			}
			sender.now = func() time.Time { return now }
			for i, want := range []string{x.want, "", x.later} {
				if g.got = nil; i == 2 {
					g.codes, now = nil, now.Add(firstWait)
				}
				if err := sender.Pass(ctx); err != nil || strings.Join(g.got, ",") != want {
					t.Fatalf("pass %d: %q %v, want %q", i, g.got, err, want)
				}
			}
			var refused []string
			all, _ := s.Pushes(ctx, l.Key)
			for _, p := range all {
				if p.End == store.Refused {
					refused = append(refused, word(p.Body))
				} else if p.End != store.Taken {
					t.Errorf("%s waits", p.Body)
				}
			}
			calls := 0
			for _, h := range heard {
				if strings.HasPrefix(h, "ALARM") && strings.Contains(h, ": "+otherFacts+": ") && strings.Contains(h, "refused message") {
					calls++
				}
			}
			list, _ := s.Alarms(ctx)
			open := 0
			for _, a := range list {
				if a.Kind == otherFacts {
					open++
				}
			}
			sent := len(refused)
			if x.stopped {
				sent--
			}
			if strings.Join(refused, " ") != x.refused || calls != sent || (open > 0) != (sent > 0) {
				t.Fatalf("refused: %q, %d of them are named to a person, %d alarms are open: %q", refused, calls, open, heard)
			}
		})
	}
}

// A message waits for its next time, and only then the correction comes. When the gateway has refused the message the correction goes at once; when nobody answered it waits.
func TestACorrectionWaitsForAnAnswerOnly(t *testing.T) {
	is := not
	is.Phase, is.File = store.Verified, hash("f0")
	for code, want := range map[int]string{400: "aa corrected", 503: ""} {
		g := &gateway{codes: map[string]int{"aa observed": code}, seen: map[string]bool{}}
		srv := httptest.NewServer(g)
		defer srv.Close()
		s, now, l := store.NewMemory(), time.Now(), leg("aa")
		put(t, s, l, ran)
		sender, err := NewSender(srv.URL, "k", s, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		sender.now = func() time.Time { return now }
		if err := sender.Pass(ctx); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(s.PutFile(ctx, is.File, []byte("x")), s.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is},
			Correction(l, legs, ran, store.Change{State: is, Number: 42, Hash: hash("b1"), Found: hash("b9")}, 1, "")...)); err != nil {
			t.Fatal(err)
		}
		g.got = nil
		if err := sender.Pass(ctx); err != nil || strings.Join(g.got, ",") != want {
			t.Errorf("after %d: %q %v, want %q", code, g.got, err, want)
		}
	}
}

// A payment may have legs to two kernels of one chain. Each has troubles of its own, and what an older version noted for both ends when the message is taken.
func TestTwoKernelsOfOneChain(t *testing.T) {
	a, b := leg("aa"), leg("aa")
	b.Kernel = "0x" + strings.Repeat("5b", 20)
	if Subject(a.Key) == Subject(b.Key) {
		t.Fatal(Subject(a.Key))
	}
	g := &gateway{seen: map[string]bool{}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	s := store.NewMemory()
	put(t, s, a, ran)
	old := fmt.Sprintf("the status of leg %s on chain %d", a.TxHash, a.ChainID)
	for _, x := range [][2]string{{old, "no_answer"}, {old, otherFacts}, {Subject(a.Key), "no_answer"}, {Subject(b.Key), "no_answer"}} {
		if _, err := s.Trouble(ctx, x[0], x[1], time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}
	sender, err := NewSender(srv.URL, "k", s, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	var left []string
	list, _ := s.Troubles(ctx)
	for _, x := range list {
		left = append(left, x.Subject+" "+x.Kind)
	}
	slices.Sort(left)
	if want := []string{Subject(b.Key) + " no_answer", old + " " + otherFacts}; !slices.Equal(left, slices.Sorted(slices.Values(want))) {
		t.Fatalf("%q", left)
	}
}

// Whether the gateway shows another outcome than the first one with evidence is read from the messages, and the numbers of later corrections follow the one that says so.
func TestTheGatewayHasAnotherOutcome(t *testing.T) {
	push := func(phase, end string) store.Push {
		return store.Push{Body: []byte(`{"phase":"` + phase + `"}`), End: end}
	}
	seen, observed := push("seen", store.Taken), push("observed", store.Refused)
	upheld := store.Push{Body: Upheld(leg("aa"), legs, not, "")[0]}
	corrected := store.Push{Body: Correction(leg("aa"), legs, ran, store.Change{State: not, Number: 42, Hash: hash("b1"), Found: hash("b9")}, 1, "")[0]}
	for i, x := range []struct {
		said   []store.Push
		denied bool
		shift  int
	}{
		{nil, false, 0}, {[]store.Push{seen, push("observed", store.Taken)}, false, 0}, {[]store.Push{seen, push("observed", "")}, false, 0}, {[]store.Push{seen, observed}, true, 0},
		{[]store.Push{push("held", store.Refused)}, false, 0}, {[]store.Push{seen, observed, corrected}, false, 0}, {[]store.Push{seen, observed, upheld}, false, 1},
		{[]store.Push{seen, observed, upheld, corrected}, false, 1},
	} {
		if Denied(x.said) != x.denied || Shift(x.said) != x.shift {
			t.Errorf("%d: %v %d", i, Denied(x.said), Shift(x.said))
		}
	}
	if !strings.Contains(string(upheld.Body), `"correction":1,"was":{"outcome":"not_executed"`) || !strings.Contains(string(upheld.Body), `"hash":"`+not.BlockHash+`","foundHash":"`+not.BlockHash+`"`) {
		t.Errorf("%s", upheld.Body)
	}
}

// A gateway that knows version 1 only answers 400. The correction stays and is sent again, everything else goes on, and nobody is called for a day.
func TestAGatewayWithoutCorrections(t *testing.T) {
	g := &gateway{codes: map[string]int{"aa corrected": 400}, seen: map[string]bool{}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	s, now, alarms := store.NewMemory(), time.Now(), 0
	x, err := NewSender(srv.URL, "k", s, func(f string, a ...any) {
		if strings.HasPrefix(f, "ALARM") {
			alarms++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	x.now = func() time.Time { return now }
	pass := func(want string) {
		t.Helper()
		g.got = nil
		if err := x.Pass(ctx); err != nil || strings.Join(g.got, ",") != want {
			t.Fatalf("%q %v, want %q", g.got, err, want)
		}
	}
	l := leg("aa")
	verified := ran
	verified.Phase = store.Verified
	put(t, s, l, ran, verified)
	is := not
	is.Phase, is.File = store.Verified, hash("f0")
	if err := s.PutFile(ctx, is.File, []byte("x")); err != nil {
		t.Fatal(err)
	}
	correct := func(n int) {
		news := Correction(l, legs, ran, store.Change{State: is, Number: 42, Hash: hash("b1"), Found: hash("b9")}, n, "")
		if err := s.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is}, news...); err != nil {
			t.Fatal(err)
		}
	}
	correct(1)
	correct(2) // it waits behind the first
	pass("aa seen,aa observed,aa evidence_built,aa verified,aa corrected")
	// what the leg itself has to say does not wait, and knows nothing of the correction
	written := verified
	written.Phase, written.EntryTx, written.EntryHash = store.Written, hash("d1"), hash("d2")
	put2 := func(x store.State) {
		before, _ := s.Pushes(ctx, l.Key)
		news, err := News(l, legs, x, before)
		if err != nil || len(news) != 1 {
			t.Fatalf("%q %v", news, err)
		}
		if err := s.SetState(ctx, l.Key, x, news...); err != nil {
			t.Fatal(err)
		}
	}
	put2(written)
	pass("aa written")
	for range 23 * 60 {
		now = now.Add(time.Minute)
		_ = x.Pass(ctx)
	}
	if alarms != 0 {
		t.Fatal("a person is called on the first day")
	}
	for range 3 * 60 {
		now = now.Add(time.Minute)
		_ = x.Pass(ctx)
	}
	if list, _ := s.Alarms(ctx); alarms != 1 || len(list) != 1 || list[0].Kind != "correction_untold" {
		t.Fatal(alarms, list)
	}
	g.codes, now = nil, now.Add(longest)
	pass("aa corrected,aa corrected")
	if list, _ := s.Alarms(ctx); len(list) != 0 {
		t.Fatal(list)
	}
}
