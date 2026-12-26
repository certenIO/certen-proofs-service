package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func TestApproversInMemory(t *testing.T) {
	m, at := store.NewMemory(), time.Now()
	m.Now = func() time.Time { return at }
	said(t, m)
	unanswered(t, m, func(d time.Duration) { at = at.Add(d) })
}

// unanswered: what is to be asked again is found in the store alone. past lets the time go by.
func unanswered(t *testing.T, s store.Store, past func(time.Duration)) {
	t.Helper()
	ctx, own, final := context.Background(), evidence.Hash([]byte("own")), evidence.Hash([]byte("own, final"))
	l := store.Leg{Key: store.Key{ChainID: 4713, Kernel: "0x" + evidence.Hash([]byte("k"))[26:], Kind: 1, TxHash: evidence.Hash([]byte("tx2"))}, Operators: 2}
	core := evidence.Hash([]byte("core2"))
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	are := func(by string, want ...string) {
		t.Helper()
		got, err := s.UnansweredApprovers(ctx, by, 1000)
		ok(err)
		var files []string
		for _, x := range got {
			if x.Key != l.Key { // of another test
				continue
			}
			if x.Core != core {
				t.Fatalf("%+v", x)
			}
			files = append(files, x.File)
		}
		if !slices.Equal(files, want) {
			t.Fatalf("%s is to be asked about %v, want %v", by, files, want)
		}
	}
	ask := func(file string) int64 { t.Helper(); n, err := s.AskApprovers(ctx, file); ok(err); return n }
	ok(s.AddLeg(ctx, l))
	ok(s.PutFile(ctx, own, []byte("own")))
	ok(s.PutFile(ctx, final, []byte("own, final")))
	st := store.State{Phase: store.Built, Status: "executed", Block: 7, Time: 8, BlockHash: evidence.Hash([]byte("b")), Evidence: core, Size: 6, File: own}
	ok(s.SetState(ctx, l.Key, st))
	names := &store.Approvers{Said: []byte(`{"authorities":[]}`), Checked: true}

	number := ask(own)
	past(2 * time.Hour)
	are("old") // it is given to nobody yet
	st.Phase = store.Verified
	ok(s.SetState(ctx, l.Key, st))
	are("old", own)
	for _, wait := range []time.Duration{15, 30, 60, 60} { // longer each time
		n := ask(own)
		if n != number+1 {
			t.Fatal(n, number)
		}
		number = n
		wait *= 2 // the first question had no answer either
		wait = min(wait, 60)
		past((wait - 1) * time.Minute)
		are("old")
		past(2 * time.Minute)
		are("old", own)
	}
	ok(s.SetApprovers(ctx, own, number, "old", nil))
	ok(s.SetFinality(ctx, store.Finality{Core: core, Blocks: []store.Block{{Hash: st.BlockHash, Number: "7", Role: "the deciding block"}}, Level: 3, File: final, By: "x"}))
	past(1000 * time.Hour)
	are("old") // that verifier knows no approvers: a file without an answer, and one of which it said nothing, are nothing to it
	are("new") // nobody knows yet what this one knows

	another := evidence.Hash([]byte("another"))
	ok(s.SetApprovers(ctx, another, ask(another), "new", names))
	are("old")
	are("new", final, own)
	if got, err := s.UnansweredApprovers(ctx, "new", 1); err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	ok(s.SetApprovers(ctx, final, ask(final), "new", names))
	are("new", own)
	ok(s.SetApprovers(ctx, own, ask(own), "new", nil)) // silence of one that knows them is an answer
	are("new")
	past(1000 * time.Hour)
	are("new")
}

// said: an answer belongs to one file. A newer one takes its place, also when it says nothing, and what has no form is not kept and changes nothing.
func said(t *testing.T, s store.Store) {
	t.Helper()
	ctx, file, other := context.Background(), evidence.Hash([]byte("shown")), evidence.Hash([]byte("not shown"))
	is := func(file string, want *store.Approvers) {
		t.Helper()
		got, err := s.Approvers(ctx, file)
		if want == nil {
			if !errors.Is(err, store.ErrAbsent) {
				t.Fatalf("%+v %v", got, err)
			}
			return
		}
		if err != nil || string(got.Said) != string(want.Said) || got.Checked != want.Checked || got.Reason != want.Reason {
			t.Fatalf("got %+v %v, want %+v", got, err, want)
		}
	}
	keep := func(file string, a *store.Approvers) {
		t.Helper()
		n, err := s.AskApprovers(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetApprovers(ctx, file, n, "a build", a); err != nil {
			t.Fatal(err)
		}
		is(file, a)
	}
	is(file, nil)
	keep(file, nil)
	keep(file, &store.Approvers{Said: []byte(store.NotShown), Reason: "authority_not_given"})
	keep(file, &store.Approvers{Said: []byte(`{"authorities":[]}`), Reason: "state_missing"})
	names := &store.Approvers{Said: []byte(`{"z":1,"authorities":[{"version":10}]}`), Checked: true} // in the order in which it was written
	keep(file, names)
	is(other, nil)

	// Two workers, in both orders: only the answer to the newest question is kept, whenever it comes, silence and a taking back included.
	taken := &store.Approvers{Said: names.Said, Reason: "state_missing"}
	for i, x := range []struct{ first, second *store.Approvers }{{names, taken}, {taken, names}, {names, nil}, {nil, names}} {
		for _, late := range []bool{true, false} {
			keep(file, names)
			a, err := s.AskApprovers(ctx, file)
			if err != nil {
				t.Fatal(err)
			}
			b, err := s.AskApprovers(ctx, file)
			if err != nil || b <= a {
				t.Fatal(a, b, err)
			}
			answer := func(n int64, with *store.Approvers) {
				if err := s.SetApprovers(ctx, file, n, "a build", with); err != nil {
					t.Fatal(i, err)
				}
			}
			if late {
				answer(b, x.second)
				answer(a, x.first)
			} else {
				answer(a, x.first)
				is(file, names) // of before: a newer question is open
				answer(b, x.second)
			}
			is(file, x.second)
		}
	}
	keep(file, names)
	most := &store.Approvers{Said: []byte(`{"a":"` + strings.Repeat("x", store.MostSaid-8) + `"}`), Checked: true}
	keep(other, most)
	for i, bad := range []store.Approvers{{}, {Said: []byte(`[]`)}, {Said: []byte(`{`)}, {Said: []byte(`"shown"`)}, {Said: []byte(store.NotShown)}, {Said: []byte(store.NotShown), Reason: "x", Checked: true},
		{Said: names.Said, Checked: true, Reason: "x"}, {Said: names.Said, Reason: "Not a name"}, {Said: append([]byte(" "), most.Said...)}, {Said: []byte(`{"a":"` + strings.Repeat("x", store.MostSaid-7) + `"}`)}} {
		if s.SetApprovers(ctx, file, 1, "a build", &bad) == nil {
			t.Errorf("%d was kept", i)
		}
	}
	is(file, names)
	if s.SetApprovers(ctx, file, 1, "a build", &store.Approvers{Said: []byte("{\"a\":\"" + string([]byte{0xff}) + "\"}"), Checked: true}) == nil {
		t.Error("text that is no UTF-8 was kept")
	}

	// The names in a leg's own file are checked only while the gate's verdict about it holds, whatever was kept of them.
	if err := s.PutFile(ctx, file, []byte("shown")); err != nil {
		t.Fatal(err)
	}
	l := store.Leg{Key: store.Key{ChainID: 4712, Kernel: "0x" + evidence.Hash([]byte("k"))[26:], Kind: 1, TxHash: evidence.Hash([]byte("tx"))}, Operators: 2}
	if err := s.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	not := *names
	not.Checked = false
	for _, x := range []struct {
		phase, hold, refused string
		want                 *store.Approvers
	}{{store.Built, "", "", &not}, {store.Verified, "", "", names}, {store.Held, "evidence_refused:state", "a build", &not}, {store.Held, "verifier_crashed", "a build", &not},
		{store.Held, "verifier_crashed", "", names}, {store.Verified, "", "", names}} {
		if err := s.SetState(ctx, l.Key, store.State{Phase: x.phase, Hold: x.hold, Refused: x.refused, Status: "executed", Block: 7, Time: 8, BlockHash: evidence.Hash([]byte("b")),
			Evidence: evidence.Hash([]byte("core")), Size: 6, File: file}); err != nil {
			t.Fatal(err)
		}
		is(file, x.want)
		is(other, most)
	}
	keep(file, nil)
	is(other, most)
	keep(other, nil)
}
