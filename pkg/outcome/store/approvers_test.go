package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func TestApproversInMemory(t *testing.T) { said(t, store.NewMemory()) }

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
		if err := s.SetApprovers(ctx, file, a); err != nil {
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
	most := &store.Approvers{Said: []byte(`{"a":"` + strings.Repeat("x", store.MostSaid-8) + `"}`), Checked: true}
	keep(other, most)
	for i, bad := range []store.Approvers{{}, {Said: []byte(`[]`)}, {Said: []byte(`{`)}, {Said: []byte(`"shown"`)}, {Said: []byte(store.NotShown)}, {Said: []byte(store.NotShown), Reason: "x", Checked: true},
		{Said: names.Said, Checked: true, Reason: "x"}, {Said: names.Said, Reason: "Not a name"}, {Said: append([]byte(" "), most.Said...)}, {Said: []byte(`{"a":"` + strings.Repeat("x", store.MostSaid-7) + `"}`)}} {
		if s.SetApprovers(ctx, file, &bad) == nil {
			t.Errorf("%d was kept", i)
		}
	}
	is(file, names)
	if s.SetApprovers(ctx, file, &store.Approvers{Said: []byte("{\"a\":\"" + string([]byte{0xff}) + "\"}"), Checked: true}) == nil {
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
