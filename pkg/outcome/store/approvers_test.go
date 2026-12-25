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
	keep(file, nil)
	is(other, most)
	keep(other, nil)
}
