package store_test

import (
	"errors"
	"maps"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

func TestSlotProofsInMemory(t *testing.T) { slotProofs(t, store.NewMemory()) }

// slotProofs is what the storage slots of finished legs need of a store.
func slotProofs(t *testing.T, s store.Store) {
	t.Helper()
	one, two := hashed("a core with slots"), hashed("another")
	has := func(core, want string) {
		t.Helper()
		if raw, err := s.SlotProof(ctx, core); want == "" && !errors.Is(err, store.ErrAbsent) || want != "" && (err != nil || string(raw) != want) {
			t.Fatalf("%q %v, want %q", raw, err, want)
		}
	}
	has(one, "")
	for _, x := range []struct{ core, was, raw, then string }{
		{one, hashed("first"), "of nothing", ""},
		{one, "", "first", "first"},
		{one, "", "of one who saw none", "first"},
		{two, "", "other", "other"},
		{one, hashed("other"), "of one who saw another", "first"},
		{one, hashed("first"), "newer", "newer"},
		{one, hashed("first"), "of one who was slower", "newer"},
	} {
		if err := s.PutSlotProof(ctx, x.core, x.was, []byte(x.raw)); x.raw == x.then && err != nil || x.raw != x.then && !errors.Is(err, store.ErrMoved) {
			t.Fatal(x, err)
		}
		has(x.core, x.then)
	}
	if all, err := s.SlotProofs(ctx); err != nil || !maps.Equal(all, map[string]string{one: hashed("newer"), two: hashed("other")}) {
		t.Fatal(all, err)
	}
}
