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
	for _, x := range [][2]string{{one, "first"}, {two, "other"}, {one, "newer"}} {
		if err := s.PutSlotProof(ctx, x[0], []byte(x[1])); err != nil {
			t.Fatal(err)
		}
		has(x[0], x[1])
	}
	if all, err := s.SlotProofs(ctx); err != nil || !maps.Equal(all, map[string]string{one: hashed("newer"), two: hashed("other")}) {
		t.Fatal(all, err)
	}
}
