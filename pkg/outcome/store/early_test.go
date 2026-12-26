package store_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

func TestEarlySlotsInMemory(t *testing.T) { earlySlots(t, store.NewMemory()) }

// earlySlots is what the slots that were named beforehand need of a store.
func earlySlots(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := func(tx string) store.Key {
		return store.Key{ChainID: 79, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: "0x" + strings.Repeat(tx, 32)}
	}
	a, b := key("a1"), key("a2")
	want := map[common.Address][]common.Hash{{19: 1}: {{31: 1}, {31: 2}}, {19: 2}: {{31: 1}}}
	legs := func(name string, since uint64, exp ...store.Named) {
		t.Helper()
		if got, err := s.NamedSlots(ctx, 79, since); err != nil || !reflect.DeepEqual(got, exp) && len(got)+len(exp) > 0 {
			t.Fatalf("%s: %+v %v, want %+v", name, got, err, exp)
		}
	}
	ok(s.NameSlots(ctx, a, 1000, want))
	legs("a leg that is not there yet", 0)
	ok(s.AddLeg(ctx, store.Leg{Key: a, Operators: 2}))
	ok(s.AddLeg(ctx, store.Leg{Key: b, Operators: 2}))
	legs("one leg of two is named", 0, store.Named{Key: a, Want: want})
	ok(s.NameSlots(ctx, a, 5, map[common.Address][]common.Hash{{19: 9}: {{}}}))
	legs("the first word stands", 1000, store.Named{Key: a, Want: want})
	legs("its window is over", 1001)

	one := store.Early{Block: 7, Hash: common.Hash{1}, Root: common.Hash{2}, Nodes: [][]byte{{1, 2, 3}, {0xff}}}
	two := store.Early{Block: 8, Hash: common.Hash{3}, Root: common.Hash{4}, Nodes: [][]byte{{5}}}
	has := func(k store.Key, e store.Early, there bool) {
		t.Helper()
		if got, err := s.EarlyAt(ctx, k, e.Hash); there && (err != nil || !reflect.DeepEqual(got, e)) || !there && !errors.Is(err, store.ErrAbsent) {
			t.Fatalf("%+v %v, want %+v: %v", got, err, e, there)
		}
	}
	bare := func(e store.Early) store.Early { e.Nodes = nil; return e }
	has(a, one, false)
	ok(s.KeepEarly(ctx, a, one))
	ok(s.KeepEarly(ctx, a, two))
	again := one
	again.Nodes = [][]byte{{9}}
	ok(s.KeepEarly(ctx, a, again))
	has(a, one, true)
	has(a, two, true)
	has(b, one, false)
	legs("two blocks", 0, store.Named{Key: a, Want: want, Kept: []store.Early{bare(one), bare(two)}})
	ok(s.DropEarly(ctx, a, one.Hash))
	has(a, one, false)
	has(a, two, true)
	legs("one of them is gone", 0, store.Named{Key: a, Want: want, Kept: []store.Early{bare(two)}})

	ok(s.SetState(ctx, a, store.State{Phase: store.Held, Hold: "log_gap"}))
	legs("held without an outcome", 0, store.Named{Key: a, Want: want, Kept: []store.Early{bare(two)}})
	ran := store.State{Phase: store.Observed, Status: "executed", Time: 500, Block: 9, BlockHash: common.Hash{5}.Hex()}
	ok(s.SetState(ctx, a, ran))
	legs("it ran, and no proof of that block is kept", 500, store.Named{Key: a, Want: want, Kept: []store.Early{bare(two)}})
	legs("it ran too long ago", 501)
	ran.BlockHash = two.Hash.Hex()
	ok(s.SetState(ctx, a, ran))
	legs("it ran where the proof is of", 0)
	ran.Status = "not_executed"
	ran.BlockHash = common.Hash{5}.Hex()
	ok(s.SetState(ctx, a, ran))
	legs("it did not run", 0)
	has(a, two, true)
}
