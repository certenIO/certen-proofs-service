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

	one := store.Early{Block: 7, Hash: common.Hash{1}, Root: common.Hash{2}, Nodes: [][]byte{{1, 2, 3}, {0xff}}, Operator: "a b"}
	two := store.Early{Block: 8, Hash: common.Hash{3}, Root: common.Hash{4}, Nodes: [][]byte{{5}}, Operator: "c"}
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

	// Of which legs the slots could not be proven early, and why.
	missed := func(name string, settled uint64, exp ...store.Unproven) {
		t.Helper()
		if got, err := s.Unproven(ctx, settled); err != nil || !reflect.DeepEqual(got, exp) && len(got)+len(exp) > 0 {
			t.Fatalf("%s: %+v %v, want %+v", name, got, err, exp)
		}
	}
	missed("it did not run", 1<<62)
	ran.Status, ran.Evidence = "executed", "0x"+strings.Repeat("c1", 32)
	ok(s.SetState(ctx, a, ran))
	missed("a look may still come", 500)
	missed("nobody has looked", 501, store.Unproven{Key: a, Reason: store.NotSeen, Time: 500})
	for _, why := range []string{store.NoAnswer, store.TooManyBlocks, store.StateGone} {
		ok(s.MissSlots(ctx, a, why))
		missed("the last word", 0, store.Unproven{Key: a, Reason: why, Time: 500})
	}
	ok(s.MissSlots(ctx, a, store.NotNamed))
	missed("its slots are named", 0, store.Unproven{Key: a, Reason: store.StateGone, Time: 500})
	ok(s.PutSlotProof(ctx, ran.Evidence, "", []byte("{}")))
	missed("proven later", 0, store.Unproven{Key: a, Reason: store.StateGone, Time: 500, Served: true})
	other := ran
	other.Evidence = "0x" + strings.Repeat("c2", 32)
	ok(s.SetState(ctx, b, other))
	missed("nobody has asked for those of the other one", 1<<62, store.Unproven{Key: a, Reason: store.StateGone, Time: 500, Served: true})
	ok(s.MissSlots(ctx, b, store.NotNamed))
	missed("nobody has named them", 0, store.Unproven{Key: a, Reason: store.StateGone, Time: 500, Served: true}, store.Unproven{Key: b, Reason: store.NotNamed, Time: 500})
	three := store.Early{Block: 9, Hash: common.Hash{5}, Root: common.Hash{4}, Nodes: [][]byte{{5}}, Operator: "c"}
	ok(s.KeepEarly(ctx, a, three))
	missed("the proof has come after all", 0, store.Unproven{Key: b, Reason: store.NotNamed, Time: 500})

	of := func(txs ...string) (n int) {
		t.Helper()
		all, err := s.LegsOf(ctx, txs)
		ok(err)
		for _, l := range all {
			if l.Key != a && l.Key != b {
				t.Fatalf("%+v was not asked for", l.Key)
			}
			n++
		}
		return n
	}
	if of() != 0 || of(a.TxHash) != 1 || of(b.TxHash, a.TxHash, "0x00") != 2 {
		t.Fatal("the legs of some transactions: ", of(), of(a.TxHash), of(b.TxHash, a.TxHash, "0x00"))
	}
}
