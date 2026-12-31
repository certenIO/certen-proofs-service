package build

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal/synthworld"
)

// What a node says of the state is held to its block before it is kept, and a kept row that does not hold is passed over (T-523).

// spoilL1 spoils one proof of its answers.
type spoilL1 struct {
	*fakeL1
	spoil func(block uint64, addr common.Address, p *StateProof)
}

func (l *spoilL1) Proof(ctx context.Context, addr common.Address, slots []common.Hash, block uint64) (*StateProof, error) {
	p, err := l.fakeL1.Proof(ctx, addr, slots, block)
	if err == nil && l.spoil != nil {
		l.spoil(block, addr, p)
	}
	return p, err
}

func other(ns [][]byte) [][]byte {
	out := append([][]byte(nil), ns...)
	i := len(out) - 1
	out[i] = append([]byte(nil), out[i]...)
	out[i][len(out[i])-1] ^= 1
	return out
}

// keptWorld is a world as in production, with one block for the confirmation and the state (S = K). The slot of the fast confirmer has a neighbour that is set, so that its
// proof has a node of its own.
func keptWorld(t *testing.T, wo *walletOpts) *world {
	t.Helper()
	w := newWorldFast(t, wo, common.BigToHash(big.NewInt(1)))
	w.p.StateAhead = 0
	return w
}

// theSlots are what the verifier reads of the Rollup besides the two logic addresses.
func (w *world) theSlots(t *testing.T) map[string]common.Hash {
	t.Helper()
	arb, err := arbfinal.LoadPins(w.pins)
	if err != nil {
		t.Fatal(err)
	}
	as, pend, err := w.p.findCovering(context.Background(), arb, w.leg, w.l1.head, 0)
	if err != nil || pend != nil {
		t.Fatal(pend, err)
	}
	return map[string]common.Hash{
		"the assertion":          arbfinal.NodeSlot(as.Hash, arb.Layout.AssertionsSlot),
		"the parent's config":    arbfinal.ConfigSlot(as.Parent, arb.Layout.AssertionsSlot, arb.Layout.ConfigSlotOffset),
		"the fast confirmer":     common.BigToHash(new(big.Int).SetUint64(arb.Layout.FastConfirmerSlot)),
		"the admin logic's slot": arb.AdminSlot,
		"the user logic's slot":  arb.UserSlot,
	}
}

// spoils are all the proofs that can be wrong: by the name of each, how it is spoiled, and the row that it goes into.
func spoils(t *testing.T, w *world) map[string]struct {
	row   string
	spoil func(uint64, common.Address, *StateProof)
} {
	t.Helper()
	type one = struct {
		row   string
		spoil func(uint64, common.Address, *StateProof)
	}
	arb, err := arbfinal.LoadPins(w.pins)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]one{}
	for name, slot := range w.theSlots(t) {
		out[name] = one{captureItemState, func(n uint64, a common.Address, p *StateProof) {
			if n == wK && a == arb.Rollup {
				p.Storage[slot] = other(p.Storage[slot])
			}
		}}
	}
	account := func(row string, want func(common.Address) bool) one {
		return one{row, func(n uint64, a common.Address, p *StateProof) {
			if n == wK && want(a) {
				p.Account = other(p.Account)
			}
		}}
	}
	out["the account of the Rollup"] = account(captureItemState, func(a common.Address) bool { return a == arb.Rollup })
	out["the accounts of the logic"] = account(captureItemState, func(a common.Address) bool { return a != arb.Rollup && a != walletCallee && a != synthworld.WalletImpl })
	out["the account of the wallet"] = account(captureItemWallet, func(a common.Address) bool { return a == walletCallee })
	out["the account of the wallet's logic"] = account(captureItemWallet, func(a common.Address) bool { return a == synthworld.WalletImpl })
	return out
}

func (w *world) key(t *testing.T, row string, n uint64) finality.CaptureKey {
	t.Helper()
	f, err := finality.ReadHeader(w.l1.headers[n])
	if err != nil {
		t.Fatal(err)
	}
	return finality.CaptureKey{Chain: finality.ChainSepolia, L1Block: n, L1Hash: f.Hash, Item: row + hex.EncodeToString(w.assertion[:])}
}

func (w *world) row(t *testing.T, k finality.CaptureKey) []byte {
	t.Helper()
	b, ok, err := w.p.Store.Get(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	return b
}

func (w *world) builds(t *testing.T) {
	t.Helper()
	add, pend, err := w.build(t)
	if err != nil || pend != nil || add == nil {
		t.Fatalf("pend %v err %v", pend, err)
	}
	if got := routeOf(t, w, add); got != "wallet" {
		t.Fatalf("route %q", got)
	}
}

func (w *world) window(t *testing.T, cause string) {
	t.Helper()
	_, pend, err := w.build(t)
	wantPending(t, pend, err, PendingProofWindow)
	if pend.Judged["l1_block"] != uint64(wK) || !strings.Contains(fmt.Sprint(pend.Judged["cause"]), cause) {
		t.Fatalf("judged %v, want %q", pend.Judged, cause)
	}
}

func TestAProofThatDoesNotHoldIsNotKept(t *testing.T) {
	for name, c := range spoils(t, keptWorld(t, provenWallet())) {
		t.Run(name, func(t *testing.T) {
			w := keptWorld(t, provenWallet())
			l1 := &spoilL1{w.l1, c.spoil}
			w.p.L1 = l1
			w.window(t, "no node gave")
			if w.row(t, w.key(t, c.row, wK)) != nil {
				t.Fatal("it is kept")
			}
			l1.spoil = nil
			w.builds(t)
			if n := w.p.Store.(*MemStore).Len(); n != 3 {
				t.Fatalf("%d rows", n)
			}
		})
	}
}

// spoiled gives a world whose store has the rows that an older version kept without a look: all is well but one proof of one row.
func spoiled(t *testing.T, name string) (*world, finality.CaptureKey) {
	t.Helper()
	w := keptWorld(t, provenWallet())
	c := spoils(t, w)[name]
	w.builds(t)
	good := w.p.Store
	k := w.key(t, c.row, wK)
	var bad []byte
	if name != "" {
		// the bytes of the row, with the spoiled nodes in place of the good ones
		ns, err := decodeNodes(w.row(t, k))
		if err != nil {
			t.Fatal(err)
		}
		arb, _ := arbfinal.LoadPins(w.pins)
		slots := []common.Hash{arb.WalletImplSlot}
		for _, s := range w.theSlots(t) {
			slots = append(slots, s)
		}
		swap := map[string][]byte{}
		for _, a := range w.l1.proofAddrs {
			p, q := w.l1.states[wK].proof(a, slots), w.l1.states[wK].proof(a, slots)
			c.spoil(wK, a, q)
			note := func(p, q [][]byte) {
				for i := range p {
					if !bytes.Equal(p[i], q[i]) {
						swap[string(p[i])] = q[i]
					}
				}
			}
			note(p.Account, q.Account)
			for _, s := range slots {
				note(p.Storage[s], q.Storage[s])
			}
		}
		if len(swap) == 0 {
			t.Fatal("nothing is spoiled")
		}
		for i, n := range ns {
			if q, ok := swap[string(n)]; ok {
				ns[i] = q
			}
		}
		bad = encodeNodes(ns)
	}
	w.p.Store = NewMemStore()
	for _, row := range []struct {
		item string
		n    uint64
	}{{captureItemState, wK}, {captureItemConf, wK}, {captureItemWallet, wK}} {
		at := w.key(t, row.item, row.n)
		b, ok, err := good.Get(context.Background(), at)
		if err != nil || !ok {
			t.Fatal(at, err)
		}
		if at == k {
			b = bad
		}
		if err := w.p.Store.Put(context.Background(), at, b); err != nil {
			t.Fatal(err)
		}
	}
	return w, k
}

func (w *world) closed() {
	w.l1.proofErr[wK] = errors.New("distance to target block exceeds maximum proof window")
}

func TestAKeptRowThatDoesNotHoldIsPassedOver(t *testing.T) {
	for name := range spoils(t, keptWorld(t, provenWallet())) {
		t.Run(name, func(t *testing.T) {
			w, k := spoiled(t, name)
			was := w.row(t, k)
			w.closed() // too late for another try
			w.window(t, "do not hold")
			delete(w.l1.proofErr, wK)
			w.builds(t)
			second := k
			second.Item += "/2"
			if !bytes.Equal(w.row(t, k), was) || w.row(t, second) == nil || w.p.Store.(*MemStore).Len() != 4 {
				t.Fatalf("%d rows", w.p.Store.(*MemStore).Len())
			}
			w.closed() // from here on the second row serves
			calls := w.l1.calls
			w.builds(t)
			if w.l1.calls != calls {
				t.Fatal("a node was asked again")
			}
		})
	}
}

func TestAKeptRowThatCannotBeReadIsPassedOver(t *testing.T) {
	for _, item := range []string{captureItemState, captureItemWallet} {
		w := keptWorld(t, provenWallet())
		k := w.key(t, item, wK)
		for i, name := range []string{k.Item, k.Item + "/2"} { // both names are taken: then the proof is made without keeping what it was made of
			k.Item = name
			if err := w.p.Store.Put(context.Background(), k, []byte{1, 2, 3}); err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				w.builds(t)
				if !bytes.Equal(w.row(t, k), []byte{1, 2, 3}) {
					t.Fatal("a row was changed")
				}
			}
		}
	}
}

// A row is held to what the verifier reads and to no more: the slot of the fast confirmer only for a confirmation through a wallet, the assertion only at S.
func TestARowThatIsWrongWhereNobodyReadsItServes(t *testing.T) {
	for name, ahead := range map[string]uint64{"the fast confirmer": 0, "the assertion": 2} {
		t.Run(name, func(t *testing.T) {
			w := keptWorld(t, nil)
			w.p.StateAhead = ahead
			slot := w.theSlots(t)[name]
			if add, pend, err := w.build(t); err != nil || pend != nil || add == nil {
				t.Fatal(pend, err)
			}
			k := w.key(t, captureItemState, wK)
			ns, err := decodeNodes(w.row(t, k))
			if err != nil {
				t.Fatal(err)
			}
			arb, _ := arbfinal.LoadPins(w.pins)
			p := w.l1.states[wK].proof(arb.Rollup, []common.Hash{slot}).Storage[slot]
			for i := range ns {
				if bytes.Equal(ns[i], p[len(p)-1]) {
					ns[i] = other([][]byte{ns[i]})[0]
				}
			}
			w.p.Store = NewMemStore()
			if err := w.p.Store.Put(context.Background(), k, encodeNodes(ns)); err != nil {
				t.Fatal(err)
			}
			w.closed()
			if add, pend, err := w.build(t); err != nil || pend != nil || add == nil {
				t.Fatal(pend, err)
			}
		})
	}
}

// lateStore does not see the row that another process keeps in this moment.
type lateStore struct {
	finality.CaptureStore
	hidden string
}

func (s lateStore) Get(ctx context.Context, k finality.CaptureKey) ([]byte, bool, error) {
	if strings.HasPrefix(k.Item, s.hidden) {
		return nil, false, nil
	}
	return s.CaptureStore.Get(ctx, k)
}

func TestARowThatAnotherProcessKeptInTheMeantimeIsNoFault(t *testing.T) {
	for _, item := range []string{captureItemState, captureItemWallet} {
		w := keptWorld(t, provenWallet())
		k := w.key(t, item, wK)
		if err := w.p.Store.Put(context.Background(), k, encodeNodes([][]byte{{1}})); err != nil {
			t.Fatal(err)
		}
		w.p.Store = lateStore{w.p.Store, item}
		w.builds(t)
	}
}

// manyL1 is a source over several nodes.
type manyL1 struct {
	*spoilL1
	next []*spoilL1
}

func (l *manyL1) ProofThat(ctx context.Context, addr common.Address, slots []common.Hash, block uint64, holds func(*StateProof) error) (p *StateProof, err error) {
	for _, n := range append([]*spoilL1{l.spoilL1}, l.next...) {
		if p, err = n.Proof(ctx, addr, slots, block); err == nil {
			if err = holds(p); err == nil {
				return p, nil
			}
		}
	}
	return nil, err
}

// When the first answer does not hold, the next node is asked at the same try.
func TestTheNextNodeIsAskedWhenAnAnswerDoesNotHold(t *testing.T) {
	for name, c := range spoils(t, keptWorld(t, provenWallet())) {
		t.Run(name, func(t *testing.T) {
			w := keptWorld(t, provenWallet())
			w.p.L1 = &manyL1{&spoilL1{w.l1, c.spoil}, []*spoilL1{{w.l1, nil}}}
			w.builds(t)
			if n := w.p.Store.(*MemStore).Len(); n != 3 {
				t.Fatalf("%d rows", n)
			}
		})
	}
}

// paddings are nodes that no proof needs. They verify nothing and hurt no walk, but the verifier has limits: 4096 bytes for a node, 8192 nodes in all.
func paddings() map[string][][]byte {
	out := map[string][][]byte{"a large node": {bytes.Repeat([]byte{1}, 5000)}, "many nodes": nil}
	for i := range 9000 {
		out["many nodes"] = append(out["many nodes"], []byte{1, byte(i >> 8), byte(i)})
	}
	return out
}

// Whatever a node adds to a right proof, only what the walks of the proof have read is kept and goes into the evidence (T-523, L29).
func TestWhatNoProofNeedsIsNotKept(t *testing.T) {
	for name, pad := range paddings() {
		for item, of := range map[string]common.Address{captureItemState: synthworld.Rollup, captureItemWallet: walletCallee} {
			t.Run(name+" in "+item, func(t *testing.T) {
				w := keptWorld(t, provenWallet())
				want, pend, err := w.build(t)
				if err != nil || pend != nil {
					t.Fatal(pend, err)
				}
				k := w.key(t, item, wK)
				clean := w.row(t, k)
				same := func() {
					t.Helper()
					add, pend, err := w.build(t)
					if err != nil || pend != nil || add == nil {
						t.Fatalf("pend %v err %v", pend, err)
					}
					if !bytes.Equal(add.Evidence, want.Evidence) {
						t.Fatal("the padding changes the evidence")
					}
				}
				asked := w.l1.calls

				w.p.Store, w.p.L1 = NewMemStore(), &spoilL1{w.l1, func(_ uint64, a common.Address, p *StateProof) {
					if a == of {
						p.Account = append(append([][]byte(nil), pad...), p.Account...)
					}
				}}
				same()
				if w.l1.calls != 2*asked || !bytes.Equal(w.row(t, k), clean) {
					t.Fatalf("%d questions, a row of %d bytes in place of %d", w.l1.calls-asked, len(w.row(t, k)), len(clean))
				}

				// what an older version has kept, when no node has the state any more
				old, err := decodeNodes(clean)
				if err != nil {
					t.Fatal(err)
				}
				padded, store := encodeNodes(append(old, pad...)), NewMemStore()
				for _, i := range []string{captureItemState, captureItemConf, captureItemWallet} {
					at := w.key(t, i, wK)
					b := w.row(t, at)
					if i == item {
						b = padded
					}
					if err := store.Put(context.Background(), at, b); err != nil {
						t.Fatal(err)
					}
				}
				w.p.Store = store
				w.closed()
				same()
				if !bytes.Equal(w.row(t, k), padded) || store.Len() != 3 {
					t.Fatalf("the row was touched, or there are more: %d", store.Len())
				}
			})
		}
	}
}

// The evidence is the same whether the proofs come from the nodes or from the store, also where a slot is kept that nobody reads this time.
func TestAKeptRowGivesTheSameEvidence(t *testing.T) {
	w := keptWorld(t, nil)
	first, pend, err := w.build(t)
	if err != nil || pend != nil {
		t.Fatal(pend, err)
	}
	w.closed()
	second, pend, err := w.build(t)
	if err != nil || pend != nil || !bytes.Equal(first.Evidence, second.Evidence) {
		t.Fatal("another evidence", pend, err)
	}
}
