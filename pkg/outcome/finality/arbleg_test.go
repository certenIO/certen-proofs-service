package finality

import (
	"context"
	"math/big"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
)

// strayFrom is a node that is on another chain of blocks from this number on. All that it says fits its own headers.
func (w *arbWorld) strayFrom(t *testing.T, forked uint64) *fakeL1 {
	t.Helper()
	out := &fakeL1{head: w.l1.head, headers: map[uint64][]byte{}, logs: slices.Clone(w.l1.logs), blocks: map[uint64]*arbbuild.L1Block{}, states: map[uint64]*stateT{}}
	a := w.assertion
	other := buildState(a.Hash, a.Parent, a.ParentCfg, 2)
	other.addAccount(common.HexToAddress("0xbb"), common.Hash{1}, nil)
	var parent []byte
	for n := uint64(wK - 5); n <= wHead; n++ {
		raw := w.l1.headers[n]
		out.states[n] = w.l1.states[n]
		if n >= forked {
			var items [][]byte
			if err := rlp.DecodeBytes(raw, &items); err != nil {
				t.Fatal(err)
			}
			items[12] = []byte("another")
			if parent != nil {
				items[0] = parent
			}
			if out.states[n] != nil {
				out.states[n], items[3] = other, other.root[:]
			}
			raw, _ = rlp.EncodeToBytes(items)
			parent = crypto.Keccak256(raw)
		}
		out.headers[n] = raw
	}
	b := *w.l1.blocks[wK]
	b.HeaderRLP, b.Hash = out.headers[wK], crypto.Keccak256Hash(out.headers[wK])
	out.blocks[wK], out.logs[1].BlockHash = &b, b.Hash
	return out
}

func newestFirst(l1 *fakeL1) (out [][]byte) {
	for n := uint64(wHead); n >= wK-5; n-- {
		out = append(out, l1.headers[n])
	}
	return out
}

// arbOver gives the prover these nodes in the order of the settings; urls serve the headers of l1s.
func arbOver(p *arbbuild.Prover, urls []string, l1s []*fakeL1) {
	live := &arbbuild.LiveL1{Endpoints: urls, ProofEndpoints: urls, HTTP: http.DefaultClient}
	q := newQuickestArb(live)
	var each []arbbuild.L1
	for _, l := range l1s {
		each = append(each, l)
	}
	q.L1, q.whole, q.proofs = l1s[0], newRow(batchPatience, each), newRow(batchPatience, each)
	p.L1 = q
	remember([]any{p}, time.Now)
}

// T-496: a whole leg of Arbitrum must come through with one node on another chain of blocks, wherever that chain begins, wherever the node stands in the settings, and
// also when it had come first by an earlier walk. The blocks of the confirmation (K) and of the state (S) are asked for before the light client says what is final.
func TestAStrayNodeHoldsUpNoLegOfArbitrum(t *testing.T) {
	const S = wK + 2
	never := func(int64) bool { return false }
	nth := func(i int64) func(int64) bool { return func(n int64) bool { return n == i } }
	for name, c := range map[string]struct {
		forked     uint64
		strayFirst bool
		down       func(n int64) bool // whether the good node fails at this question
		early      bool               // an earlier walk, for which the good node was down, below the fork
		most       int                // attempts
	}{
		"good first, all well":                    {wK - 1, false, never, false, 1},
		"good first, down at K":                   {wK - 1, false, nth(1), false, 2},
		"good first, down at S":                   {wK - 1, false, nth(2), false, 2},
		"good first, down in the walk":            {wK - 1, false, nth(3), false, 2},
		"good first, down at the first four":      {wK - 1, false, func(n int64) bool { return n <= 4 }, false, 5},
		"stray first, above S":                    {wK + 5, true, never, false, 1},
		"stray first, from S":                     {S, true, never, false, 2},
		"stray first, from K":                     {wK, true, never, false, 2},
		"stray first, below K":                    {wK - 1, true, never, false, 2},
		"stray came first by a walk, from S":      {S, false, never, true, 1},
		"stray came first by a walk, from K":      {wK, false, never, true, 1},
		"stray came first by a walk, below K":     {wK - 1, false, never, true, 1},
		"stray first and quickest, below K":       {wK - 1, true, never, true, 2},
		"stray first, below K, good down at once": {wK - 1, true, nth(1), false, 3},
	} {
		for _, v := range []struct {
			name    string
			ahead   uint64    // the state's block above the one of the confirmation
			forEach bool      // each node answers for itself, or the good one gives all but the headers
			proofs  []*fakeL1 // who gives the state proofs, where that is somebody else
			refuses bool      // the stray node gives neither state proofs nor receipts
		}{{name: "as the worker runs", forEach: true}, {name: "as the worker runs, only the headers stray"}, {name: "state above", ahead: 2, forEach: true},
			{name: "state above, only the headers stray", ahead: 2}, {name: "the state proofs from other nodes", forEach: true, proofs: []*fakeL1{}}, // T-513, as in the live settings
			{name: "the stray node refuses state proofs and receipts", forEach: true, refuses: true}} {
			if c.forked == S && c.strayFirst && v.ahead > 0 && !v.forEach {
				continue // the one that does not come through: only a state proof tells the two blocks S apart, before the walk. The worker takes the state of K itself.
			}
			t.Run(name+", "+v.name, func(t *testing.T) {
				w := newArbWorld(t)
				w.p.StateAhead = v.ahead
				stray := w.strayFrom(t, c.forked)
				if v.refuses {
					stray.states, stray.blocks = nil, nil
				}
				var early atomic.Bool
				var n atomic.Int64
				good, _ := spineNode(t, newestFirst(w.l1), func(_ int64, rw http.ResponseWriter, _ *http.Request) bool {
					no := early.Load() || c.down(n.Add(1))
					if no {
						http.Error(rw, "no", http.StatusBadGateway)
					}
					return no
				})
				bad, _ := spineNode(t, newestFirst(stray), nil)
				urls, l1s := []string{good, bad}, []*fakeL1{w.l1, stray}
				if c.strayFirst {
					slices.Reverse(urls)
					slices.Reverse(l1s)
				}
				if !v.forEach {
					l1s = []*fakeL1{w.l1}
				}
				arbOver(w.p, urls, l1s)
				if v.proofs != nil {
					w.p.L1.(*arbL1).L1.(*quickestArb).proofs = newRow(batchPatience, []arbbuild.L1{w.l1})
				}
				if c.early {
					early.Store(true)
					last := crypto.Keccak256Hash(w.l1.headers[wK-2])
					if _, err := w.p.L1.(arbbuild.HashedL1).HeadersUpTo(context.Background(), wK-4, wK-2, last); err != nil {
						t.Fatal(err)
					}
					early.Store(false)
				}
				for i := 1; i <= c.most; i++ {
					add, pend, err := w.p.BuildLeg(context.Background(), w.leg, 0)
					if err != nil {
						t.Fatal(err)
					}
					if add != nil {
						return
					}
					t.Logf("attempt %d: %s %v", i, pend.Reason, pend.Judged)
				}
				t.Fatalf("no proof in %d attempts", c.most)
			})
		}
	}
}

// An account that is not there is an answer too, and nodes that all do not fit end the question with what each of them said.
func TestAStateProofIsHeldToItsBlock(t *testing.T) {
	w := newArbWorld(t)
	stray := w.strayFrom(t, wK)
	good, _ := spineNode(t, newestFirst(w.l1), nil)
	arbOver(w.p, []string{good}, []*fakeL1{stray, w.l1})
	l1 := w.p.L1.(*arbL1)
	ctx := context.Background()
	if _, err := l1.HeadersFrom(ctx, wK, wK+2, crypto.Keccak256Hash(w.l1.headers[wK])); err != nil {
		t.Fatal(err)
	}
	if p, err := l1.Proof(ctx, common.HexToAddress("0xcc"), nil, wK); err != nil || !slices.EqualFunc(p.Account, w.l1.states[wK].proof(common.HexToAddress("0xcc"), nil).Account, slices.Equal) {
		t.Fatalf("%v", err)
	}
	if b, err := l1.Block(ctx, wK); err != nil || b != w.l1.blocks[wK] {
		t.Fatalf("%v", err)
	}
	arbOver(w.p, []string{good}, []*fakeL1{stray, stray})
	l1 = w.p.L1.(*arbL1)
	if _, err := l1.HeadersFrom(ctx, wK, wK, crypto.Keccak256Hash(w.l1.headers[wK])); err != nil {
		t.Fatal(err)
	}
	if _, err := l1.Proof(ctx, common.BigToAddress(big.NewInt(9)), nil, wK); err == nil {
		t.Fatal("a proof under another state")
	}
	if _, err := l1.Block(ctx, wK); err == nil {
		t.Fatal("another block")
	}
}

// T-523: nodes keep the state of a block only for a short time. So a node with an answer that does not hold, though its account fits the block, must be passed over at the
// first try, and nothing of it may be kept.
func TestANodeWithAWrongStateProofHoldsUpNoLegOfArbitrum(t *testing.T) {
	alter := func(ns [][]byte) {
		last := slices.Clone(ns[len(ns)-1])
		last[len(last)-1] ^= 1
		ns[len(ns)-1] = last
	}
	for name, spoil := range map[string]func(common.Address, *arbbuild.StateProof){
		"slots": func(_ common.Address, p *arbbuild.StateProof) {
			for _, ns := range p.Storage {
				alter(ns)
			}
		},
		"accounts":                func(_ common.Address, p *arbbuild.StateProof) { alter(p.Account) }, // no news: it was so since T-496
		"padding, one large node": func(_ common.Address, p *arbbuild.StateProof) { p.Account = append(p.Account, make([]byte, 5000)) },
		"padding, many nodes": func(_ common.Address, p *arbbuild.StateProof) {
			for i := range 9000 {
				p.Account = append(p.Account, []byte{1, byte(i >> 8), byte(i)})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newArbWorld(t)
			bad := *w.l1
			bad.spoil = spoil
			good, _ := spineNode(t, newestFirst(w.l1), nil)
			arbOver(w.p, []string{good}, []*fakeL1{&bad, w.l1})
			add, pend, err := w.p.BuildLeg(context.Background(), w.leg, 0)
			if err != nil || pend != nil || add == nil {
				t.Fatalf("pend %v err %v", pend, err)
			}
		})
	}
}
