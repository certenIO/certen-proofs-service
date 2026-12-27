package worker

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// The worker shows the rules a few blocks of a chain. On many made-up chains the answer, the core and the state addition from those must be the
// ones that the rules give when they see every block.
func TestFewBlocksAreEnough(t *testing.T) {
	t.Parallel()
	word := func(n int) string { return common.BigToHash(big.NewInt(int64(n))).Hex() }
	a, b := rules.Verifier{Address: "a", CodeHash: "x"}, rules.Verifier{Address: "b", CodeHash: "y"}
	releases := []rules.Release{{Rows: []rules.Row{{Adapter: "a", CodeHash: "x", Anchor: "n"}}}}
	seen := map[string]int{}
	for seed := range uint64(30_000) {
		r := rand.New(rand.NewPCG(seed, 7))
		id := uint64(base)
		if seed%3 > 0 {
			id = chain.Adiri
		}
		p := &pass{chain: &Chain{Chain: &chain.Chain{ID: id}}, releases: releases, headers: map[uint64]*types.Header{}}

		// The chain: epochs of two hours or more, and blocks at any distance, often with one time. A new epoch may begin up to ten minutes before
		// the end of the one before it.
		blocks, at, epoch, until := []rules.Block{}, uint64(100_000), uint64(0), uint64(107_200)
		parent := common.Hash{}
		for n := range 10 + r.Uint64N(60) {
			switch r.IntN(4) {
			case 0:
			case 1:
				at += r.Uint64N(60)
			default:
				at += r.Uint64N(1500)
			}
			if p.byEpoch() && at > until {
				epoch, until = epoch+1, at+7200+r.Uint64N(1000)
				at -= r.Uint64N(2) * r.Uint64N(600)
			}
			h := &types.Header{Number: new(big.Int).SetUint64(n), Time: at, ParentHash: parent, Difficulty: common.Big0}
			binary.BigEndian.PutUint32(h.Nonce[:4], uint32(epoch))
			parent = h.Hash()
			p.headers[n], p.final = h, h
			blocks = append(blocks, rules.Block{Number: n, Hash: parent.Hex(), Time: at, ChainEpoch: epoch})
		}

		// The leg and the kernel's events. Times are taken at and around those of blocks, where mistakes show.
		near := func() uint64 { return blocks[r.IntN(len(blocks))].Time - 1 + r.Uint64N(3) }
		p.rule = rules.Leg{TxHash: "leg", Kind: 1, Leaf: "l", Epoch: "0", Time: near(), NotAfter: near(), ByEpoch: p.byEpoch()}
		if r.IntN(3) == 0 {
			p.rule.AfterTx = "after"
		}
		add := func(n int, e rules.Event) {
			l := types.Log{BlockNumber: uint64(n), BlockHash: common.HexToHash(blocks[n].Hash), Index: uint(len(p.events))}
			blocks[n].Events = append(blocks[n].Events, e)
			p.events = append(p.events, logged{l, e})
			if e.Proof == nil {
				p.kernelLog = append(p.kernelLog, logged{l, e})
			}
		}
		created := 1 + r.IntN(len(blocks)/2)
		add(created, rules.Event{Create: &rules.Create{Set: []rules.Verifier{a}}})
		now, controls, ran := "0", 0, false
		for n := created; n < len(blocks); n++ {
			switch r.IntN(24) {
			case 0, 1:
				controls++
				tx, salt := word(controls), word(99)
				now = rules.NextEpoch(now, salt, tx)
				c := rules.Control{TxHash: tx, NewEpoch: now, Salt: salt}
				if controls == 1 {
					c.Changes = []rules.Change{{Add: &b}}
				}
				add(n, rules.Event{Control: &c})
				if r.IntN(4) == 0 {
					p.rule.Epoch = now
				}
			case 2:
				add(n, rules.Event{Proof: &rules.Proof{Anchor: "n", TxHash: "leg"}})
			case 3:
				if p.rule.AfterTx != "" && !ran {
					add(n, rules.Event{Run: &rules.Run{TxHash: "after", Leaf: "z", Verifier: "a"}})
					ran = true
				}
			}
		}
		if n := created + r.IntN(len(blocks)-created); r.IntN(5) == 0 && now == "0" && blocks[n].Time <= p.rule.NotAfter && blocks[n].Time >= p.rule.Time {
			// put the run in at its place
			var later []logged
			for i, e := range p.events {
				if e.log.BlockNumber > uint64(n) {
					later = append(later, p.events[i:]...)
					p.events = p.events[:i:i]
					break
				}
			}
			add(n, rules.Event{Run: &rules.Run{TxHash: "leg", Leaf: "l", Verifier: "a"}})
			p.events = append(p.events, later...)
		}

		full := rules.Facts{Leg: p.rule, Releases: releases, Blocks: blocks}
		want, err := rules.Decide(full)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		marks, err := p.candidates(ctx, uint64(created))
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if p.short != nil {
			t.Fatalf("seed %d: %v", seed, p.short)
		}
		f, err := p.history(ctx, p.events, marks...)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		got, err := rules.Decide(f.Facts)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if got.Hold == "" {
			got.Block = f.number[got.Block]
		}
		if got != want {
			t.Fatalf("seed %d: from %d of %d blocks %+v, from all %+v", seed, len(f.Blocks), len(blocks), got, want)
		}
		seen[fmt.Sprint(id, " ", want.Hold, want.Status, " ", want.Reason)]++
		if want.Status != rules.NotExecuted {
			continue
		}
		wantCore, _, _ := rules.CoreOf(full)
		core, ok, err := p.core(f)
		if err != nil || !ok || !reflect.DeepEqual(core, wantCore) {
			t.Fatalf("seed %d: %v\n%+v\n%+v", seed, err, core, wantCore)
		}
		W := want.Block + r.Uint64N(uint64(len(blocks))-want.Block)
		if f, err = p.history(ctx, p.events, append(marks, W)...); err != nil {
			t.Fatal(err)
		}
		state, err := p.state(f, W)
		if wantState := rules.StateOf(full, wantCore, W); err != nil || !reflect.DeepEqual(state, wantState) {
			t.Fatalf("seed %d: %v\n%+v\n%+v", seed, err, state, wantState)
		}
		if state.Edges != nil {
			seen[fmt.Sprintf("edges %d %d", len(state.Edges.Before), len(state.Edges.After))]++
		}
	}
	for _, x := range []string{"84532 executed ", "84532 not_executed epoch_moved", "84532 not_executed window_passed", "84532 not_executed after_tx_unused", "84532 open ",
		"2017 executed ", "2017 not_executed epoch_moved", "2017 not_executed window_passed", "2017 not_executed after_tx_unused", "2017 awaiting_next_epoch ",
		"edges 0 2", "edges 2 0"} {
		if seen[x] < 20 {
			t.Errorf("%q came up %d times: the chains show too little", x, seen[x])
		}
	}
	if seen["edges 2 2"] == 0 { // rare, and the same seeds give it each time
		t.Error("no leg needed both ends")
	}
}
