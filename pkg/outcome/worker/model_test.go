package worker

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// This file is the reviewer's: a second reading of C1 to C5 that shares no code with the rules, so that one mistake does not hide another.

type ev struct {
	what string // create, control, run, after, proof
	leaf string
	next string
}
type blk struct {
	time, epoch uint64
	evs         []ev
}

// model looks at every block: it looks at all and knows nothing of candidates.
func model(bs []blk, kind uint8, legEpoch, after string, T, end uint64, adiri bool) string {
	exists, cur, usedAfter := false, "", false
	had := map[string]bool{}
	closed := func(t uint64) bool { return t >= T && t > end }
	deadAt := func(i int, t uint64) (reason string, sure bool) { // the state is that after block i
		if !exists || t < T {
			return "", true
		}
		if had[legEpoch] && cur != legEpoch {
			return "epoch_moved", true
		}
		if t <= end {
			return "", true
		}
		reason = "window_passed"
		if after != "" && !usedAfter {
			reason = "after_tx_unused"
		}
		if !adiri {
			return reason, true
		}
		for _, n := range bs[i:] {
			if n.epoch == bs[i].epoch+1 {
				if closed(n.time) {
					return reason, true
				}
				return "", true
			}
		}
		return reason, false
	}
	wait := false
	for i, b := range bs {
		for _, e := range b.evs {
			switch e.what {
			case "create":
				exists, cur = true, "0"
				had[cur] = true
			case "run":
				if e.leaf != "mine" {
					return "foreign_leaf" // also while a likely answer waits: the log comes first, C1
				}
				return fmt.Sprint("executed ", i)
			case "after":
				usedAfter = true
			case "control":
				cur = e.next
				had[cur] = true
			}
		}
		r, sure := deadAt(i, b.time)
		if r == "" || wait { // while the first candidate may still be D, a later block is not the lowest
			continue
		}
		if !sure {
			wait = true
			continue
		}
		return fmt.Sprint(r, " ", i)
	}
	if wait {
		return "awaiting_next_epoch"
	}
	if !exists {
		return "kernel_not_deployed"
	}
	if end > T+7*24*3600 {
		return "window_too_far"
	}
	return "open"
}

func TestModel(t *testing.T) {
	t.Parallel()
	seen := map[string]int{}
	bad := 0
	for seed := range uint64(10_000) {
		r := rand.New(rand.NewPCG(seed, 991))
		adiri := r.IntN(2) == 0
		id := uint64(base)
		if adiri {
			id = chain.Adiri
		}
		p := &pass{chain: &Chain{Chain: &chain.Chain{ID: id}}, releases: []rules.Release{{Rows: []rules.Row{{Adapter: "a", CodeHash: "x", Anchor: "n"}}}}, headers: map[uint64]*types.Header{}}
		// blocks: bursts of equal times, gaps; epochs of at least an hour whose start may be up to 30 minutes early
		var bs []blk
		now, epoch, started, lastEnd := uint64(1_000_000), uint64(r.IntN(3)), uint64(1_000_000), uint64(1_000_000)
		for range 4 + r.IntN(50) {
			if r.IntN(3) > 0 {
				now += r.Uint64N([]uint64{2, 30, 900, 5000}[r.IntN(4)])
			}
			bs = append(bs, blk{time: now, epoch: epoch})
			if adiri && now >= lastEnd+3600 && now >= started && r.IntN(3) == 0 {
				lastEnd = now
				epoch++
				now -= r.Uint64N(1800)
				started = now
			}
		}
		pick := func() uint64 { return bs[r.IntN(len(bs))].time + r.Uint64N(3) - 1 }
		T := pick()
		end := T + r.Uint64N(12000)
		if r.IntN(4) == 0 {
			end = pick()
		}
		if r.IntN(50) == 0 {
			end = T + 8*86400
		}
		after := ""
		if r.IntN(2) == 0 {
			after = "after"
		}
		legEpoch, cur := "0", "0"
		kind := uint8(1 + r.IntN(2))
		created := 1 + r.IntN(len(bs)-1)
		if r.IntN(60) == 0 {
			created = len(bs)
		}
		ranAfter := false
		for i := created; i < len(bs); i++ {
			if i == created {
				bs[i].evs = append(bs[i].evs, ev{what: "create"})
			}
			for r.IntN(6) == 0 {
				switch r.IntN(4) {
				case 0, 1:
					cur = rules.NextEpoch(cur, common.BigToHash(big.NewInt(5)).Hex(), common.BigToHash(big.NewInt(int64(i*100+len(bs[i].evs)))).Hex())
					bs[i].evs = append(bs[i].evs, ev{what: "control", next: cur, leaf: common.BigToHash(big.NewInt(int64(i*100 + len(bs[i].evs)))).Hex()})
					if r.IntN(3) == 0 {
						legEpoch = cur
					}
				case 2:
					bs[i].evs = append(bs[i].evs, ev{what: "proof"})
				case 3:
					if !ranAfter {
						ranAfter = true
						bs[i].evs = append(bs[i].evs, ev{what: "after"})
					}
				}
			}
		}
		if r.IntN(12) == 0 {
			legEpoch = "never"
		}
		// the leg's hash runs somewhere: rightly, or by another verifier with other fields (anywhere)
		if created < len(bs) {
			i := created + r.IntN(len(bs)-created)
			switch r.IntN(6) {
			case 0: // only where the kernel lets it: right epoch at the end of the block's events, inside the window
				c := "0"
				for _, b := range bs[:i+1] {
					for _, e := range b.evs {
						if e.what == "control" {
							c = e.next
						}
					}
				}
				if c == legEpoch && bs[i].time <= end && bs[i].time >= T {
					bs[i].evs = append(bs[i].evs, ev{what: "run", leaf: "mine", next: rules.NextEpoch(c, common.BigToHash(big.NewInt(5)).Hex(), "0x"+strings.Repeat("ab", 32))})
				}
			case 1:
				if kind == 1 {
					bs[i].evs = append(bs[i].evs, ev{what: "run", leaf: "other"})
				}
			}
		}
		leg := "0x" + strings.Repeat("ab", 32)
		p.rule = rules.Leg{TxHash: leg, Kind: kind, Leaf: "mine", Epoch: legEpoch, AfterTx: after, Time: T, NotAfter: end, ByEpoch: adiri}
		parent := common.Hash{}
		for n, b := range bs {
			h := &types.Header{Number: big.NewInt(int64(n)), Time: b.time, ParentHash: parent, Difficulty: common.Big0}
			binary.BigEndian.PutUint32(h.Nonce[:4], uint32(b.epoch))
			parent = h.Hash()
			p.headers[uint64(n)], p.final = h, h
		}
		stopRun := false
		for n, b := range bs {
			for _, e := range b.evs {
				if stopRun {
					break
				}
				l := types.Log{BlockNumber: uint64(n), BlockHash: p.headers[uint64(n)].Hash(), Index: uint(len(p.events))}
				var x rules.Event
				switch e.what {
				case "create":
					x.Create = &rules.Create{Set: []rules.Verifier{{Address: "a", CodeHash: "x"}}}
				case "control":
					x.Control = &rules.Control{TxHash: e.leaf, NewEpoch: e.next, Salt: common.BigToHash(big.NewInt(5)).Hex()}
				case "after":
					x.Run = &rules.Run{TxHash: "after", Leaf: "q", Verifier: "a"}
				case "proof":
					x.Proof = &rules.Proof{Anchor: "n", TxHash: leg}
				case "run":
					if kind == 1 {
						x.Run = &rules.Run{TxHash: leg, Leaf: e.leaf, Verifier: "a"}
					} else {
						x.Control = &rules.Control{TxHash: leg, Leaf: e.leaf, Verifier: "a", NewEpoch: e.next}
						stopRun = true // later CONTROLs of this history would not follow; the leg is decided here at the latest
					}
				}
				p.events = append(p.events, logged{l, x})
				if x.Proof == nil {
					p.kernelLog = append(p.kernelLog, logged{l, x})
				}
			}
		}
		want := model(bs, kind, legEpoch, after, T, end, adiri)
		var got string
		if len(p.kernelLog) == 0 {
			got = "kernel_not_deployed" // judge() says so before it looks for blocks
		} else {
			marks, err := p.candidates(ctx, p.kernelLog[0].log.BlockNumber)
			if err != nil {
				t.Fatal(seed, err)
			}
			f, err := p.history(ctx, p.events, marks...)
			if err != nil {
				t.Fatal(seed, err)
			}
			d, err := rules.Decide(f.Facts)
			switch {
			case err != nil:
				got = err.Error()
			case d.Hold != "":
				got = d.Hold
			case d.Status == rules.Executed:
				got = fmt.Sprint("executed ", f.number[d.Block])
			default:
				got = fmt.Sprint(d.Reason, " ", f.number[d.Block])
				if f.number[d.Block-1] != f.number[d.Block]-1 {
					got += " no parent"
				}
			}
			if p.short != nil {
				got += " short"
			}
		}
		name := fmt.Sprint(id, " ", strings.Fields(want)[0])
		seen[name]++
		if got != want && !strings.HasSuffix(got, " short") {
			if bad++; bad <= 8 {
				t.Errorf("seed %d chain %d: worker %q, model %q (T %d end %d after %q epoch %.8s)", seed, id, got, want, T, end, after, legEpoch)
			}
		}
		if strings.HasSuffix(got, " short") {
			seen["short"]++
		}
	}
	for _, id := range []uint64{base, chain.Adiri} {
		for _, name := range []string{"executed", "window_passed", "after_tx_unused", "epoch_moved", "foreign_leaf", "open", "kernel_not_deployed", "window_too_far"} {
			if seen[fmt.Sprint(id, " ", name)] == 0 {
				t.Errorf("no history of chain %d is %s", id, name)
			}
		}
	}
	if bad != 0 || seen[fmt.Sprint(chain.Adiri, " awaiting_next_epoch")] == 0 {
		t.Error(bad, "differences", seen)
	}
}
