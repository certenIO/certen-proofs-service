package worker

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/pkg/outcome/evidence"

	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A proven leg that did not run, cfdc0555 after its window, with one word of the state of W changed by `change`.
func provenNotRun(t *testing.T, change func(w *world)) (*Worker, store.State) {
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	change(w)
	w.s.Finish()
	w.s.Finish()
	x := w.worker(nil)
	return x, judge(t, x, w.leg(cfdc, cfdcTime))
}

// setWord changes one storage word of a contract by f.
func (w *world) setWord(a common.Address, at common.Hash, f func(word []byte)) {
	var now common.Hash
	w.s.Do(&now, "eth_getStorageAt", a, at, "latest")
	word := now.Bytes()
	f(word)
	w.s.Do(nil, "anvil_setStorageAt", a, at, common.BytesToHash(word))
}

// Section F, rule 17 (zkev/1, GO-ROWS-FOR-C07): the record of the proving anchor at W is the statement of its first proof, and the light client holds
// every header of the steps; and rule 7: the kernel at W has the code of its build. A stranger refuses a file that fails one of them, so the worker
// writes none.
func TestRule17AnchorRecordAndHeaders(t *testing.T) {
	record := func(w *world) (common.Address, []common.Hash) {
		return common.HexToAddress(w.list[0].On(base)[0].Anchor), recordSlots(common.HexToHash(w.leg(cfdc, cfdcTime).TxHash), 0, 4)
	}
	word := func(i int, f func([]byte)) func(w *world) {
		return func(w *world) { a, s := record(w); w.setWord(a, s[i], f) }
	}
	// lightWord changes word i of the light client's record of the first header that the proof names: hash, next set, time.
	lightWord := func(i int, f func([]byte)) func(w *world) {
		return func(w *world) {
			w.setWord(common.HexToAddress(w.list[0].On(base)[0].LightClient), headerSlots([]uint64{w.named()})[i], f)
		}
	}
	for name, x := range map[string]struct {
		change func(w *world)
		hold   string // empty: the file is written
	}{
		"rule 17 anchor_record: another account":    {word(0, func(b []byte) { b[31] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: another commitment": {word(1, func(b []byte) { b[31] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: another account id": {word(2, func(b []byte) { b[31] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: another executor":   {word(3, func(b []byte) { b[11] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: another index":      {word(3, func(b []byte) { b[23] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: another height":     {word(3, func(b []byte) { b[31] ^= 1 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: a flag of no proof": {word(3, func(b []byte) { b[15] |= 2 }), "evidence_refused:anchor_record"},
		"rule 17 anchor_record: a flag taken away": {word(3, func(b []byte) {
			if b[12]|b[13]|b[14]|b[15] == 0 {
				panic("the statement has no flag to take away")
			}
			b[12], b[13], b[14], b[15] = 0, 0, 0, 0
		}), "evidence_refused:anchor_record"},
		"rule 17: flags that later proofs add": {word(3, func(b []byte) { b[15] |= 17 }), ""},
		"rule 17 header_anchored: a header the light client lacks": {func(w *world) {
			c := common.HexToAddress(w.list[0].On(base)[0].LightClient)
			for _, s := range headerSlots([]uint64{w.named()}) {
				w.s.Do(nil, "anvil_setStorageAt", c, s, common.Hash{})
			}
		}, "evidence_refused:header_anchored"},
		"rule 17 header_fork: another next set":   {lightWord(1, func(b []byte) { b[31] ^= 1 }), "evidence_refused:header_fork"},
		"rule 17 header_fork: another second":     {lightWord(2, func(b []byte) { b[31] ^= 1 }), "evidence_refused:header_fork"},
		"rule 17 header_fork: another nanosecond": {lightWord(2, func(b []byte) { b[23] ^= 1 }), "evidence_refused:header_fork"},
		"rule 7 kernel_code: other code at W":     {func(w *world) { w.s.Code(w.s.Kernel, simchain.Accepts) }, "evidence_refused:kernel_code"},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := provenNotRun(t, x.change)
			if x.hold != "" {
				wantHold(t, s, x.hold)
				return
			}
			if s.Phase != store.Built || s.Status != rules.NotExecuted || s.Authorization != rules.ProvenOnChain {
				t.Fatalf("%+v", s)
			}
		})
	}
}

// A run of the leg that reverted is no outcome (zkev/1 has none for it, GO-ROWS-FOR-C07 section F): the leg stays open and nothing is written. When
// the window is over, the leg did not run, for that reason, and the file names no transaction.
func TestRevertedRunIsNoOutcome(t *testing.T) {
	w := start(t)
	w.without()
	run := w.s.Find(simchain.RunCfdc)
	var accounts []common.Address
	w.s.Do(&accounts, "eth_accounts")
	var failed common.Hash
	w.s.Do(&failed, "eth_sendTransaction", map[string]any{"from": accounts[0], "to": run.To, "data": run.Input, "gas": "0xc350",
		"maxFeePerGas": "0x3b9aca00", "maxPriorityFeePerGas": "0x0"})
	w.s.Do(nil, "evm_setNextBlockTimestamp", cfdcEnd-10)
	w.s.Do(nil, "evm_mine")
	var r struct{ Status hexutil.Uint64 }
	w.s.Do(&r, "eth_getTransactionReceipt", failed)
	if r.Status != 0 {
		t.Fatal("the test shows too little: the run did not revert")
	}
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	if s := judge(t, x, l); s.Phase == store.Built || s.Phase == store.Held || s.Evidence != "" {
		t.Fatalf("after a reverted run: %+v", s)
	}
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	s := judge(t, x, l)
	if s.Phase != store.Built || s.Status != rules.NotExecuted || s.Reason != rules.WindowPassed || s.Tx != "" {
		t.Fatalf("%+v", s)
	}
	raw, err := x.Store.File(ctx, s.File)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(failed.Hex()[2:])) {
		t.Error("the file names the reverted transaction")
	}
}

// written is a file of a leg that did not run, as the worker wrote it, taken apart.
type written struct {
	name  string
	core  evidence.Core
	hash  string // of the core
	state []evidence.State
}

func writtenOf(t *testing.T, name string, x *Worker, s store.State) written {
	t.Helper()
	if s.Phase != store.Built || s.Status != rules.NotExecuted {
		t.Fatalf("%s: %+v", name, s)
	}
	raw, err := x.Store.File(ctx, s.File)
	if err != nil {
		t.Fatal(err)
	}
	var file evidence.File
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := written{name: name, hash: evidence.Hash(file.Core)}
	if err := json.Unmarshal(file.Core, &out.core); err != nil {
		t.Fatal(err)
	}
	for _, a := range file.Additions {
		var x evidence.State
		if err := json.Unmarshal(a, &x); err != nil {
			t.Fatal(err)
		}
		if x.Kind == "state" {
			out.state = append(out.state, x)
		}
	}
	return out
}

// logOf is the log that an inclusion names, read from its receipt proof.
func logOf(t *testing.T, in *evidence.Inclusion) (*types.Header, *types.Log) {
	t.Helper()
	h := headerOf(t, in.Header)
	key, _ := rlp.EncodeToBytes(uint(in.Index))
	var nodes [][]byte
	for _, n := range in.Nodes {
		nodes = append(nodes, common.FromHex(n))
	}
	raw, _, err := ethproof.ProofWalk(h.ReceiptHash, key, nodes)
	if err != nil || raw == nil {
		t.Fatalf("no receipt: %v", err)
	}
	var r types.Receipt
	if err := r.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	if int(in.LogIndex) >= len(r.Logs) {
		t.Fatal("no such log")
	}
	return h, r.Logs[in.LogIndex]
}

// TestSectionF goes through the rules of a leg that did not run (GO-ROWS-FOR-C07 section F) that a written file shows by itself, with files of the
// worker: one proven whose window passed, one whose kernel left the epoch. The rules that CheckState judges before anything is written have their
// vectors in TestSectionFVectors of pkg/outcome/rules; 7 and 17 are TestRule17AnchorRecordAndHeaders. The reference verifier of C08 judges all
// files of the tests after them (TestMain).
func TestSectionF(t *testing.T) {
	x, s := provenNotRun(t, func(*world) {})
	var files []written
	files = append(files, writtenOf(t, "window passed, proven", x, s))
	w := start(t)
	w.s.Until(simchain.Run27a6, true)
	w.s.Finish()
	y := w.worker(nil)
	files = append(files, writtenOf(t, "epoch moved", y, judge(t, y, w.leg(old80b4, old80b4Time))))

	each := func(t *testing.T, check func(t *testing.T, f written, D *types.Header)) {
		for _, f := range files {
			check(t, f, headerOf(t, f.core.Outcome.Block))
		}
	}
	rule := map[string]func(t *testing.T){
		"1 outcome_form": func(t *testing.T) {
			each(t, func(t *testing.T, f written, _ *types.Header) {
				o := f.core.Outcome
				if o.Status != rules.NotExecuted || o.Reason == nil || o.Event != nil ||
					!slices.Contains([]string{rules.EpochMoved, rules.WindowPassed, rules.AfterTxUnused}, *o.Reason) || o.AfterRun != nil && *o.Reason != rules.WindowPassed {
					t.Errorf("%s: %+v", f.name, o)
				}
			})
		},
		"2 state": func(t *testing.T) {
			each(t, func(t *testing.T, f written, _ *types.Header) {
				if len(f.state) != 1 || f.state[0].Core != f.hash {
					t.Errorf("%s: %d state additions", f.name, len(f.state))
				}
			})
		},
		"3 state_before_block": func(t *testing.T) {
			each(t, func(t *testing.T, f written, D *types.Header) {
				if W := headerOf(t, f.state[0].Block); W.Number.Cmp(D.Number) < 0 || W.Number.Cmp(D.Number) == 0 && W.Hash() != D.Hash() {
					t.Errorf("%s: W %d, D %d", f.name, W.Number, D.Number)
				}
			})
		},
		"4 block_time_invalid": func(t *testing.T) {
			each(t, func(t *testing.T, f written, D *types.Header) {
				if f.core.Outcome.Parent == nil || headerOf(t, *f.core.Outcome.Parent).Time > D.Time || headerOf(t, *f.core.Outcome.Parent).Hash() != D.ParentHash {
					t.Errorf("%s: the parent", f.name)
				}
			})
		},
		"5 created_log kernel_not_created": func(t *testing.T) {
			each(t, func(t *testing.T, f written, D *types.Header) {
				h, l := logOf(t, f.core.Outcome.Created)
				if l.Address != common.HexToAddress(f.core.Leg.Kernel) || len(l.Topics) != 1 || l.Topics[0] != kernelCreated || h.Number.Cmp(D.Number) > 0 {
					t.Errorf("%s: %+v in block %d", f.name, l, h.Number)
				}
			})
		},
		"9 replay_slot_set state_events": func(t *testing.T) {
			each(t, func(t *testing.T, f written, _ *types.Header) {
				if f.state[0].Later.LegRun != nil {
					t.Errorf("%s: a run of a leg that did not run", f.name)
				}
			})
		},
		"10 after_tx_unproven state_events": func(t *testing.T) {
			each(t, func(t *testing.T, f written, _ *types.Header) {
				if *f.core.Outcome.Reason == rules.EpochMoved && f.state[0].Later.AfterRun != nil {
					t.Errorf("%s: afterRun with epoch_moved", f.name)
				}
			})
		},
		"11 before_leg": func(t *testing.T) {
			each(t, func(t *testing.T, f written, D *types.Header) {
				if T, err := strconv.ParseUint(f.core.Leg.Time, 10, 64); err != nil || D.Time < T {
					t.Errorf("%s: D at %d, the leg at %s", f.name, D.Time, f.core.Leg.Time)
				}
			})
		},
		"18 node_unused": func(t *testing.T) {
			each(t, func(t *testing.T, f written, _ *types.Header) {
				W := headerOf(t, f.state[0].Block)
				var nodes [][]byte
				for _, n := range f.state[0].Nodes {
					nodes = append(nodes, common.FromHex(n))
				}
				// Every node but the root is named by another one: a node that nobody names is one that no reading uses.
				for i, n := range nodes {
					h := crypto.Keccak256Hash(n)
					named := h == W.Root
					for j, m := range nodes {
						named = named || i != j && bytes.Contains(m, h[:])
					}
					if !named {
						t.Errorf("%s: node %d is used by no reading", f.name, i)
					}
				}
			})
		},
	}
	if len(rule) != 9 {
		t.Fatalf("%d rules", len(rule))
	}
	for name, check := range rule {
		t.Run("rule "+name, check)
	}
}
