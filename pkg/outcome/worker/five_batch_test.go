package worker

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// batched is file for a leg whose proof came out of a batch that the anchor took in block section; 0 when it was proven alone.
func (f *five) batched(x *Worker, s store.State, status string, section, proof uint64) *evidence.State {
	f.t.Helper()
	st := f.file(x, s, status, proof)
	var v struct{ Core evidence.Core }
	if err := json.Unmarshal(fileOf(f.t, x, s), &v); err != nil {
		f.t.Fatal(err)
	}
	b := v.Core.Authorization.Batch
	if (b == nil) != (section == 0) {
		f.t.Fatalf("%+v", v.Core.Authorization)
	}
	if b != nil {
		h, err := x.Chains[base].Header(ctx, section)
		if err != nil {
			f.t.Fatal(err)
		}
		if raw, _ := evidence.Header(h); raw != b.Header {
			f.t.Fatal("the section is of another block")
		}
	}
	return st
}

// What a payment proven in a batch is, whether its section was taken with it or before it, and what a proof of the payment alone adds.
func TestBatchPayment(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	for name, c := range map[string]struct {
		role string
		send func(f *five, section, leaf simchain.Call) (in, proof uint64)
	}{
		"in one block": {release.Payments, func(f *five, section, leaf simchain.Call) (uint64, uint64) {
			n := f.s.Calls(at, section, leaf)
			return n, n
		}},
		"with another section behind it": {release.Payments, func(f *five, section, leaf simchain.Call) (uint64, uint64) {
			n := f.s.Calls(at, section, leaf)
			other, _ := f.s.BatchFive(base, f.proof, cfdcTime, level2, 0)
			f.s.Calls(at+1, other)
			return n, n
		}},
		"one after the other": {release.Payments, func(f *five, section, leaf simchain.Call) (uint64, uint64) {
			n := f.s.Calls(at, section)
			return n, f.s.Calls(at+9, leaf)
		}},
		"sent twice": {release.Payments, func(f *five, section, leaf simchain.Call) (uint64, uint64) {
			n := f.s.Calls(at, section)
			proof := f.s.Calls(at+1, leaf)
			f.s.Calls(at+2, section, leaf)
			return n, proof
		}},
		"in two batches, the first without the rules": {release.Payments, func(f *five, section, leaf simchain.Call) (uint64, uint64) {
			first, early := f.s.BatchFive(base, f.proof, cfdcTime, level3, 33)
			f.s.Calls(at, first, early)
			n := f.s.Calls(at+1, section)
			return n, f.s.Calls(at+2, leaf)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, c.role)
			section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 1)
			in, proof := c.send(f, section, leaf)
			f.run(at+100, simchain.RunCfdc)
			f.s.Finish()
			x := f.worker(nil)
			f.batched(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.Executed, in, proof)
		})
	}
}

// A payment that names further approvers has the flag 64 beside 13, and only a batch proves it (STATEMENTS.md 20.4). Its leg is judged like every other,
// whether it ran, did not run, or was proven too late, and the reference verifier takes its evidence.
func TestBatchFurtherApprovers(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	t.Run("proven alone", func(t *testing.T) { // the anchor's own code takes no such proof, so no event without a batch says 77
		f := startFive(t, simchain.ProveCfdc, release.Payments)
		for flags, takes := range map[uint32]bool{1: true, 64 + 1: false} {
			c := f.s.ProofFive(base, f.proof, level2, flags)
			var out hexutil.Bytes
			if err := f.s.RPC.Call(&out, "eth_call", map[string]any{"to": c.To, "data": hexutil.Bytes(c.Data)}, "latest"); (err == nil) != takes {
				t.Errorf("flags %d: %v", flags, err)
			}
		}
	})
	for name, status := range map[string]string{"ran": rules.Executed, "did not run": rules.NotExecuted, "proven too late": rules.NotExecuted} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 64+1)
			in := f.s.Calls(at, section)
			var proof uint64
			if name != "proven too late" {
				proof = f.s.Calls(at+1, leaf)
			}
			if name == "ran" {
				f.run(at+100, simchain.RunCfdc)
			} else {
				f.s.Mine(cfdcEnd+1, 0)
			}
			if proof == 0 {
				in = 0
				f.s.Calls(cfdcEnd+2, leaf)
			}
			f.s.Finish()
			x := f.worker(nil)
			f.batched(x, judge(t, x, f.leg(cfdc, cfdcTime)), status, in, proof)
			var logs []types.Log
			f.s.Do(&logs, "eth_getLogs", map[string]any{"fromBlock": "0x1", "toBlock": "latest", "address": f.anchor, "topics": []any{intentProven}})
			if len(logs) == 0 || recordIn(logs[len(logs)-1]).flags != 77 {
				t.Fatalf("the anchor's record is not the one meant: %+v", logs)
			}
		})
	}
}

// A CONTROL out of a batch.
func TestBatchControl(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	section, leaf := f.s.BatchFive(base, f.proof, cff7Time, level3, 33)
	in := f.s.Calls(at, section)
	proof := f.s.Calls(at+1, leaf)
	f.run(at+5, simchain.ControlCff7)
	f.s.Finish()
	x := f.worker(nil)
	f.batched(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, in, proof)
}

// A leg of a batch that did not run: proven in time, and too late.
func TestBatchNotRun(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]bool{"proven in time": false, "proven too late": true} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 1)
			in := f.s.Calls(1796881705, section)
			proof := uint64(0)
			if !late {
				proof = f.s.Calls(1796881706, leaf)
			}
			f.s.Mine(cfdcEnd+1, 0)
			if late {
				in = 0
				f.s.Calls(cfdcEnd+2, leaf)
			}
			f.s.Finish()
			x := f.worker(nil)
			s := f.batched(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.NotExecuted, in, proof)
			if s == nil || (len(s.Later.Proofs) == 1) != late {
				t.Fatalf("%+v", s)
			}
		})
	}
}

// Nodes that leave the section out of their logs: there is no evidence without it.
func TestBatchSectionHidden(t *testing.T) {
	t.Parallel()
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 1)
	f.s.Calls(1796881705, section)
	f.s.Calls(1796881706, leaf)
	f.run(1796882154, simchain.RunCfdc)
	f.s.Finish()
	f.set(func(m string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return result, nil
		}
		var logs []json.RawMessage
		_ = json.Unmarshal(result, &logs)
		return json.Marshal(slices.DeleteFunc(logs, func(l json.RawMessage) bool {
			var x struct{ Topics []string }
			_ = json.Unmarshal(l, &x)
			return len(x.Topics) == 2 && x.Topics[0] == sectionAccepted.Hex()
		}))
	})
	wantHold(t, judge(t, f.worker(nil), f.leg(cfdc, cfdcTime)), "log_gap")
}

// The time that the anchor took from the batch is the one of the leg, or there is no evidence.
func TestBatchTimeOfTheLeg(t *testing.T) {
	t.Parallel()
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	section, leaf := f.s.BatchFive(base, f.proof, cfdcTime-1, level2, 1)
	f.s.Calls(1796881705, section, leaf)
	f.run(1796882154, simchain.RunCfdc)
	f.s.Finish()
	if s := judge(t, f.worker(nil), f.leg(cfdc, cfdcTime)); s.Phase == store.Built {
		t.Fatalf("%+v", s)
	}
}

// On a chain with one operator the header walk finds the logs of the anchor. A section alone in its block is one of them.
func TestBatchOnAdiri(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	section, leaf := f.s.BatchFive(base, f.proof, cff7Time, level3, 33)
	in := f.s.Calls(at, section)
	proof := f.s.Calls(at+1, leaf)
	f.run(at+5, simchain.ControlCff7)
	f.s.Finish()
	w := &adiriWorld{world: f.world, node: f.s.Provider(5), end: f.s.Head()}
	f.s.Epochs(w.node, chain.Adiri, func(h *types.Header) { h.Nonce = [8]byte{} })
	x := w.worker2017(nil)
	x.Chains[base] = x.Chains[chain.Adiri]
	f.batched(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, in, proof)
}
