package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// C07-A9, T-213: what storage slots held after the block in which a leg ran. Only a proof from the state root of that block gives a value.
func TestWhatSlotsHeldAfterTheBlockOfALeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.DeployKernel, true)
	at, slot, never, nobody := w.s.Kernel, common.Hash{30: 7, 31: 1}, common.Hash{30: 7, 31: 2}, common.Address{19: 0x77}
	set := func(v common.Hash) { w.s.Do(nil, "anvil_setStorageAt", at, slot, v) }
	set(common.Hash{31: 5})
	ran := w.s.Mine(w.s.Time()+10, 0)
	w.s.Mine(w.s.Time()+10, 0)
	set(common.Hash{31: 6}) // afterwards it holds something else
	w.s.Finish()
	w.s.Finish()
	x := w.worker(nil)
	core, none := "0x"+strings.Repeat("c0", 32), "0x"+strings.Repeat("c1", 32)
	k := store.Key{ChainID: base, Kernel: strings.ToLower(at.Hex()), Kind: 1, TxHash: "0x" + strings.Repeat("ab", 32)}
	is := store.State{Phase: store.Verified, Status: "executed", Block: ran, BlockHash: w.s.BlockHash(ran).Hex(), Evidence: core, File: core}
	put := func(s store.State) {
		t.Helper()
		if err := errors.Join(x.Store.PutFile(ctx, s.File, []byte(s.File)), x.Store.AddLeg(ctx, store.Leg{Key: k, Operators: 2}), x.Store.PutStates(ctx, map[store.Key]store.State{k: s})); err != nil {
			t.Fatal(err)
		}
	}
	put(is)
	want := map[common.Address][]common.Hash{at: {slot, never}, nobody: {slot}}
	truth := func(name string) {
		t.Helper()
		b, got, err := x.Slots(ctx, core, k, want)
		if err != nil || b.Hash != is.BlockHash || got[at][slot] != (common.Hash{31: 5}) || len(got[at]) != 2 || got[at][never] != (common.Hash{}) || len(got[nobody]) != 1 || got[nobody][slot] != (common.Hash{}) {
			t.Errorf("%s: %v %v %v", name, b, got, err)
		}
	}
	nothing := func(name string, absent bool) {
		t.Helper()
		if _, got, err := x.Slots(ctx, core, k, want); err == nil || errors.Is(err, store.ErrAbsent) != absent || len(got) != 0 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	keep := func(raw []byte) { // in place of whatever is kept
		t.Helper()
		was := ""
		if old, err := x.Store.SlotProof(ctx, core); err == nil {
			was = evidence.Hash(old)
		}
		if err := x.Store.PutSlotProof(ctx, core, was, raw); err != nil {
			t.Fatal(err)
		}
	}
	forget := func() { // the proof that is kept: without it the nodes are asked
		t.Helper()
		keep([]byte("{}"))
	}
	truth("honest nodes")
	kept := func() []byte {
		t.Helper()
		raw, err := x.Store.SlotProof(ctx, core)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	whole := kept()

	proof := func(change func(map[string]any)) simchain.Edit {
		return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getProof" {
				return r, nil
			}
			var v map[string]any
			if err := json.Unmarshal(r, &v); err != nil {
				return nil, err
			}
			change(v)
			return json.Marshal(v)
		}
	}
	first := func(v map[string]any) map[string]any { return v["storageProof"].([]any)[0].(map[string]any) }
	for name, lie := range map[string]simchain.Edit{
		"has forgotten the state": func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getProof" {
				return nil, errors.New("missing trie node")
			}
			return r, nil
		},
		"says the slot is not there": proof(func(v map[string]any) { first(v)["value"], first(v)["proof"] = "0x0", []any{} }),
		"changes a node": proof(func(v map[string]any) {
			l := first(v)["proof"].([]any)
			s := l[len(l)-1].(string)
			l[len(l)-1] = s[:len(s)-2] + "06"
		}),
		"says there is no account": proof(func(v map[string]any) { v["accountProof"] = []any{} }),
		"gives the state of now": func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getProof" {
				return r, nil
			}
			var a common.Address
			var s []common.Hash
			var out json.RawMessage
			_ = json.Unmarshal(p[0], &a)
			_ = json.Unmarshal(p[1], &s)
			return out, w.s.RPC.CallContext(ctx, &out, "eth_getProof", a, s, "latest")
		},
	} {
		forget()
		w.nodes[0].Set(lie)
		truth("one node " + name)
		if !bytes.Equal(kept(), whole) {
			t.Errorf("one node %s: another proof is kept", name)
		}
		forget()
		w.nodes[1].Set(lie)
		nothing("both nodes: it "+name, false)
		w.nodes[0].Set(nil)
		w.nodes[1].Set(nil)
		truth("asked again, after: it " + name) // nothing of the lie stays
	}

	// What was proven once stays proven when no node has the state any more. A kept proof that does not hold is made again, and never answers.
	gone := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			return nil, errors.New("missing trie node")
		}
		return r, nil
	}
	pruned := func(e simchain.Edit) { w.nodes[0].Set(e); w.nodes[1].Set(e) }
	pruned(gone)
	truth("the nodes have forgotten the state")
	all := want
	want = map[common.Address][]common.Hash{at: {}}
	for i := range 64 { // of so many, some need a node that is not kept
		want[at] = append(want[at], common.Hash{5, 31: byte(i)})
	}
	nothing("a slot that was not asked before", false)
	if !bytes.Equal(kept(), whole) {
		t.Error("a question without an answer has changed the kept proof")
	}
	want = all
	var spoilt evidence.Slots
	if err := json.Unmarshal(whole, &spoilt); err != nil {
		t.Fatal(err)
	}
	spoilt.Nodes = spoilt.Nodes[1:]
	raw, err := evidence.Bytes(&spoilt)
	if err != nil {
		t.Fatal(err)
	}
	keep(raw)
	nothing("a node of the kept proof is lost", false)
	pruned(nil)
	truth("and it is made again")
	if !bytes.Equal(kept(), whole) {
		t.Error("it is another proof")
	}
	var good evidence.Slots
	if err := json.Unmarshal(whole, &good); err != nil {
		t.Fatal(err)
	}
	for i := range good.Nodes { // the next question is about a slot that is not named yet, and does not bring the lost node back
		one := good
		one.Nodes = slices.Delete(slices.Clone(good.Nodes), i, i+1)
		raw, err := evidence.Bytes(&one)
		if err != nil {
			t.Fatal(err)
		}
		keep(raw)
		if _, got, err := x.Slots(ctx, core, k, map[common.Address][]common.Hash{nobody: {never}}); err != nil || len(got[nobody]) != 1 || got[nobody][never] != (common.Hash{}) {
			t.Fatalf("node %d of the kept proof is lost, and another slot is asked: %v %v", i, got, err)
		}
	}
	keep(whole)
	pruned(gone)
	want = map[common.Address][]common.Hash{at: {{31: 9}, slot, slot}} // the nodes that are kept show this one too, and then the file has to name it
	if _, got, err := x.Slots(ctx, core, k, want); err != nil || got[at][slot] != (common.Hash{31: 5}) {
		t.Fatal(got, err)
	}
	want = all
	truth("those of before are still there beside a further one")
	pruned(nil)
	var both evidence.Slots
	if err := json.Unmarshal(kept(), &both); err != nil || len(both.Accounts) != 2 || len(both.Accounts[0].Slots)+len(both.Accounts[1].Slots) != 4 || both.Core != core {
		t.Fatalf("%+v %v", both, err)
	}
	many := map[common.Address][]common.Hash{at: {}}
	for i := range mostSlots {
		many[at] = append(many[at], common.Hash{1, 28: byte(i >> 8), 31: byte(i)})
	}
	before := kept()
	if _, got, err := x.Slots(ctx, core, k, many); err != nil || len(got[at]) != mostSlots {
		t.Fatal("more than a file takes are answered all the same: ", err)
	}
	if !bytes.Equal(kept(), before) {
		t.Fatal("the proofs of before have gone")
	}
	forget()

	// The evidence decides which block it is, and which leg.
	other := is
	other.BlockHash = w.s.BlockHash(ran - 1).Hex()
	put(other)
	nothing("the chain has another block there", false)
	for name, s := range map[string]store.State{
		"not verified yet": {Phase: store.Built, Status: "executed", Block: ran, BlockHash: is.BlockHash, Evidence: core, File: core},
		"another core":     {Phase: store.Verified, Status: "executed", Block: ran, BlockHash: is.BlockHash, Evidence: none, File: none},
		"it did not run":   {Phase: store.Verified, Status: "not_executed", Block: ran, BlockHash: is.BlockHash, Evidence: core, File: core},
	} {
		put(s)
		nothing(name, true)
	}
	put(is)
	k.TxHash = none
	nothing("a leg nobody knows", true)
	other = is
	other.Evidence, other.File = none, none
	put(other)
	nothing("another leg that ran, with evidence of its own", true)
}
