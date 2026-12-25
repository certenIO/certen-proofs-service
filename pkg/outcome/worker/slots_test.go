package worker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// C07-A9, T-213: what storage slots held after the block in which a leg ran. Only a proof from the state root of that block gives a value.
func TestWhatSlotsHeldAfterTheBlockOfALeg(t *testing.T) {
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
	truth("honest nodes")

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
		w.nodes[0].Set(lie)
		truth("one node " + name)
		w.nodes[1].Set(lie)
		nothing("both nodes: it "+name, false)
		w.nodes[0].Set(nil)
		w.nodes[1].Set(nil)
		truth("asked again, after: it " + name) // nothing of the lie stays
	}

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
