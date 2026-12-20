package lights

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

const base = 84532

var ctx = context.Background()

func world(t *testing.T) (*simchain.Sim, *chain.Chain, []*simchain.Provider, release.Row) {
	t.Helper()
	s := simchain.Start(t, base)
	a, b := s.Provider(1), s.Provider(2)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, []chain.Provider{{Operator: "a", URL: a.URL}, {Operator: "b", URL: b.URL}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	list, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	return s, c, []*simchain.Provider{a, b}, list[0].On(base)[0]
}

func final(t *testing.T, c *chain.Chain) *types.Header {
	t.Helper()
	h, err := c.Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// The walk finds what eth_getLogs gives, in one go or in pieces, and a node that leaves a log, a receipt or a header out stops it there.
func TestWalk(t *testing.T) {
	s, c, nodes, row := world(t)
	s.Until(simchain.LastLightDown, true)
	for range 300 { // more than one request of headers
		s.Mine(s.Time()+2, 0)
	}
	s.Finish()
	client := common.HexToAddress(row.LightClient)
	to := final(t, c)
	want, err := c.Logs(ctx, 1, to.Number.Uint64(), []common.Address{client})
	if err != nil || len(want) < 10 {
		t.Fatalf("%d logs, %v", len(want), err)
	}
	walk := func(at Cursor, to *types.Header) (Cursor, []types.Log, error) {
		var got []types.Log
		err := Walk(ctx, c, at, to, []common.Address{client}, func(x Cursor, logs []types.Log) error {
			at, got = x, append(got, logs...)
			return nil
		})
		return at, got, err
	}
	end, got, err := walk(Cursor{}, to)
	if err != nil || !reflect.DeepEqual(got, want) || end.Hash != to.Hash() {
		t.Fatalf("the walk found %d logs of %d, %v", len(got), len(want), err)
	}
	half, err := c.Header(ctx, want[4].BlockNumber)
	if err != nil {
		t.Fatal(err)
	}
	at, first, err := walk(Cursor{}, half)
	if err != nil {
		t.Fatal(err)
	}
	if _, rest, err := walk(at, to); err != nil || !reflect.DeepEqual(append(first, rest...), want) {
		t.Fatalf("in two pieces: %v", err)
	}
	if _, _, err := walk(Cursor{at.Number, common.Hash{1}}, to); !errors.Is(err, ErrGap) {
		t.Fatalf("a cursor on another chain: %v", err)
	}
	fork := types.CopyHeader(to)
	fork.Extra = []byte("fork")
	if at, _, err := walk(Cursor{}, fork); !errors.Is(err, ErrGap) || at.Number >= to.Number.Uint64() {
		t.Fatalf("another final block of this number: %d, %v", at.Number, err)
	}

	hidden := want[4]
	lies := map[string]simchain.Edit{
		"a log left out": simchain.Dropping(func(a common.Address, topics []common.Hash) bool {
			return a == client && topics[1] == hidden.Topics[1]
		}),
		"receipts that do not come": func(method string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if method == "eth_getBlockReceipts" || method == "eth_getTransactionReceipt" {
				return nil, errors.New("pruned")
			}
			return r, nil
		},
		"a header that does not come": func(method string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if method == "eth_getBlockByNumber" && string(p[0]) == `"`+hexutil.EncodeUint64(hidden.BlockNumber)+`"` {
				return json.RawMessage("null"), nil
			}
			return r, nil
		},
		"a header without its filter": func(method string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if method != "eth_getBlockByNumber" {
				return r, nil
			}
			var b map[string]any
			_ = json.Unmarshal(r, &b)
			b["logsBloom"] = hexutil.Bytes(make([]byte, 256))
			var h types.Header
			raw, _ := json.Marshal(b)
			_ = json.Unmarshal(raw, &h)
			b["hash"] = h.Hash()
			return json.Marshal(b)
		},
	}
	for name, lie := range lies {
		for _, n := range nodes {
			n.Set(lie)
		}
		at, got, err := walk(Cursor{}, to)
		for _, n := range nodes {
			n.Set(nil)
		}
		if !errors.Is(err, ErrGap) {
			t.Errorf("%s: %v", name, err)
		}
		if at.Number >= hidden.BlockNumber || len(got) > 4 {
			t.Errorf("%s: the cursor went past it, to %d", name, at.Number)
		}
	}
}

func events(t *testing.T, c *chain.Chain, row release.Row) ([]types.Log, []rules.HeaderEvent, [][]byte) {
	t.Helper()
	logs, err := c.Logs(ctx, 1, final(t, c).Number.Uint64(), []common.Address{common.HexToAddress(row.LightClient)})
	if err != nil {
		t.Fatal(err)
	}
	var kept []types.Log
	var out []rules.HeaderEvent
	var raws [][]byte
	for _, l := range logs {
		raw, err := c.Transaction(ctx, l.TxHash)
		if err != nil {
			t.Fatal(err)
		}
		e, ok, err := Event(l, raw)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			kept, out, raws = append(kept, l), append(out, e), append(raws, raw)
		}
	}
	return kept, out, raws
}

// A header that came through another contract: its event has no call, and its proofs are found in the call data or in the trace, and judged.
func TestHop(t *testing.T) {
	s, c, nodes, row := world(t)
	s.Until(simchain.HeaderCfdc, false)
	tx := s.Find(simchain.HeaderCfdc)
	via := common.Address{0xaa}
	v, ok := arguments(tx.Input[4:])
	if !ok {
		t.Fatal("the call data of the history cannot be read")
	}
	padded, err := threeBytes.Pack(v[0], append(append([]byte{}, v[1]...), 1, 2, 3), append(append([]byte{}, v[2]...), 9))
	if err != nil {
		t.Fatal(err)
	}
	broken := append([]byte{}, v[1]...)
	broken[100] ^= 1
	decoy, err := threeBytes.Pack(v[0], broken, v[2])
	if err != nil {
		t.Fatal(err)
	}
	brokenB := append([]byte{}, v[2]...)
	brokenB[200] ^= 1
	decoyB, err := threeBytes.Pack(v[0], v[1], brokenB)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]rules.Step{}
	for name, x := range map[string]struct {
		code []byte
		call simchain.Call
	}{
		"call data": {simchain.Forwarder, simchain.Through(via, *tx.To, tx.Input)},
		"trace":     {simchain.Hider, simchain.Hidden(via, *tx.To, tx.Input)},
		"padded":    {simchain.Forwarder, simchain.Through(via, *tx.To, append(append([]byte{}, selUpdate...), padded...))},
		// proofs that fail stand in the call data, at an odd offset, and the true ones only in the trace
		"decoy":   {simchain.Hider, simchain.Hidden(via, *tx.To, append(append(append([]byte{}, tx.Input...), 0), not(append(append([]byte{}, selUpdate...), decoy...))...))},
		"decoy B": {simchain.Hider, simchain.Hidden(via, *tx.To, append(append(append([]byte{}, tx.Input...), 0), not(append(append([]byte{}, selUpdate...), decoyB...))...))},
	} {
		t.Run(name, func(t *testing.T) {
			var snapshot hexutil.Uint64
			s.Do(&snapshot, "evm_snapshot")
			defer s.Do(nil, "evm_revert", snapshot)
			s.Code(via, x.code)
			s.Calls(tx.Time, x.call)
			s.Finish()
			logs, es, raws := events(t, c, row)
			n := len(es) - 1
			if es[n].Call != nil || es[n-1].Call == nil {
				t.Fatal("a call through another contract passes for a direct one, or the other way round")
			}
			h, err := HopOf(ctx, c, row, es[n-1].To, es[n], logs[n].TxHash, raws[n])
			if err != nil || h == nil {
				t.Fatalf("no hop: %v", err)
			}
			seen[name] = h.Steps[0]
			if h, err := HopOf(ctx, c, row, es[n-2].To, es[n], logs[n].TxHash, raws[n]); h != nil || err != nil {
				t.Fatalf("a hop from another header: %v %v", h, err)
			}
		})
	}
	for name, st := range seen {
		if !reflect.DeepEqual(st, seen["call data"]) {
			t.Errorf("%s gave another hop", name)
		}
	}
	// One provider that calls a proof good, or bad, changes nothing alone.
	s.Code(via, simchain.Forwarder)
	s.Calls(tx.Time, simchain.Through(via, *tx.To, tx.Input))
	s.Finish()
	logs, es, raws := events(t, c, row)
	n := len(es) - 1
	nodes[1].Set(func(method string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if method == "eth_call" {
			return nil, errors.New("execution reverted")
		}
		return r, nil
	})
	if _, err := HopOf(ctx, c, row, es[n-1].To, es[n], logs[n].TxHash, raws[n]); !errors.Is(err, chain.ErrDisagree) {
		t.Fatalf("a provider that lies about a proof: %v", err)
	}

	// What the first provider's trace shows could not be judged. That is not the same as no proof, and it does not hide what the next trace shows.
	raw, calls, fail := []byte{0}, 0, 1 // of the transaction: it shows nothing
	nodes[1].Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_call" {
			if calls++; calls <= fail {
				return nil, errors.New("busy")
			}
		}
		return r, nil
	})
	if h, err := HopOf(ctx, c, row, es[n-1].To, es[n], logs[n].TxHash, raw); err != nil || h == nil || calls != 3 {
		t.Errorf("the second trace shows the proof: %v %v", h, err)
	}
	fail = 1 << 20
	if h, err := HopOf(ctx, c, row, es[n-1].To, es[n], logs[n].TxHash, raw); err == nil || h != nil {
		t.Errorf("a proof that nobody could judge: %v %v", h, err)
	}
}

func not(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = ^b[i]
	}
	return out
}

// A call with anything after its arguments, or to another contract, is not direct.
func TestDirect(t *testing.T) {
	s, _, _, _ := world(t)
	tx := s.Find(simchain.HeaderCfdc)
	one := func(to common.Address, data []byte) *rules.Call {
		raw, err := types.NewTx(&types.DynamicFeeTx{To: &to, Data: data, V: common.Big0, R: common.Big1, S: common.Big1}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		c, err := directCall(*tx.To, raw)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if one(*tx.To, tx.Input) == nil {
		t.Fatal("the direct call is not found")
	}
	if one(*tx.To, append(append([]byte{}, tx.Input...), 0)) != nil || one(*tx.To, tx.Input[:len(tx.Input)-1]) != nil || one(common.Address{1}, tx.Input) != nil {
		t.Fatal("another call passes for a direct one")
	}
}
