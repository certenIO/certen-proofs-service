package chain_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

const base = 84532

var ctx = context.Background()

func TestDial(t *testing.T) {
	pin := &chain.Pin{Hash: common.Hash{1}}
	p := func(operator, url string) chain.Provider { return chain.Provider{Operator: operator, URL: url} }
	for name, x := range map[string]struct {
		id   uint64
		pin  *chain.Pin
		list []chain.Provider
		ok   bool
	}{
		"two operators":              {base, pin, []chain.Provider{p("a", "http://a.test"), p("b", "http://b.test")}, true},
		"one operator":               {base, pin, []chain.Provider{p("a", "http://a.test")}, false},
		"one operator at two places": {base, pin, []chain.Provider{p("a", "http://a.test"), p("a", "http://b.test")}, false},
		"one host with two names":    {base, pin, []chain.Provider{p("a", "http://a.test/1"), p("b", "http://A.test:99/2")}, false},
		"no operator":                {base, pin, []chain.Provider{p("a", "http://a.test"), p("", "http://b.test")}, false},
		"no pin":                     {base, nil, []chain.Provider{p("a", "http://a.test"), p("b", "http://b.test")}, false},
		"not served":                 {1, pin, []chain.Provider{p("a", "http://a.test"), p("b", "http://b.test")}, false},
		"Adiri, one node":            {chain.Adiri, nil, []chain.Provider{p("a", "http://a.test")}, true},
		"Adiri, none":                {chain.Adiri, nil, nil, false},
	} {
		c, err := chain.Dial(ctx, x.id, x.pin, x.list)
		if (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			c.Close()
		}
	}
}

func change(method string, f func(map[string]any)) simchain.Edit {
	return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != method || string(r) == "null" {
			return r, nil
		}
		var v map[string]any
		if err := json.Unmarshal(r, &v); err != nil {
			return nil, err
		}
		f(v)
		return json.Marshal(v)
	}
}

// rehash gives a changed header the hash that fits, as a careful liar does.
func rehash(b map[string]any) {
	var h types.Header
	raw, _ := json.Marshal(b)
	_ = json.Unmarshal(raw, &h)
	b["hash"] = h.Hash()
}

// One provider that lies, lags, prunes or is down holds an answer or changes nothing. It never changes the answer.
func TestOneBadProvider(t *testing.T) {
	s := simchain.Start(t, base)
	s.Until(simchain.DeployKernel, true)
	s.Finish()
	s.Finish()
	good, bad := s.Provider(1), s.Provider(2)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, []chain.Provider{{Operator: "bad", URL: bad.URL}, {Operator: "good", URL: good.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	type facts struct {
		Final  common.Hash
		Header common.Hash
		Logs   []types.Log
		Block  int
		State  string
	}
	want := map[common.Address][]common.Hash{s.Kernel: {{31: 1}, {31: 2}, {31: 6}}}
	read := func() (f facts, err error) {
		if err = c.CheckPin(ctx); err != nil {
			return
		}
		final, err := c.Final(ctx)
		if err != nil {
			return
		}
		f.Final = final.Hash()
		h, err := c.Header(ctx, final.Number.Uint64()-1)
		if err != nil {
			return
		}
		f.Header = h.Hash()
		if f.Logs, err = c.Logs(ctx, 1, final.Number.Uint64(), []common.Address{s.Kernel}); err != nil {
			return
		}
		b, err := c.Block(ctx, final)
		if err != nil {
			return
		}
		f.Block = len(b.Txs)
		st, err := c.StateAt(ctx, final, want)
		if err != nil {
			return
		}
		v, nodes, err := st.Read(want)
		f.State = fmt.Sprint(v[s.Kernel].Slots[common.Hash{31: 2}], len(nodes))
		return
	}
	truth, err := read()
	if err != nil || len(truth.Logs) != 2 || truth.State == "" {
		t.Fatalf("%+v %v", truth, err)
	}
	fail := func(methods ...string) simchain.Edit {
		return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			for _, x := range methods {
				if m == x {
					return nil, errors.New("missing trie node")
				}
			}
			return r, nil
		}
	}
	for _, x := range []struct {
		name string
		edit simchain.Edit
		want error // nil: the true answer
	}{
		{"another chain id", func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_chainId" {
				return json.RawMessage(`"0x1"`), nil
			}
			return r, nil
		}, chain.ErrDisagree},
		{"another time in a header", change("eth_getBlockByNumber", func(b map[string]any) { b["timestamp"] = "0x1"; rehash(b) }), chain.ErrDisagree},
		{"a header under a false hash", change("eth_getBlockByNumber", func(b map[string]any) { b["timestamp"] = "0x1" }), chain.ErrTooFew},
		{"hides the logs", simchain.Dropping(func(common.Address, []common.Hash) bool { return true }), chain.ErrDisagree},
		{"prunes logs", fail("eth_getLogs"), chain.ErrTooFew},
		{"prunes state", fail("eth_getProof"), nil},
		{"has no receipts", fail("eth_getBlockReceipts", "eth_getTransactionReceipt"), nil},
		{"lags", func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getBlockByNumber" && len(p) > 0 && string(p[0]) == `"finalized"` {
				var out json.RawMessage
				err := s.RPC.Call(&out, m, hexutil.Uint64(s.Head()-3), false) // anvil changes the state of earlier blocks when it sets balances
				return out, err
			}
			return r, nil
		}, errors.New("an older final block")},
		{"runs ahead", func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getBlockByNumber" && len(p) > 0 && string(p[0]) == `"finalized"` {
				var out json.RawMessage
				err := s.RPC.Call(&out, m, "latest", false)
				return out, err
			}
			return r, nil
		}, nil},
		{"another state", change("eth_getProof", func(p map[string]any) { p["accountProof"] = []string{"0xc0"} }), nil},
	} {
		bad.Set(x.edit)
		got, err := read()
		bad.Set(nil)
		switch {
		case x.name == "lags":
			if err == nil && got.Final == truth.Final || err != nil {
				t.Errorf("%s: %v", x.name, err)
			}
		case x.want == nil && (err != nil || !reflect.DeepEqual(got, truth)):
			t.Errorf("%s: %+v %v", x.name, got, err)
		case x.want != nil && !errors.Is(err, x.want):
			t.Errorf("%s: %v", x.name, err)
		}
	}

	// A reset chain is refused even when all nodes agree on it.
	other, err := chain.Dial(ctx, base, &chain.Pin{Number: 1, Hash: s.BlockHash(0)}, []chain.Provider{{Operator: "bad", URL: bad.URL}, {Operator: "good", URL: good.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.CheckPin(ctx); !errors.Is(err, chain.ErrReset) {
		t.Errorf("another chain: %v", err)
	}
}
