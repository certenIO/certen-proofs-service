package chain_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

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

	// One node alone does not say what is final.
	bad.Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
			time.Sleep(300 * time.Millisecond) // the other one has answered by then
			return nil, errors.New("not supported")
		}
		return r, nil
	})
	if _, err := c.Final(ctx); !errors.Is(err, chain.ErrTooFew) {
		t.Errorf("one node says what is final: %v", err)
	}
	// Nodes that do not mind the range give logs that would be read twice.
	all := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		var out json.RawMessage
		return out, s.RPC.Call(&out, m, map[string]any{"fromBlock": "0x0", "toBlock": "latest", "address": s.Kernel})
	}
	bad.Set(all)
	good.Set(all)
	if l, err := c.Logs(ctx, s.Head()-1, s.Head(), []common.Address{s.Kernel}); err == nil {
		t.Errorf("%d logs of blocks that nobody asked for", len(l))
	}
	bad.Set(nil)
	good.Set(nil)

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

// Two that answer are enough: a third that hangs, lies or stands still costs a moment, and an answer that cannot be right is asked of others.
func TestThreeProviders(t *testing.T) {
	s := simchain.Start(t, base)
	s.Until(simchain.DeployKernel, true)
	s.Finish()
	var list []chain.Provider
	var nodes []*simchain.Provider
	for i, name := range []string{"a", "b", "c"} {
		nodes = append(nodes, s.Provider(i+1))
		list = append(list, chain.Provider{Operator: name, URL: nodes[i].URL})
	}
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, list)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	logs := func() (int, error) {
		l, err := c.Logs(ctx, 1, s.Head(), []common.Address{s.Kernel})
		return len(l), err
	}
	want, err := logs()
	if err != nil || want == 0 || nodes[2].Asked.Load() != 0 {
		t.Fatalf("%d logs, %v, and the third node was asked %d times", want, err, nodes[2].Asked.Load())
	}
	hang := make(chan struct{})
	defer close(hang)
	nodes[0].Set(func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
		<-hang
		return nil, errors.New("late")
	})
	began := time.Now()
	if n, err := logs(); err != nil || n != want || time.Since(began) > 20*time.Second {
		t.Fatalf("%d logs, %v after %s: one node that hangs holds up the two that answer", n, err, time.Since(began))
	}
	asked := nodes[0].Asked.Load()
	newest, err := c.Newest(ctx, &types.Header{Number: new(big.Int)})
	if err != nil || newest.Number.Uint64() != s.Head() {
		t.Fatal(newest, err)
	}
	if n := nodes[0].Asked.Load(); n != asked {
		t.Fatalf("the node that hangs is asked again, %d times", n-asked)
	}
	// Seen from a final block that is after the newest one, or too far before it, the newest block cannot be.
	for _, n := range []uint64{s.Head() + 1, 1<<64 - 1 - 54_000 + s.Head()} {
		if _, err := c.Newest(ctx, &types.Header{Number: new(big.Int).SetUint64(n)}); !errors.Is(err, chain.ErrTooFew) {
			t.Fatalf("the newest block before block %d: %v", n, err)
		}
	}
	far := func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"latest"` {
			return change(m, func(b map[string]any) { b["number"] = "0x1520"; rehash(b) })(m, p, r) // 5,408
		}
		return r, nil
	}
	nodes[1].Set(far)
	nodes[2].Set(far)
	if _, err := c.Newest(ctx, &types.Header{Number: big.NewInt(1)}); !errors.Is(err, chain.ErrTooFew) {
		t.Fatalf("a newest block 5,407 after the final one: %v", err)
	}
	twice := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var l []json.RawMessage
		if m != "eth_getLogs" || json.Unmarshal(r, &l) != nil || len(l) == 0 {
			return r, nil
		}
		return json.Marshal(append(l, l[0]))
	}
	nodes[1].Set(twice)
	nodes[2].Set(twice)
	if _, err := logs(); !errors.Is(err, chain.ErrTooFew) {
		t.Fatalf("a log that is there twice: %v", err)
	}
	nodes[1].Set(nil)
	nodes[2].Set(nil)
	c.Turn()
	c.Turn() // the first node is the first again
	hidden := simchain.Dropping(func(common.Address, []common.Hash) bool { return true })
	nodes[0].Set(hidden)
	if _, err := logs(); !errors.Is(err, chain.ErrDisagree) {
		t.Fatalf("one of two lies: %v", err)
	}
	if n, err := logs(); err != nil || n != want {
		t.Fatalf("the two others: %d, %v", n, err)
	}
	// Two lie alike. They are believed, until somebody sees that it cannot be.
	nodes[1].Set(hidden)
	nodes[2].Set(nil)
	for range 3 {
		if n, err := logs(); err == nil && n == 0 {
			c.Turn()
			if _, err := logs(); !errors.Is(err, chain.ErrDisagree) {
				t.Fatalf("after the turn: %v", err)
			}
			return
		}
	}
	t.Fatal("the two were not asked together")
}

// busy is the answer of a free node that has had enough questions for a moment.
type busy struct{}

func (busy) Error() string  { return "request rate exceeded" }
func (busy) ErrorCode() int { return -32005 }

// A node that is busy is asked again for a trace, and where one node's trace does not have it the other one is asked.
func TestTraceOfAnotherNode(t *testing.T) {
	s := simchain.Start(t, base)
	s.Until(simchain.DeployKernel, true)
	tx := s.Find(simchain.DeployKernel)
	one, two := s.Provider(1), s.Provider(2)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, []chain.Provider{{Operator: "a", URL: one.URL}, {Operator: "b", URL: two.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	read := func(to common.Address) (got chain.Frame, err error) {
		err = c.Trace(ctx, tx.Hash, []common.Address{to}, func() func(chain.Frame) (bool, error) {
			return func(x chain.Frame) (bool, error) { got = x; return true, nil }
		})
		return got, err
	}
	if f, err := read(*tx.To); err != nil || !bytes.Equal(f.Input, tx.Input) || f.To != *tx.To {
		t.Fatal(f.To, len(f.Input), err)
	}
	if _, err := read(common.Address{1}); !errors.Is(err, chain.ErrNotThere) {
		t.Error(err)
	}
	n := 0
	none := func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
		return nil, errors.New("no such method")
	}
	one.Set(none)
	two.Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if n++; n == 1 {
			return nil, busy{}
		}
		return r, nil
	})
	if f, err := read(*tx.To); err != nil || n != 2 || !bytes.Equal(f.Input, tx.Input) {
		t.Errorf("after %d questions: %d bytes, %v", n, len(f.Input), err)
	}
	two.Set(none)
	if _, err := read(*tx.To); err == nil || errors.Is(err, chain.ErrNotThere) {
		t.Errorf("no node gave a trace: %v", err)
	}
}

// An address has code, or none, or the node does not know.
func TestCode(t *testing.T) {
	s := simchain.Start(t, base)
	s.Until(simchain.DeployKernel, true)
	made := s.Find(simchain.DeployKernel)
	one, two := s.Provider(1), s.Provider(2)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, []chain.Provider{{Operator: "a", URL: one.URL}, {Operator: "b", URL: two.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for a, want := range map[common.Address]bool{s.Kernel: true, *made.To: true, {1, 2, 3}: false} {
		if got, err := c.Code(ctx, a, s.Head()); err != nil || got != want {
			t.Errorf("%s: %v %v", a, got, err)
		}
	}
	if got, err := c.Code(ctx, s.Kernel, 1); err != nil || got {
		t.Errorf("before it was made: %v %v", got, err)
	}
	for _, answer := range []string{"null", `"0x"`} { // one node alone decides nothing, and no answer is not `no code`
		one.Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getCode" {
				return json.RawMessage(answer), nil
			}
			return r, nil
		})
		if _, err := c.Code(ctx, s.Kernel, s.Head()); err == nil {
			t.Errorf("a node says %s", answer)
		}
	}
	two.Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getCode" {
			return json.RawMessage("null"), nil
		}
		return r, nil
	})
	one.Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getCode" {
			return json.RawMessage("null"), nil
		}
		return r, nil
	})
	if _, err := c.Code(ctx, s.Kernel, s.Head()); !errors.Is(err, chain.ErrTooFew) {
		t.Error(err)
	}
}

// A node whose final block lies days back (zan on Base, seen 2026-12-20) moves nothing while enough others are up to date. When none is, the chain
// stands still at the newest block that enough of them call final.
func TestFinalBlockOfANodeThatIsFarBehind(t *testing.T) {
	s := simchain.Start(t, base)
	s.Finish()
	old := s.Head()
	now := uint64(time.Now().Unix())
	fresh := s.Mine(now-3600, 0)
	s.Mine(now-60, 0)
	s.Mine(now-30, 0)
	var list []chain.Provider
	says := map[string]uint64{}
	var asked [3]atomic.Int64
	for i, name := range []string{"a", "b", "c"} {
		p := s.Provider(i + 1)
		list = append(list, chain.Provider{Operator: name, URL: p.URL})
		p.Set(func(m string, params []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getBlockByNumber" && string(params[0]) == `"finalized"` {
				asked[i].Add(1)
				s.Do(&r, m, hexutil.Uint64(says[name]), false)
			}
			return r, nil
		})
	}
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: s.BlockHash(0)}, list)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, x := range []struct{ a, b, c, want uint64 }{
		{fresh + 1, fresh, 1, fresh}, {1, fresh, fresh + 1, fresh}, {fresh, 1, fresh + 1, fresh}, // one far behind
		{1, old, fresh, old}, {1, 1, fresh, 1}, {old - 1, old, 1, old - 1}, // too few are up to date: two must say it
	} {
		says["a"], says["b"], says["c"] = x.a, x.b, x.c
		if h, err := c.Final(ctx); err != nil || h.Number.Uint64() != x.want {
			t.Errorf("%+v: %v", x, err)
		}
	}
	says["a"], says["b"] = fresh, fresh
	before := asked[2].Load()
	if _, err := c.Final(ctx); err != nil || asked[2].Load() != before {
		t.Errorf("a third node was asked while two were up to date: %v", err)
	}
}
