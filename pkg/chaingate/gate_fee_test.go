package chaingate

import (
	"context"
	"encoding/json"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

func (n *node) balance(of, at interface{}) *big.Int {
	var b hexutil.Big
	if err := json.Unmarshal(n.do("eth_getBalance", of, at), &b); err != nil {
		n.t.Fatal(err)
	}
	return b.ToInt()
}

// spoil changes members of every receipt; nil takes one out.
func spoil(change map[string]interface{}) lie {
	return func(m string, _ []json.RawMessage, honest json.RawMessage) string {
		if m != "eth_getTransactionReceipt" || string(honest) == "null" {
			return ""
		}
		var x map[string]interface{}
		_ = json.Unmarshal(honest, &x)
		for k, v := range change {
			if x[k] = v; v == nil {
				delete(x, k)
			}
		}
		b, _ := json.Marshal(x)
		return `"result":` + string(b)
	}
}

// What an order says it cost is what left the key, and it says so as soon as it shows the gas used.
func TestFeeIsWhatTheKeyPaid(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	before := n.balance(r.from["relayer"], "latest")
	g, _ := r.open(nil)
	if o := place(t, g, order("a", 1)); o.FeeWei != "" || o.Unknown != "" {
		t.Fatalf("a fee before it was mined: %+v", o)
	}
	o := until(t, g, "a", "mined", func(o *Order) bool { return o.GasUsed > 0 })
	paid := new(big.Int).Sub(before, n.balance(r.from["relayer"], "latest"))
	if paid.Sign() <= 0 || o.FeeWei != paid.String() || o.Unknown != "" {
		t.Fatalf("it says %q %q; the key paid %s", o.FeeWei, o.Unknown, paid)
	}
	o = until(t, g, "a", "final", is(Final))
	if o.FeeWei != paid.String() {
		t.Fatalf("when final it says %q", o.FeeWei)
	}
	var receipt struct{ EffectiveGasPrice hexutil.Big }
	if err := json.Unmarshal(n.do("eth_getTransactionReceipt", o.TxHash), &receipt); err != nil {
		t.Fatal(err)
	}
	var answer map[string]interface{} // what a caller reads
	b, _ := json.Marshal(o)
	_ = json.Unmarshal(b, &answer)
	if answer["gasPriceWei"] != receipt.EffectiveGasPrice.ToInt().String() || answer["l1FeeWei"] != "0" || answer["feeWei"] != paid.String() ||
		answer["feeUnknown"] != nil || answer["success"] != true || answer["block"] == nil {
		t.Fatalf("%s", b)
	}
}

// A cost two providers do not give is named as unknown; it holds nothing up, and is asked for again while the order is open.
func TestUnknownFee(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "4")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, spoil(map[string]interface{}{"effectiveGasPrice": nil}))
	r.rpcs(n.urls()[0], p.url)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	o := until(t, g, "a", "mined", func(o *Order) bool { return o.GasUsed > 0 })
	if o.State != Mined || o.FeeWei != "" || !strings.Contains(o.Unknown, "1 of 2 providers") {
		t.Fatalf("%s %q %q", o.State, o.FeeWei, o.Unknown)
	}
	p.set(nil)
	known := until(t, g, "a", "priced", func(o *Order) bool { return o.FeeWei != "" })
	if known.Unknown != "" || known.State != Mined {
		t.Fatalf("not asked for while it was open, or known and unknown: %s %q", known.State, known.Unknown)
	}
	p.set(spoil(map[string]interface{}{"effectiveGasPrice": "0x1"})) // a cost that was agreed for this block stays
	if o := until(t, g, "a", "final", is(Final)); o.FeeWei != known.FeeWei || o.Unknown != "" {
		t.Fatalf("%q %q", o.FeeWei, o.Unknown)
	}
	place(t, g, order("b", 2))
	if o := until(t, g, "b", "final", is(Final)); o.FeeWei != "" || !strings.Contains(o.Unknown, "disagree") {
		t.Fatalf("two providers disagree: %q %q", o.FeeWei, o.Unknown)
	}
}

// The order became final while its cost was unknown: the gate goes on asking, also after a restart, and other orders go on.
func TestCostIsAskedForAfterFinal(t *testing.T) {
	for _, why := range []string{"one is down", "one says another price", "until a restart"} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
			r := newRig(t, n, "relayer")
			noPrice := spoil(map[string]interface{}{"effectiveGasPrice": nil})
			p, q := startProxy(t, n, 2, nil), startProxy(t, n, 3, noPrice)
			r.rpcs(n.urls()[0], p.url, q.url)
			bad := answer("eth_getTransactionReceipt", `"error":{"code":-32603,"message":"busy"}`)
			if why == "one says another price" {
				bad = spoil(map[string]interface{}{"effectiveGasPrice": "0x1"})
			}
			p.set(bad)
			g, stop := r.open(nil)
			place(t, g, order("a", 1))
			o := until(t, g, "a", "final", is(Final))
			if o.FeeWei != "" || o.Unknown == "" || !strings.Contains(health(t, g), `"costUnknown":1`) {
				t.Fatalf("%+v %s", o.Cost, health(t, g))
			}
			place(t, g, order("b", 2))
			until(t, g, "b", "final", is(Final)) // held up by nothing
			if why == "until a restart" {
				stop()
				g, _ = r.open(nil)
			}
			p.set(nil)
			for _, id := range []string{"a", "b"} {
				o := until(t, g, id, "priced", func(o *Order) bool { return o.FeeWei != "" })
				if o.State != Final || o.Unknown != "" || o.GasPriceWei == "" {
					t.Fatalf("%+v", o)
				}
			}
			if strings.Contains(health(t, g), "costUnknown") {
				t.Error("health still counts it")
			}
		})
	}
}

// A receipt from another block than the final one says nothing about what the order cost.
func TestCostIsThatOfTheFinalBlock(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	o := until(t, g, "a", "final", is(Final))
	stop()
	w := g.workers[31337]["relayer"]
	for _, b := range []common.Hash{slot(7), o.BlockID} {
		if _, err := g.orders.change("relayer/a", func(o *Order) { o.BlockID, o.Cost = b, Cost{} }); err != nil {
			t.Fatal(err)
		}
		delete(w.paused, "relayer/a")
		w.askCost(context.Background())
		if x := named(g, "a"); (x.FeeWei == "") != (b != o.BlockID) || (x.Unknown == "") != (b == o.BlockID) {
			t.Errorf("%s: %+v", b, x.Cost)
		}
	}
}

// A transaction that does not get into a block holds back the sends of its key, not the question what an older order cost.
func TestCostIsAskedForBesideOneInFlight(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	finalWhileMining(t, n, g, "a")
	place(t, g, order("b", 2))
	until(t, g, "b", "in flight", func(*Order) bool { return n.num("eth_getTransactionCount", r.from["relayer"], "pending") == 2 })
	stop()
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.Cost = Cost{Unknown: "one was down"} }); err != nil {
		t.Fatal(err)
	}
	g, _ = r.open(nil)
	until(t, g, "a", "priced", func(o *Order) bool { return o.FeeWei != "" })
	if o := named(g, "b"); o.State != Sent {
		t.Fatal(o.State)
	}
}

// Nobody can say it: the gate asks ever more rarely, and says so in the log.
func TestUnknownCostRaisesAnAlarm(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	noPrice := spoil(map[string]interface{}{"effectiveGasPrice": nil})
	p, q := startProxy(t, n, 2, noPrice), startProxy(t, n, 3, noPrice)
	r.rpcs(p.url, q.url)
	var alarms, asked atomic.Int64
	g, _ := r.open(func(w *worker) {
		w.maxPause = 100 * time.Millisecond
		w.logf = func(f string, _ ...interface{}) {
			if strings.HasPrefix(f, "ALARM") {
				alarms.Add(1)
			}
		}
	})
	place(t, g, order("a", 1))
	until(t, g, "a", "final", is(Final))
	asked.Store(int64(p.count("eth_getTransactionReceipt")))
	time.Sleep(6 * time.Second)
	if c := int64(p.count("eth_getTransactionReceipt")) - asked.Load(); c < 5 || c > 15 || alarms.Load() < 2 { // at 50 ms, 100 ms, .. then each second
		t.Fatalf("asked %d times, %d alarms", c, alarms.Load())
	}
}

// The transaction moves to another block with another price, and nobody looked in between: the old cost does not stay.
func TestCostFollowsTheBlock(t *testing.T) {
	t.Parallel()
	for _, silent := range []bool{false, true} {
		n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
		r := newRig(t, n, "relayer")
		p := startProxy(t, n, 2, nil)
		r.rpcs(n.urls()[0], p.url)
		g, stop := r.open(like)
		place(t, g, order("a", 1))
		inPool(t, n, g, "a")
		raw := g.workers[31337]["relayer"].sender.outbox.record("relayer/a").Latest
		snap := n.do("evm_snapshot")
		n.do("anvil_mine", "0x1")
		o := until(t, g, "a", "mined", func(o *Order) bool { return o.FeeWei != "" })
		stop()
		n.do("evm_revert", snap)
		n.do("anvil_dropAllTransactions")
		n.do("anvil_mine", "0x1")
		n.do("eth_sendRawTransaction", raw)
		n.do("anvil_mine", "0x1")
		if silent {
			p.set(spoil(map[string]interface{}{"effectiveGasPrice": nil}))
		}
		g, stop = r.open(like)
		x := until(t, g, "a", "in its new block", func(x *Order) bool { return x.Block > 0 && x.BlockID != o.BlockID })
		if x.FeeWei == o.FeeWei || silent != (x.FeeWei == "") {
			t.Errorf("the new block's cost is hidden: %v; %q before, %q %q now", silent, o.FeeWei, x.FeeWei, x.Unknown)
		}
		stop()
		once(t, n, 1)
	}
}

// A chain that takes a fee for L1 data beside the gas: it is added, and without it the cost is unknown.
func TestFeeForL1Data(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	l1 := spoil(map[string]interface{}{"l1Fee": "0x64", "effectiveGasPrice": "0x3"})
	a, b := startProxy(t, n, 2, l1), startProxy(t, n, 3, l1)
	r.rpcs(a.url, b.url)
	g, _ := r.open(func(w *worker) { w.chain.fees = feeRules[84532] })
	place(t, g, order("a", 1))
	o := until(t, g, "a", "mined", func(o *Order) bool { return o.GasUsed > 0 })
	if want := new(big.Int).SetUint64(3*o.GasUsed + 100).String(); o.FeeWei != want || o.GasPriceWei != "3" || o.L1FeeWei != "100" {
		t.Fatalf("%q %q; want %s", o.FeeWei, o.Unknown, want)
	}
	b.set(nil)
	place(t, g, order("b", 2))
	if o := until(t, g, "b", "mined", func(o *Order) bool { return o.GasUsed > 0 }); o.FeeWei != "" || o.Unknown == "" {
		t.Fatalf("one provider leaves the L1 fee out: %q %q", o.FeeWei, o.Unknown)
	}
}

func TestFeeRules(t *testing.T) {
	v := func(i int64) *hexutil.Big { return (*hexutil.Big)(big.NewInt(i)) }
	gas, op := &feeRule{}, &feeRule{l1Fee: true}
	p := feeFields{Price: v(7)}
	base := feeFields{Price: v(7), L1: v(5)}
	for name, c := range map[string]struct {
		rule *feeRule
		in   []feeFields
		want string
	}{
		"two agree":                     {gas, []feeFields{p, p}, "700"},
		"a third leaves it out":         {gas, []feeFields{p, {}, p}, "700"},
		"a third differs":               {gas, []feeFields{p, p, {Price: v(8)}}, ""},
		"only one":                      {gas, []feeFields{p, {}}, ""},
		"a price of nothing":            {gas, []feeFields{{Price: v(0)}, {Price: v(0)}}, ""},
		"nobody":                        {gas, nil, ""},
		"unknown chain":                 {nil, []feeFields{p, p}, ""},
		"L1 fee where none is known":    {gas, []feeFields{base, base}, ""},
		"L1 fee":                        {op, []feeFields{base, base}, "705"},
		"L1 fee left out by both":       {op, []feeFields{p, p}, ""},
		"same sum, other parts":         {op, []feeFields{base, {Price: v(6), L1: v(105)}}, ""},
		"L1 fees differ":                {op, []feeFields{base, {Price: v(7), L1: v(6)}}, ""},
		"operator fee of nothing":       {op, []feeFields{{Price: v(7), L1: v(5), OpScalar: v(0), OpConstant: v(0)}, base}, "705"},
		"operator fee by gas":           {op, []feeFields{base, base, {Price: v(7), L1: v(5), OpScalar: v(1)}}, ""},
		"operator fee by transaction":   {op, []feeFields{base, {Price: v(7), L1: v(5), OpConstant: v(1)}}, ""},
		"an L1 fee of nothing is a fee": {op, []feeFields{{Price: v(7), L1: v(0)}, {Price: v(7), L1: v(0)}}, "700"},
	} {
		cost := c.rule.cost(c.in, 100)
		got, why := cost.FeeWei, cost.Unknown
		if got != c.want || (why == "") != (c.want != "") || (why != "" && cost != (Cost{Unknown: why})) {
			t.Errorf("%s: %q %q; want %q", name, got, why, c.want)
		}
	}
	for id, l1 := range map[int64]bool{11155111: false, 84532: true, 421614: false, 2017: false} {
		if r := feeRules[id]; r == nil || r.l1Fee != l1 {
			t.Errorf("chain %d: %v", id, r)
		}
	}
}
