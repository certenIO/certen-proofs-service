package chaingate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// =============================================================================
// Providers that lie, lag, refuse or die (evidence/C06/REVIEW-GATE-1.md names the cases, D1 to D12)
// =============================================================================

// lie gives a replacement for one answer as a JSON member ("result":.. or "error":..); "" is the honest answer, "down" none.
type lie func(method string, params []json.RawMessage, honest json.RawMessage) string

// proxy is one provider in front of a node. Its host name differs from the node's two.
type proxy struct {
	url  string
	mu   sync.Mutex
	lie  lie
	seen map[string]int
}

func (p *proxy) set(f lie) { p.mu.Lock(); p.lie = f; p.mu.Unlock() }
func (p *proxy) count(m string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[m]
}

func startProxy(t *testing.T, n *node, last int, f lie) *proxy {
	t.Helper()
	p := &proxy{lie: f, seen: map[string]int{}}
	ip := fmt.Sprintf("127.0.0.%d", last)
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q struct {
			ID     json.RawMessage
			Method string
			Params []json.RawMessage
		}
		_ = json.Unmarshal(b, &q)
		p.mu.Lock()
		p.seen[q.Method]++
		f := p.lie
		p.mu.Unlock()
		if q.Method == "eth_sendRawTransaction" && f != nil { // a transaction it refuses does not reach the node
			if x := f(q.Method, q.Params, nil); x == "down" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			} else if x != "" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,%s}`, q.ID, x)
				return
			}
			f = nil
		}
		res, err := http.Post(n.urls()[0], "application/json", bytes.NewReader(b))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var a struct{ Result json.RawMessage }
		_ = json.Unmarshal(out, &a)
		if f != nil {
			if x := f(q.Method, q.Params, a.Result); x == "down" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			} else if x != "" {
				out = []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,%s}`, q.ID, x))
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	p.url = fmt.Sprintf("http://%s:%d", ip, l.Addr().(*net.TCPAddr).Port)
	return p
}

func (r *rig) rpcs(u ...string) {
	c := r.cfg.Chains[31337]
	c.RPCs = u
	r.cfg.Chains[31337] = c
}

// answer replaces the answers of one method.
func answer(method, with string) lie {
	return func(m string, _ []json.RawMessage, _ json.RawMessage) string {
		if m == method {
			return with
		}
		return ""
	}
}

func onTag(tag, with string) lie {
	return func(m string, p []json.RawMessage, _ json.RawMessage) string {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"`+tag+`"` {
			return `"result":` + with
		}
		return ""
	}
}

const noReceipt = `"result":null`

// like gives the sender production's waits divided by fifty, so that they keep their order: grace = resume < send.
func like(w *worker) {
	w.sender.poll, w.sender.grace, w.sender.resumeWait = 60*time.Millisecond, 600*time.Millisecond, 600*time.Millisecond
	w.sender.sendWait, w.sender.stuckAfter = 3600*time.Millisecond, 2400*time.Millisecond
}

func (n *node) mine(times int, every time.Duration) {
	for i := 0; i < times; i++ {
		time.Sleep(every)
		n.do("anvil_mine", "0x1")
	}
}

func once(t *testing.T, n *node, i int) {
	t.Helper()
	if c := n.times(i); c != 1 {
		t.Fatalf("call %d ran %d times", i, c)
	}
}

func health(t *testing.T, g *Gate) string {
	t.Helper()
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
	return w.Body.String()
}

// D1. A provider that never has receipts: of two, nothing is concluded; of three, the other two are enough. Never a second run.
func TestProviderWithoutReceipts(t *testing.T) {
	for _, k := range []int{2, 3} {
		t.Run(fmt.Sprint(k, " providers"), func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
			r := newRig(t, n, "relayer")
			p := startProxy(t, n, 2, answer("eth_getTransactionReceipt", noReceipt))
			r.rpcs(append(n.urls()[:k-1], p.url)...)
			g, _ := r.open(like)
			place(t, g, order("a", 1))
			if k == 3 {
				until(t, g, "a", "final", is(Final))
			}
			time.Sleep(6 * time.Second) // ten times the wait after which a missing receipt is believed
			once(t, n, 1)
			if o := named(g, "a"); k == 2 && o.State != Sent {
				t.Fatalf("one provider has the receipt, one has not: %s %q", o.State, o.Reason)
			}
			p.set(nil)
			until(t, g, "a", "final", is(Final))
			once(t, n, 1)
		})
	}
}

// D1, after the order was already seen mined.
func TestReceiptsLostAfterMined(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, _ := r.open(like)
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined && o.Block > 0 })
	p.set(answer("eth_getTransactionReceipt", noReceipt))
	time.Sleep(5 * time.Second)
	if o := named(g, "a"); o.State != Mined {
		t.Fatalf("one provider took its block back: %s", o.State)
	}
	once(t, n, 1)
}

// Both providers are without the receipt for a moment: that is no reorganisation yet.
func TestShortLossOfAReceiptIsNotAReorganisation(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	a, b := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(a.url, b.url)
	g, _ := r.open(func(w *worker) { like(w); w.sender.grace = 3 * time.Second })
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined && o.Block > 0 })
	a.set(answer("eth_getTransactionReceipt", noReceipt))
	b.set(answer("eth_getTransactionReceipt", noReceipt))
	for end := time.Now().Add(1200 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if o := named(g, "a"); o.State != Mined {
			t.Fatalf("believed at once: %s %q", o.State, o.Reason)
		}
	}
	a.set(nil)
	b.set(nil)
	time.Sleep(300 * time.Millisecond)
	if o := named(g, "a"); o.State != Mined {
		t.Fatalf("after the receipts came back: %s", o.State)
	}
	once(t, n, 1)
}

// Both providers give another transaction's receipt: it is none of this one.
func TestReceiptOfAnotherTransaction(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	a, b := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(a.url, b.url)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	o := until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 })
	theirs := answer("eth_getTransactionReceipt", `"result":`+string(n.do("eth_getTransactionReceipt", o.TxHash)))
	a.set(theirs)
	b.set(theirs)
	if x, err := g.chains[31337].receipt(context.Background(), slot(7)); err == nil || errors.Is(err, ethereum.NotFound) {
		t.Fatalf("%v %v", x, err)
	}
}

func TestReceiptRules(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	from := r.from["relayer"]
	n.do("anvil_impersonateAccount", from)
	var h common.Hash
	if err := json.Unmarshal(n.do("eth_sendTransaction", map[string]interface{}{"from": from, "to": counter, "data": slot(1)}), &h); err != nil {
		t.Fatal(err)
	}
	a, b := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(n.urls()[0], a.url, b.url)
	g, stop := r.open(nil)
	stop()
	c := g.chains[31337]
	other := func(m string, _ []json.RawMessage, honest json.RawMessage) string {
		if m != "eth_getTransactionReceipt" {
			return ""
		}
		return `"result":` + strings.Replace(string(honest), `"status":"0x1"`, `"status":"0x0"`, 1)
	}
	none, down := answer("eth_getTransactionReceipt", noReceipt), answer("eth_getTransactionReceipt", `"error":{"code":-32603,"message":"broken"}`)
	for name, x := range map[string]struct {
		a, b lie
		ok   bool
	}{"all have it": {nil, nil, true}, "two have it, one does not": {nil, none, true}, "two have it, one is down": {nil, down, true},
		"one of three says it failed": {nil, other, false}, "one has it, two do not": {none, none, false}, "one has it, others are down": {down, down, false}} {
		a.set(x.a)
		b.set(x.b)
		got, err := c.receipt(context.Background(), h)
		if (err == nil) != x.ok || errors.Is(err, ethereum.NotFound) || (err == nil && (got.Status != 1 || got.TxHash != h)) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	a.set(nil)
	b.set(nil)
	if _, err := c.receipt(context.Background(), slot(7)); !errors.Is(err, ethereum.NotFound) {
		t.Errorf("nobody has it: %v", err)
	}
	b.set(down)
	a.set(down)
	if _, err := c.receipt(context.Background(), slot(7)); err == nil || errors.Is(err, ethereum.NotFound) {
		t.Errorf("only one answers: %v", err)
	}
}

// The finalized block is one two providers call final, and its content is agreed. The liar is each of the three in turn, because
// of equal numbers only one is looked at.
func TestForgedFinalizedHeader(t *testing.T) {
	n := startNode(t, "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	honest := n.num("eth_blockNumber") - 2
	forged := func(number uint64) lie {
		return func(m string, p []json.RawMessage, h json.RawMessage) string {
			if m != "eth_getBlockByNumber" || string(p[0]) != `"finalized"` {
				return ""
			}
			var x map[string]interface{}
			_ = json.Unmarshal(h, &x)
			x["number"], x["stateRoot"] = fmt.Sprintf("0x%x", number), slot(0xbad).Hex()
			b, _ := json.Marshal(x)
			return `"result":` + string(b)
		}
	}
	ps := []*proxy{startProxy(t, n, 2, nil), startProxy(t, n, 3, nil), startProxy(t, n, 4, nil)}
	r.rpcs(ps[0].url, ps[1].url, ps[2].url)
	g, stop := r.open(nil)
	stop()
	for i, p := range ps {
		for _, number := range []uint64{5, honest, honest + 2} {
			p.set(forged(number))
			h, err := g.chains[31337].finalized(context.Background())
			if err != nil || h.Number.Uint64() != honest || h.Root == slot(0xbad) {
				t.Errorf("provider %d calls a false block %d final: answered %v %v", i, number, h, err)
			}
		}
		p.set(nil)
	}
}

func providersOf(t *testing.T, g *Gate) map[string]providerHealth {
	t.Helper()
	var v struct{ Providers map[string][]providerHealth }
	if err := json.Unmarshal([]byte(health(t, g)), &v); err != nil {
		t.Fatal(err)
	}
	out := map[string]providerHealth{}
	for _, p := range v.Providers["31337"] {
		out[p.Host] = p
	}
	return out
}

func untilHealth(t *testing.T, g *Gate, host, what string, ok func(providerHealth) bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		p := providersOf(t, g)[host]
		if ok(p) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %+v", what, p)
		}
	}
}

// A provider that answers nothing useful is named with what it says, whatever that is; the good ones stay good. When it is
// back it is good again, and its last error can still be read.
func TestHealthNamesAProviderThatAnswersNothing(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(nil)
	untilHealth(t, g, "127.0.0.2", "a good one", func(h providerHealth) bool { return h.State == "good" && h.LastGood != "" && h.LastError == "" })
	for says, x := range map[string]string{"invalid api key": `"error":{"code":-32000,"message":"invalid api key"}`, "internal": `"error":{"code":-32603,"message":"internal"}`,
		"method off": `"error":{"code":-32601,"message":"method off"}`} {
		p.set(func(string, []json.RawMessage, json.RawMessage) string { return x })
		untilHealth(t, g, "127.0.0.2", "answers only "+says, func(h providerHealth) bool {
			return h.State == "failing" && strings.Contains(h.Reason, says) && h.LastErrorAt != ""
		})
		for i := 0; i < 20; i++ {
			time.Sleep(20 * time.Millisecond)
			if v := providersOf(t, g); v["127.0.0.2"].State != "failing" || v["127.0.0.1"].State != "good" {
				t.Fatalf("after a while: %+v", v)
			}
		}
		p.set(nil)
		untilHealth(t, g, "127.0.0.2", "it is back", func(h providerHealth) bool { return h.State == "good" && strings.Contains(h.LastError, says) })
	}
	// "No such block" and a refusal by the contract are answers.
	c := g.chains[31337]
	q := c.provider("127.0.0.2")
	for _, err := range []error{ethereum.NotFound, codedErr{3, "execution reverted", "0x"}} {
		if c.rate(q, forReads, err, false); q.bad {
			t.Errorf("%v counts as a failure", err)
		}
	}
	// A refused transaction or log query is kept as its last error only when it is one, and is no failure to answer reads.
	var none provider
	c.rate(&none, forSends, errors.New("insufficient funds"), false)
	if none.lastErr != "" {
		t.Error("a refused transaction is an error of the provider")
	}
	c.rate(&none, forSends, errors.New("method off"), false)
	if none.lastErr == "" || none.bad {
		t.Errorf("a provider that takes no transactions: %q, bad %v", none.lastErr, none.bad)
	}
}

// Of three, the one that answers differently is named, not a pair.
func TestTheOddProviderIsNamed(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, answer("eth_getBalance", `"result":"0x1"`))
	r.rpcs(append(n.urls(), p.url)...)
	g, stop := r.open(nil)
	stop()
	_, err := g.workers[31337]["relayer"].balanceNow(context.Background())
	if err == nil || !strings.Contains(err.Error(), "127.0.0.2 answers differently from the others") {
		t.Fatal(err)
	}
	if h := providersOf(t, g); h["127.0.0.2"].State != "failing" || h["127.0.0.1"].State != "good" || h["localhost"].State != "good" {
		t.Fatalf("%+v", h)
	}
}

// A provider that lies about every nonce is shown as failing while there is work, though its other answers are good.
func TestHealthOfALiarWhileWorking(t *testing.T) {
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, answer("eth_getTransactionCount", `"result":"0x63"`))
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(func(w *worker) { w.chain.oddFor = 10 * time.Second })
	place(t, g, order("a", 1))
	untilHealth(t, g, "127.0.0.2", "a liar", func(h providerHealth) bool { return h.State == "failing" })
	for i := 0; i < 100; i++ {
		if i%40 == 0 {
			place(t, g, order(fmt.Sprint("o", i), 10+i))
		}
		if h := providersOf(t, g); h["127.0.0.2"].State != "failing" || !strings.Contains(h["127.0.0.2"].Reason, "eth_getTransactionCount") || h["127.0.0.1"].State != "good" || h["localhost"].State != "good" {
			t.Fatalf("look %d: %+v", i, h)
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.set(nil)
	untilHealth(t, g, "127.0.0.2", "honest for long enough", func(h providerHealth) bool { return h.State == "good" })
}

// A provider whose chain was reset while the gate runs is noticed by the repeated check, is asked nothing more, and is named.
func TestResetProviderIsNoticedAndNamed(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(func(w *worker) { w.chain.recheck = 500 * time.Millisecond })
	time.Sleep(200 * time.Millisecond)
	p.set(onTag("0x0", string(n.do("eth_getBlockByNumber", "0x1", false))))
	untilHealth(t, g, "127.0.0.2", "another block 0", func(h providerHealth) bool { return h.State == "another genesis" && h.Reason != "" })
	p.set(nil)
	untilHealth(t, g, "127.0.0.2", "the right one again", func(h providerHealth) bool { return h.State == "good" })
}

// A head dated in the future is no head: otherwise whoever claims one makes the honest providers look behind.
func TestHeadFromTheFutureIsRefused(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	dated := func(ahead time.Duration) {
		var x map[string]interface{}
		_ = json.Unmarshal(n.do("eth_getBlockByNumber", "latest", false), &x)
		x["number"], x["timestamp"] = "0xffff", fmt.Sprintf("0x%x", time.Now().Add(ahead).Unix())
		b, _ := json.Marshal(x)
		p.set(onTag("latest", string(b)))
	}
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	stop()
	c, ctx := g.chains[31337], context.Background()
	dated(70 * time.Second)
	if _, err := c.latest(ctx); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("%v", err)
	}
	if h := providersOf(t, g); h["127.0.0.1"].State != "good" || h["127.0.0.2"].State != "failing" {
		t.Fatalf("the honest one is blamed: %+v", h)
	}
	dated(50 * time.Second) // clocks differ a little
	if _, err := c.latest(ctx); err == nil || strings.Contains(err.Error(), "in the future") {
		t.Fatalf("%v", err)
	}
}

// The estimate is the highest of two that are near each other: nodes do not give the same number.
func TestEstimatesNeedNotBeEqual(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	p, q := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(p.url, q.url)
	g, stop := r.open(nil)
	stop()
	for _, x := range []struct{ a, b, want string }{
		{`"result":"0x186a0"`, `"result":"0x19000"`, "0x19000"}, {`"result":"0x186a0"`, `"result":"0x30d41"`, "0x30d41"},
		{`"result":"0x186a0"`, `"result":"0x30d42"`, "disagree"}, {`"result":"0x0"`, `"result":"0x0"`, "disagree"},
		{`"result":"0x186a0"`, `"error":{"code":3,"message":"execution reverted","data":"0xaa"}`, "disagree"},
		{`"error":{"code":3,"message":"execution reverted","data":"0xaa"}`, `"error":{"code":3,"message":"execution reverted","data":"0xaa"}`, "execution reverted"},
		{`"result":"0x186a0"`, `"error":{"code":-32000,"message":"busy"}`, "too few providers"},
	} {
		p.set(answer("eth_estimateGas", x.a))
		q.set(answer("eth_estimateGas", x.b))
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), fmt.Sprintf(`{"id":1,"method":"eth_estimateGas","params":[{"to":"%s"},"latest"]}`, counter))
		if got := fmt.Sprint(out["result"], out["error"]); !strings.Contains(got, x.want) {
			t.Errorf("%s and %s: %s; want %s", x.a, x.b, got, x.want)
		}
	}
}

func TestAnswersAreBounded(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	stop()
	call := func(size int) string {
		p.set(answer("eth_call", `"result":"0x`+strings.Repeat("0", size)+`"`))
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), fmt.Sprintf(`{"id":1,"method":"eth_call","params":[{"to":"%s","data":"%s"},"latest"]}`, counter, slot(1)))
		return fmt.Sprint(out["error"])
	}
	if e := call(maxAnswer / 2); !strings.Contains(e, "answer differently") {
		t.Fatalf("a long answer was not read: %.300s", e)
	}
	if e := call(maxAnswer + 2); !strings.Contains(e, "larger than") {
		t.Fatalf("%.300s", e)
	}
}

// D5. One of three providers stopped at an old block: it is left out and named, and neither state, code nor price is its.
func TestStuckProviderIsLeftOut(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	old := string(n.do("eth_getBlockByNumber", "latest", false))
	n.do("evm_increaseTime", 600)
	n.do("anvil_setStorageAt", counter, slot(5), slot(7))
	fresh := common.HexToAddress("0x00000000000000000000000000000000000c0de2")
	n.do("anvil_setCode", fresh, counterCode)
	for i := 0; i < 5; i++ {
		n.do("anvil_setNextBlockBaseFeePerGas", "0xba43b7400") // 50 gwei, under the limit of 100
		n.do("anvil_mine", "0x1")
	}
	p := startProxy(t, n, 2, onTag("latest", old))
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(nil)
	_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), fmt.Sprintf(`{"id":1,"method":"eth_getStorageAt","params":["%s","%s","latest"]}`, counter, slot(5)))
	if out["result"] != slot(7).Hex() {
		t.Errorf("latest is an old block: %v", out)
	}
	o := order("fresh", 1)
	o.To = fresh
	place(t, g, o)
	sent := until(t, g, "fresh", "sent", func(o *Order) bool { return len(o.Tries) > 0 || o.State == Failed })
	if sent.State == Failed {
		t.Fatalf("a good order ended: %s", sent.Reason)
	}
	inPool(t, n, g, "fresh")
	n.do("anvil_setNextBlockBaseFeePerGas", "0xba43b7400")
	n.do("anvil_mine", "0x1")
	until(t, g, "fresh", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	if h := health(t, g); !strings.Contains(h, `"state":"behind"`) || !strings.Contains(h, "behindSeconds") {
		t.Errorf("health does not name it: %s", h)
	}
	p.set(nil) // it catches up
	for end := time.Now().Add(10 * time.Second); strings.Contains(health(t, g), `"behind"`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it stays behind after it caught up")
		}
	}
}

// D5 with two providers: an old block is not passed off as the latest; the gate says who is behind and waits.
func TestStuckProviderOfTwoStopsReads(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	old := string(n.do("eth_getBlockByNumber", "latest", false))
	n.do("evm_increaseTime", 600)
	n.do("anvil_mine", "0x5")
	p := startProxy(t, n, 2, onTag("latest", old))
	r.rpcs(n.urls()[0], p.url)
	g, _ := r.open(nil)
	_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_blockNumber"}`)
	if e, _ := out["error"].(map[string]interface{}); e == nil || !strings.Contains(e["message"].(string), "behind") {
		t.Fatalf("answered %v", out)
	}
}

// D7. One provider's estimate does not end an order, and one that is far off is not used.
func TestWildGasEstimate(t *testing.T) {
	for _, wild := range []string{"0x3b9aca00", "0x1"} {
		t.Run(wild, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--block-time", "1")
			r := newRig(t, n, "relayer")
			p := startProxy(t, n, 2, answer("eth_estimateGas", `"result":"`+wild+`"`))
			r.rpcs(append(n.urls(), p.url)...)
			g, _ := r.open(nil)
			place(t, g, order("a", 1))
			if o := until(t, g, "a", "over", func(o *Order) bool { return o.State == Failed || o.Success != nil }); o.State == Failed || !*o.Success {
				t.Fatalf("one of three spoiled it: %s %q", o.State, o.Reason)
			}
		})
	}
}

// D8. Another genesis: refused at the start, and while running, before anything is read or sent.
func TestAnotherGenesisIsRefused(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	c := r.cfg.Chains[31337]
	good := c.Genesis
	c.Genesis = slot(1)
	r.cfg.Chains[31337] = c
	if _, err := Open(context.Background(), r.cfg); err == nil || !strings.Contains(err.Error(), "as block 0, not") {
		t.Fatalf("started on another genesis: %v", err)
	}
	c.Genesis = good
	r.cfg.Chains[31337] = c
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	stop()
	ch := g.chains[31337]
	p.set(onTag("0x0", string(n.do("eth_getBlockByNumber", "0x1", false))))
	for _, host := range ch.reader.Hosts() {
		ch.provider(host).pinnedAt = time.Time{} // the check is due again
	}
	if _, err := ch.latest(context.Background()); err == nil || !strings.Contains(err.Error(), "as block 0, not") {
		t.Fatalf("read from a chain that was reset: %v", err)
	}
	key, _ := crypto.GenerateKey()
	tx, err := types.SignTx(types.NewTx(&types.LegacyTx{To: &counter, Gas: 21000, GasPrice: common.Big1}), types.HomesteadSigner{}, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = (backend{ch}).SendTransaction(context.Background(), tx)
	if c := p.count("eth_sendRawTransaction"); c != 0 {
		t.Fatal("a transaction was given to a provider of another chain")
	}
}

// Providers that have pruned block 0 (two of three on Base Sepolia, 2026-12-19) are tied to the pinned chain by a shared block.
func TestPrunedProviders(t *testing.T) {
	n, strange := startNode(t, "--no-mining"), startNode(t, "--no-mining")
	n.do("evm_increaseTime", 1000) // the two chains differ after block 0
	n.do("anvil_mine", "0x60")
	strange.do("evm_increaseTime", 2000)
	strange.do("anvil_mine", "0x60")
	pruned := func(m string, p []json.RawMessage, _ json.RawMessage) string {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"0x0"` {
			return `"error":{"code":4444,"message":"pruned history unavailable"}`
		}
		return ""
	}
	r := newRig(t, n, "relayer")
	a, b, other := startProxy(t, n, 2, pruned), startProxy(t, n, 3, pruned), startProxy(t, strange, 4, pruned)
	ctx := context.Background()
	due := func(c *chain) {
		c.vouched = nil
		for _, h := range c.reader.Hosts() {
			c.provider(h).pinnedAt = time.Time{}
		}
	}
	open := func(u ...string) *chain {
		r.rpcs(u...)
		g, stop := r.open(nil)
		stop()
		return g.chains[31337]
	}
	full := startProxy(t, n, 5, nil)
	c := open(full.url, a.url, b.url)
	if _, err := c.latest(ctx); err != nil {
		t.Fatalf("two pruned providers and a full one: %v", err)
	}
	// One answer of the full one serves both.
	due(c)
	asked := map[string]int{}
	var mu sync.Mutex
	full.set(func(m string, p []json.RawMessage, _ json.RawMessage) string {
		mu.Lock()
		defer mu.Unlock()
		asked[m]++
		return ""
	})
	c.provider("127.0.0.2").tie, c.provider("127.0.0.3").tie = nil, nil
	for _, l := range c.reader.Locators() {
		if err := c.pinned(ctx, l.Host, c.provider(l.Host), l.Client); err != nil {
			t.Fatal(err)
		}
	}
	if asked["eth_getBlockByNumber"] > 4 || asked["eth_blockNumber"] > 1 { // block 0 for itself, perhaps once for the others, the final block that is kept, and one block to share
		t.Fatalf("the full provider was asked too often: %v", asked)
	}
	full.set(func(string, []json.RawMessage, json.RawMessage) string { return "down" })
	n.do("anvil_mine", "0x60")
	for i := 0; i < 3; i++ { // the full one is gone; those tied before go on, each from the block it was tied by
		due(c)
		if _, err := c.latest(ctx); err != nil {
			t.Fatalf("round %d without the full provider: %v", i, err)
		}
	}
	if tie := c.provider("127.0.0.2").tie; tie == nil || tie.Number.Uint64() < 0x60 {
		t.Fatalf("the shared block does not move up: %v", tie)
	}
	c.provider("127.0.0.2").tie.Extra = []byte("x") // what it was tied by is no longer what it serves
	due(c)
	for _, l := range c.reader.Locators() {
		if err := c.pinned(ctx, l.Host, c.provider(l.Host), l.Client); l.Host == "127.0.0.2" && !errors.Is(err, ethrpc.ErrGenesisMismatch) {
			t.Fatalf("a provider that changed its chain: %v", err)
		}
	}
	full.set(nil)
	// A new start while nobody shows block 0: the last final block that two agreed on vouches, for this chain and no other.
	c = open(a.url, b.url)
	if _, err := c.latest(ctx); err != nil || c.met.Number == 0 {
		t.Fatalf("nobody shows block 0, and a final block is known: %+v %v", c.met, err)
	}
	kept := c.metFile()
	strange.do("anvil_mine", "0x100")
	r.rpcs(a.url, other.url)
	if _, err := Open(ctx, r.cfg); !errors.Is(err, ethrpc.ErrGenesisMismatch) {
		t.Fatalf("another chain at the height of the final block: %v", err)
	}
	b0, err := os.ReadFile(kept)
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"gone": "", "cut short": "{", "of another block 0": strings.Replace(string(b0), n.genesis().Hex()[2:], strings.Repeat("ab", 32), 1)} {
		if err := os.WriteFile(kept, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := open(a.url, b.url).latest(ctx); err == nil || !strings.Contains(err.Error(), "does not show block 0") {
			t.Fatalf("nobody shows block 0, and the file is %s: %v", what, err)
		}
	}
	strange = startNode(t, "--no-mining")
	strange.do("evm_increaseTime", 2000)
	strange.do("anvil_mine", "0x60")
	other = startProxy(t, strange, 6, pruned)
	r.rpcs(full.url, other.url)
	if g, err := Open(ctx, r.cfg); err != nil { // too short to compare: not known to be foreign, and not asked either
		t.Fatal(err)
	} else if _, err := g.chains[31337].latest(ctx); err == nil || !strings.Contains(err.Error(), "to compare") {
		t.Fatalf("a chain that could not be compared was asked: %v", err)
	} else {
		g.lock.Close()
	}
	// Block 0 of another chain ties nobody: two providers of one reset chain would vouch for each other.
	c = open(full.url, a.url)
	full.set(onTag("0x0", string(strange.do("eth_getBlockByNumber", "0x1", false))))
	c.provider("127.0.0.2").tie = nil
	due(c)
	for _, l := range c.reader.Locators() {
		if err := c.pinned(ctx, l.Host, c.provider(l.Host), l.Client); err == nil {
			t.Fatalf("%s was accepted", l.Host)
		}
	}
	full.set(nil)
	r.rpcs(full.url, other.url)
	strange.do("anvil_mine", "0x100")
	if _, err := Open(ctx, r.cfg); !errors.Is(err, ethrpc.ErrGenesisMismatch) {
		t.Fatalf("a pruned provider of another chain: %v", err)
	}
}

// D10, D11. A provider that is down is named. A refused log query gives nobody a rest. Reads need a token. A12: with every
// second provider dead no order is lost and none runs twice.
func TestRestAndHealth(t *testing.T) {
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, answer("eth_getLogs", `"error":{"code":-32005,"message":"query returned more than 10000 results"}`))
	r.rpcs(n.urls()[0], p.url)
	g, _ := r.open(nil)
	logs := `{"id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x0","toBlock":"latest"}]}`
	if code, _ := post(t, g.Handler(), "/rpc/31337", "", logs); code != 401 {
		t.Fatalf("a reader without a token got %d", code)
	}
	for i := 0; i < 3; i++ {
		if _, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), logs); out["error"] == nil {
			t.Fatalf("one of two refused the query: %v", out)
		}
	}
	if h := health(t, g); strings.Contains(h, "resting") {
		t.Fatalf("a log query put a provider to rest: %s", h)
	}
	place(t, g, order("a", 1))
	until(t, g, "a", "final", is(Final))
	p.set(func(string, []json.RawMessage, json.RawMessage) string { return "down" })
	for end := time.Now().Add(15 * time.Second); !strings.Contains(health(t, g), `"state":"resting"`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("health does not name the dead provider: %s", health(t, g))
		}
	}
	place(t, g, order("b", 2))
	time.Sleep(2 * time.Second)
	if o := named(g, "b"); o.State != Queued {
		t.Fatalf("with one provider it went on: %s", o.State)
	}
	p.set(nil)
	until(t, g, "b", "final", is(Final))
	once(t, n, 2)
	if h := health(t, g); strings.Contains(h, "resting") {
		t.Fatalf("it rests after it came back: %s", h)
	}
}

func TestLogRangeIsLimited(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, _ := r.open(func(w *worker) { w.chain.maxLogs = 5 })
	for f, ok := range map[string]bool{`{"fromBlock":"0x0","toBlock":"latest"}`: false, `{"blockHash":null,"fromBlock":"0x0","toBlock":"latest"}`: false,
		`{"blockHash":null}`: false, `{"fromBlock":"0x1","toBlock":"0x7"}`: false, `{"fromBlock":"0x1","toBlock":"0x6"}`: true,
		`{"blockHash":false,"fromBlock":"0x0","toBlock":"latest"}`: false, `{"blockHash":"","fromBlock":"0x0","toBlock":"latest"}`: false,
		`{"blockHash":"0x","fromBlock":"0x0","toBlock":"latest"}`: false, `{"blockHash":"` + n.genesis().Hex() + `"}`: true} {
		asked := p.count("eth_getLogs")
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_getLogs","params":[`+f+`]}`)
		if (out["error"] == nil) != ok || (strings.Contains(f, `"blockHash":`) && !strings.Contains(f, "null") && !ok && p.count("eth_getLogs") > asked) {
			t.Errorf("%s: %v", f, out["error"])
		}
	}
}

func TestNonceAnswers(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	n.do("anvil_setNonce", r.from["relayer"], "0x7")
	p := startProxy(t, n, 2, answer("eth_getTransactionCount", `"result":"0x9"`))
	r.rpcs(append(n.urls(), p.url)...)
	g, stop := r.open(nil)
	stop()
	if v, err := (backend{g.chains[31337]}).NonceAt(context.Background(), r.from["relayer"], nil); err != nil || v != 7 {
		t.Errorf("one calls two more nonces spent: %d %v", v, err)
	}
	r.rpcs(n.urls()[0], p.url)
	g, stop = r.open(nil)
	stop()
	p.set(answer("eth_getTransactionCount", `"error":{"code":-32603,"message":"broken"}`))
	if v, err := (backend{g.chains[31337]}).NonceAt(context.Background(), r.from["relayer"], nil); err == nil {
		t.Errorf("one provider's nonce was taken: %d", v)
	}
}

// A provider's address can hold a key, and errors repeat it. It comes out nowhere: not in an order, an answer, health or the log.
func TestProviderKeysStayInside(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	const secret = "c0ffee5ecret0123456789abcdef01234"
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url+"/v2/"+secret)
	var mu sync.Mutex
	var log strings.Builder
	g, _ := r.open(func(w *worker) {
		f := func(f string, a ...interface{}) { mu.Lock(); fmt.Fprintf(&log, f+"\n", a...); mu.Unlock() }
		w.logf, w.sender.logf = f, f
	})
	says := func(m string) string {
		return `"error":{"code":-32000,"message":"` + m + ` at ` + p.url + "/v2/" + secret + `"}`
	}
	p.set(answer("eth_sendRawTransaction", says("broken")))
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	p.set(func(string, []json.RawMessage, json.RawMessage) string { return says("broken") })
	place(t, g, order("b", 2))
	time.Sleep(2 * time.Second)
	_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_blockNumber"}`)
	all, _ := json.Marshal(out)
	orders, _ := json.Marshal(g.orders.list(func(*Order) bool { return true }))
	err := sendVerdict([]reply[struct{}]{{err: errors.New("broken at " + p.url + "/v2/" + secret)}})
	mu.Lock()
	defer mu.Unlock()
	for what, s := range map[string]string{"answer": string(all), "orders": string(orders), "health": health(t, g), "log": log.String(), "send error": err.Error()} {
		if strings.Contains(s, secret) {
			t.Errorf("the %s shows a provider's key: %s", what, s)
		}
	}
	if !strings.Contains(string(all), "broken") {
		t.Errorf("the case was not reached: %s", all)
	}
}
