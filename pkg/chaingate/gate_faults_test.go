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
		res, err := http.Post(n.urls()[0], "application/json", bytes.NewReader(b))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var a struct{ Result json.RawMessage }
		_ = json.Unmarshal(out, &a)
		p.mu.Lock()
		p.seen[q.Method]++
		f := p.lie
		p.mu.Unlock()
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

// D2. The finalized block is one two providers call final, and its content is agreed.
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
	p := startProxy(t, n, 2, nil)
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(nil)
	for _, number := range []uint64{5, honest, honest + 2} {
		p.set(forged(number))
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}`)
		b, _ := out["result"].(map[string]interface{})
		if b == nil || b["number"] != fmt.Sprintf("0x%x", honest) || b["stateRoot"] == slot(0xbad).Hex() {
			t.Errorf("one of three calls a false block %d final: answered %v", number, out)
		}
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
	for _, x := range []*node{n, strange} {
		x.do("evm_increaseTime", 1000*x.port) // the two chains differ after block 0
		x.do("anvil_mine", "0x60")
	}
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
	if _, err := open(a.url, b.url).latest(ctx); err == nil || !strings.Contains(err.Error(), "does not show block 0") {
		t.Fatalf("nobody shows block 0: %v", err)
	}
	r.rpcs(full.url, other.url)
	if g, err := Open(ctx, r.cfg); err != nil { // too short to compare: not known to be foreign, and not asked either
		t.Fatal(err)
	} else if _, err := g.chains[31337].latest(ctx); err == nil || !strings.Contains(err.Error(), "to compare") {
		t.Fatalf("a chain that could not be compared was asked: %v", err)
	} else {
		g.lock.Close()
	}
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
	g, _ := r.open(func(w *worker) { w.chain.maxLogs = 5 })
	for f, ok := range map[string]bool{`{"fromBlock":"0x0","toBlock":"latest"}`: false, `{"blockHash":null,"fromBlock":"0x0","toBlock":"latest"}`: false,
		`{"blockHash":null}`: false, `{"fromBlock":"0x1","toBlock":"0x7"}`: false, `{"fromBlock":"0x1","toBlock":"0x6"}`: true} {
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_getLogs","params":[`+f+`]}`)
		if (out["error"] == nil) != ok {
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
