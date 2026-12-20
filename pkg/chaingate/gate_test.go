package chaingate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
)

// Used by the copied sender tests: whether an error leaves the request undecided, and whether the key is busy.
func isTransientSendError(err error) bool {
	var nb *NotBroadcastError
	var su *SenderUnavailableError
	return keyBusy(err) || errors.As(err, &nb) || errors.As(err, &su) || errors.Is(err, ErrNonceConsumedElsewhere)
}

func keyBusy(err error) bool {
	var cwe *ChainWaitError
	return errors.As(err, &cwe)
}

// =============================================================================
// A real EVM node (anvil), asked under two host names so that two "providers" answer
// =============================================================================

// The counter adds one to storage slot calldata[0:32], and reverts with 0xaa when that word is zero.
const counterCode = "0x5f35801560" + "0f" + "578054600101905500" + "5b60aa5f5260205ffd"

var counter = common.HexToAddress("0x00000000000000000000000000000000000c0de1")

type node struct {
	t    *testing.T
	port int
	c    *rpc.Client
}

// born is block 0's time at every node: equal, so that two nodes have one genesis, and long ago, so that a test can move a
// clock forward without reaching the future.
var born = fmt.Sprint(time.Now().Unix() - 7200)

// TestMain runs at least eight tests at a time, also where there are fewer processors: they spend their time waiting for blocks.
func TestMain(m *testing.M) {
	flag.Parse()
	if runtime.GOMAXPROCS(0) < 8 && flag.Lookup("test.parallel").Value.String() == fmt.Sprint(runtime.GOMAXPROCS(0)) {
		_ = flag.Set("test.parallel", "8")
	}
	os.Exit(m.Run())
}

func startNode(t *testing.T, args ...string) *node {
	t.Helper()
	bin, err := exec.LookPath("anvil")
	if err != nil {
		t.Fatal("these tests need anvil (Foundry) on the path: ", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cmd := exec.Command(bin, append([]string{"--port", fmt.Sprint(port), "--silent", "--timestamp", born}, args...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	n := &node{t: t, port: port}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if n.c, err = rpc.Dial(n.urls()[0]); err == nil {
			var s string
			if err = n.c.Call(&s, "eth_chainId"); err == nil {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	n.do("anvil_setCode", counter, counterCode)
	n.do("anvil_mine", "0x8")
	return n
}

func (n *node) urls() []string {
	return []string{fmt.Sprintf("http://127.0.0.1:%d", n.port), fmt.Sprintf("http://localhost:%d", n.port)}
}

func (n *node) do(method string, args ...interface{}) json.RawMessage {
	n.t.Helper()
	var r json.RawMessage
	if err := n.c.Call(&r, method, args...); err != nil {
		n.t.Fatalf("%s: %v", method, err)
	}
	return r
}

func (n *node) num(method string, args ...interface{}) uint64 {
	n.t.Helper()
	var s string
	if err := json.Unmarshal(n.do(method, args...), &s); err != nil {
		n.t.Fatal(err)
	}
	v, ok := new(big.Int).SetString(s, 0)
	if !ok {
		n.t.Fatalf("%s: %q", method, s)
	}
	return v.Uint64()
}

func (n *node) genesis() common.Hash {
	var b struct{ Hash common.Hash }
	if err := json.Unmarshal(n.do("eth_getBlockByNumber", "0x0", false), &b); err != nil {
		n.t.Fatal(err)
	}
	return b.Hash
}

func slot(i int) common.Hash { return common.BigToHash(big.NewInt(int64(i))) }

// times is how often the call for slot i has run.
func (n *node) times(i int) uint64 { return n.num("eth_getStorageAt", counter, slot(i), "latest") }

type rig struct {
	t    *testing.T
	n    *node
	cfg  *Config
	from map[string]common.Address
}

func newRig(t *testing.T, n *node, jobs ...string) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, n: n, from: map[string]common.Address{}, cfg: &Config{StateDir: filepath.Join(dir, "state"), Jobs: map[string]JobConfig{},
		Chains: map[int64]ChainConfig{31337: {RPCs: n.urls(), Genesis: n.genesis(), MaxGwei: 100, MaxCostUSD: 1000, NativeUSD: 1000}}}}
	for _, j := range jobs {
		key, _ := crypto.GenerateKey()
		r.from[j] = crypto.PubkeyToAddress(key.PublicKey)
		blob, err := keystore.EncryptKey(&keystore.Key{Address: r.from[j], PrivateKey: key}, "pw", 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		f := func(name, text string) string {
			p := filepath.Join(dir, j+"."+name)
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		r.cfg.Jobs[j] = JobConfig{Keystore: f("key", string(blob)), PasswordFile: f("pw", "pw\n"), TokenFile: f("token", token(j)), NeverStop: j == "keeper"}
		n.do("anvil_setBalance", r.from[j], "0xde0b6b3a7640000")
	}
	n.do("anvil_mine", "0x8")
	return r
}

func token(job string) string { return job + strings.Repeat("x", 40) }

// open starts a gate with short waits. stop ends it and frees its folder.
func (r *rig) open(tune func(*worker)) (g *Gate, stop func()) {
	r.t.Helper()
	g, err := Open(context.Background(), r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	g.logf = r.t.Logf
	for _, jobs := range g.workers {
		for _, w := range jobs {
			w.every, w.sender.poll, w.sender.grace = 50*time.Millisecond, 50*time.Millisecond, 400*time.Millisecond
			w.sender.resumeWait, w.sender.sendWait, w.sender.stuckAfter = 600*time.Millisecond, 900*time.Millisecond, 500*time.Millisecond
			w.chain.maxLag, w.chain.restBase, w.chain.restMax, w.chain.retryWait = 5*time.Second, 300*time.Millisecond, time.Second, 10*time.Millisecond
			w.maxPause = 400 * time.Millisecond
			if tune != nil {
				tune(w)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	var once bool
	stop = func() {
		if !once {
			once = true
			cancel()
			<-done
		}
	}
	r.t.Cleanup(stop)
	return g, stop
}

// named is the order with this id, whatever job it is of.
func named(g *Gate, id string) *Order {
	if l := g.orders.list(func(o *Order) bool { return o.ID == id }); len(l) == 1 {
		return l[0]
	}
	return nil
}

func order(id string, i int) *Order {
	return &Order{ID: id, Chain: 31337, Job: "relayer", To: counter, Data: slot(i).Bytes(), NotAfter: time.Now().Add(time.Hour).Unix()}
}

func place(t *testing.T, g *Gate, o *Order) *Order {
	t.Helper()
	p, err := g.Place(o)
	if err != nil {
		t.Fatalf("place %s: %v", o.ID, err)
	}
	return p
}

func until(t *testing.T, g *Gate, id string, what string, ok func(*Order) bool) *Order {
	t.Helper()
	for end := time.Now().Add(40 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		o := named(g, id)
		if ok(o) {
			return o
		}
		if time.Now().After(end) {
			t.Fatalf("%s never became %s: %s %q", id, what, o.State, o.Reason)
		}
	}
}

// inPool waits until the node itself has the newest transaction of the order: the order says "sent" before it leaves.
func inPool(t *testing.T, n *node, g *Gate, id string) *Order {
	t.Helper()
	return until(t, g, id, "known to the node", func(o *Order) bool {
		return len(o.Tries) > 0 && n.num("eth_getTransactionCount", o.From, "pending") > o.Tries[len(o.Tries)-1].Nonce
	})
}

// finalWhileMining makes blocks until the order is final, so nothing depends on how fast the gate was.
func finalWhileMining(t *testing.T, n *node, g *Gate, id string) *Order {
	t.Helper()
	return until(t, g, id, "final", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Final })
}

func is(s State) func(*Order) bool { return func(o *Order) bool { return o.State == s } }

func refusedAs(t *testing.T, err error, code string) {
	t.Helper()
	var no *RefusedError
	if !errors.As(err, &no) || no.Code != code {
		t.Fatalf("got %v; want %s", err, code)
	}
}

// =============================================================================

func TestOrderRunsOnceAndBecomesFinal(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "2")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	place(t, g, order("a", 1)) // asked again at once
	m := until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 })
	if m.State != Mined {
		t.Fatalf("a block that is not final was reported as %s", m.State)
	}
	o := until(t, g, "a", "final", is(Final))
	if o.Success == nil || !*o.Success || o.GasUsed == 0 || o.TxHash == (common.Hash{}) {
		t.Fatalf("final order %+v", o)
	}
	if fin := n.num("eth_blockNumber") - 1; o.Block > fin {
		t.Fatalf("block %d called final at head %d", o.Block, fin+1)
	}
	stop()
	g, _ = r.open(nil)
	if again := place(t, g, order("a", 1)); again.State != Final {
		t.Fatalf("asked again after a restart: %s", again.State)
	}
	time.Sleep(500 * time.Millisecond)
	if n.times(1) != 1 || n.num("eth_getTransactionCount", r.from["relayer"], "latest") != 1 {
		t.Fatalf("it ran %d times", n.times(1))
	}
}

func TestOrdersTheGateDoesNotTake(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer", "keeper")
	g, _ := r.open(nil)
	place(t, g, order("used", 1))
	_, err := g.Place(order("used", 2))
	refusedAs(t, err, "ID_USED")
	for _, id := range []string{"", "a b", strings.Repeat("x", 201), "a/b", "a\n"} {
		_, err = g.Place(order(id, 1))
		refusedAs(t, err, "BAD_ID")
	}
	for _, d := range []time.Duration{-time.Second, 9 * 24 * time.Hour} {
		o := order("end", 1)
		o.NotAfter = time.Now().Add(d).Unix()
		_, err = g.Place(o)
		refusedAs(t, err, "BAD_END")
	}
	o := order("chain", 1)
	o.Chain = 1
	_, err = g.Place(o)
	refusedAs(t, err, "UNKNOWN_CHAIN_OR_JOB")

	until(t, g, "used", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	if err := os.WriteFile(filepath.Join(r.cfg.StateDir, "stop-new"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = g.Place(order("late", 1))
	refusedAs(t, err, "STOPPED")
	place(t, g, order("used", 1)) // a known order is still answered
	k := order("upkeep", 3)
	k.Job = "keeper"
	place(t, g, k) // light-client upkeep is never stopped
	until(t, g, "upkeep", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
}

func TestOrdersThatAreNotSent(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)

	noCode := order("no-code", 1)
	noCode.To = common.HexToAddress("0x1234567890123456789012345678901234567890")
	wouldFail := order("would-fail", 0)
	floor := order("floor", 1)
	floor.GasFloor = 20_000_000
	ceiling := order("ceiling", 1)
	ceiling.GasCeiling = 22_000
	for id, c := range map[string]struct {
		o    *Order
		want string
	}{"no-code": {noCode, "no code"}, "would-fail": {wouldFail, "00aa"}, "floor": {floor, "gas: it asks for at least"}, "ceiling": {ceiling, "above this chain's ceiling"}} {
		place(t, g, c.o)
		if o := until(t, g, id, "failed", is(Failed)); !strings.Contains(o.Reason, c.want) {
			t.Errorf("%s: %q", id, o.Reason)
		}
	}
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); c != 0 {
		t.Fatalf("%d transactions were sent", c)
	}
	ceiling.GasCeiling = 0 // asked again, it is taken again
	place(t, g, ceiling)
	until(t, g, "ceiling", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })

	self := order("clock", 1)
	self.To, self.Data = r.from["relayer"], nil
	place(t, g, self) // the empty transfer to itself needs no code
	until(t, g, "clock", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
}

func TestPriceWaitsAndResumesOrExpires(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	fee := func(gwei int64) {
		for i := 0; i < 4; i++ { // the price is read three blocks below the head
			n.do("anvil_setNextBlockBaseFeePerGas", hexutil.EncodeBig(big.NewInt(gwei*1e9)))
			n.do("anvil_mine", "0x1")
		}
	}
	fee(500)
	g, _ := r.open(nil)
	short := order("short", 2)
	short.NotAfter = time.Now().Add(3 * time.Second).Unix()
	place(t, g, short)
	place(t, g, order("patient", 1))
	until(t, g, "patient", "waiting on price", func(o *Order) bool { return o.State == Queued && strings.HasPrefix(o.Reason, "price: ") })
	if o := until(t, g, "short", "expired", is(Failed)); !strings.HasPrefix(o.Reason, "expired") {
		t.Fatalf("short: %q", o.Reason)
	}
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "pending"); c != 0 {
		t.Fatalf("%d transactions were sent above the limit", c)
	}
	fee(1)
	inPool(t, n, g, "patient")
	n.do("anvil_mine", "0x1")
	until(t, g, "patient", "mined", is(Mined))
	if n.times(1) != 1 || n.times(2) != 0 {
		t.Fatalf("ran %d and %d times", n.times(1), n.times(2))
	}
}

func TestCostCeiling(t *testing.T) {
	gwei := func(g int64) *big.Int { return big.NewInt(g * 1e9) }
	c := newCeiling(gwei(50), 2000_000000, 1_000000) // $1 a transaction at $2000 a token = 0.0005 token = 5 gwei for 100,000 gas
	for _, x := range []struct {
		network, bid *big.Int
		gas          uint64
		want         *big.Int
	}{
		{gwei(4), gwei(4), 100_000, gwei(4)}, {gwei(4), gwei(9), 100_000, gwei(5)}, {gwei(6), gwei(6), 100_000, nil},
		{gwei(50), gwei(90), 1, gwei(50)}, {gwei(51), gwei(51), 1, nil}, {gwei(5), gwei(5), 100_000, gwei(5)},
	} {
		got, err := c(x.network, x.bid, x.gas)
		if (x.want == nil) != (err != nil) || (err == nil && got.Cmp(x.want) != 0) {
			t.Errorf("network %s bid %s gas %d: %v, %v; want %v", x.network, x.bid, x.gas, got, err, x.want)
		}
	}
}

// A block is dropped with the transaction in it. The same signed transaction goes back, so it runs once on the chain that stays.
func TestReorganisationSendsTheSameTransactionAgain(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	snap := n.do("evm_snapshot")
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	n.do("anvil_mine", "0x1")
	first := until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined && o.Block > 0 })
	var ok bool
	if err := json.Unmarshal(n.do("evm_revert", snap), &ok); err != nil || !ok {
		t.Fatalf("revert: %v %v", ok, err)
	}
	n.do("anvil_mine", "0x2")
	if n.times(1) != 0 {
		t.Fatal("the block was not dropped")
	}
	o := until(t, g, "a", "sent again", is(Sent))
	if first.FeeWei == "" || !strings.Contains(o.Reason, "reorganisation") || o.Success != nil || o.GasUsed != 0 || o.Cost != (Cost{}) {
		t.Fatalf("after the reorganisation: %+v", o)
	}
	var second *Order
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		n.do("anvil_mine", "0x1")
		if second = named(g, "a"); second.State == Mined && second.Block > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not mined again: %+v", second)
		}
	}
	if second.TxHash != first.TxHash || n.times(1) != 1 {
		t.Fatalf("hashes %s then %s, ran %d times", first.TxHash, second.TxHash, n.times(1))
	}
	n.do("anvil_mine", "0x50")
	until(t, g, "a", "final", is(Final))
}

// The order says "sent" but the sender has no record of that try: the process ended between the two writes.
func TestSentWithoutRecordIsSentOnce(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	dir := filepath.Join(r.cfg.StateDir, "orders")
	s, err := openOrders(dir)
	if err != nil {
		t.Fatal(err)
	}
	zero := uint64(0)
	lost, old := order("lost", 1), order("old", 2)
	for _, o := range []*Order{lost, old} {
		o.State, o.Nonce, o.Created, o.From = Sent, &zero, time.Now(), r.from["relayer"]
		if err := s.write(o); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(s.file("relayer/old"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["updated"] = time.Now().Add(-8 * 24 * time.Hour)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(s.file("relayer/old"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveOutbox(filepath.Join(r.cfg.StateDir, "sent", fmt.Sprintf("31337-%s.json", strings.ToLower(r.from["relayer"].Hex()))), nil); err != nil {
		t.Fatal(err)
	}
	g, _ := r.open(nil)
	until(t, g, "lost", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	if o := until(t, g, "old", "marked", func(o *Order) bool { return o.Reason != "" }); o.State != Sent || o.Reason != recordGone {
		t.Fatalf("an order whose record may have been pruned: %s %q", o.State, o.Reason)
	}
	time.Sleep(time.Second)
	if o := named(g, "old"); o.State != Sent || n.times(1) != 1 || n.times(2) != 0 {
		t.Fatalf("ran %d and %d times; the old order is %s", n.times(1), n.times(2), o.State)
	}
}

// The real program is killed at random moments and started again. Every order runs exactly once.
func TestKilledProgramSendsEveryOrderOnce(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	bin := filepath.Join(t.TempDir(), "chaingate.exe")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/chaingate").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Listen = l.Addr().String()
	l.Close()
	cfg := filepath.Join(t.TempDir(), "gate.json")
	b, _ := json.Marshal(r.cfg)
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	const orders, kills = 12, 20
	ask := func(i int) (State, bool) {
		body, _ := json.Marshal(map[string]interface{}{"id": fmt.Sprintf("k%d", i), "chain": 31337, "to": counter,
			"data": hexutil.Encode(slot(i).Bytes()), "notAfter": time.Now().Add(time.Hour).Unix()})
		req, _ := http.NewRequest("POST", "http://"+r.cfg.Listen+"/orders", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token("relayer"))
		res, err := (&http.Client{Timeout: time.Second}).Do(req)
		if err != nil {
			return "", false
		}
		defer res.Body.Close()
		var o Order
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&o) != nil {
			t.Errorf("order %d answered %d", i, res.StatusCode)
			return "", false
		}
		return o.State, true
	}
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewSource(seed))
	final := 0
	for k := 0; final < orders; k++ {
		if k > kills+3 {
			t.Fatalf("only %d of %d orders are final", final, orders)
		}
		var logs bytes.Buffer
		cmd := exec.Command(bin, "-config", cfg)
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		life := time.Duration(300+rnd.Intn(4000)) * time.Millisecond
		if k >= kills {
			life = time.Minute
		}
		for end := time.Now().Add(life); time.Now().Before(end) && (k < kills || final < orders); time.Sleep(time.Duration(10+rnd.Intn(60)) * time.Millisecond) {
			final = 0
			for i := 1; i <= min(orders, 1+k); i++ { // new orders keep coming while it is killed
				if s, ok := ask(i); ok && s == Final {
					final++
				}
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if strings.Contains(logs.String(), "another gate uses") {
			t.Fatalf("a killed process kept the folder: %s", logs.String())
		}
		if k < kills {
			final = 0
		}
	}
	for i := 1; i <= orders; i++ {
		if c := n.times(i); c != 1 {
			t.Errorf("order %d ran %d times", i, c)
		}
	}
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); c != orders {
		t.Errorf("%d transactions for %d orders", c, orders)
	}
}

func TestOneGatePerFolderAndOneKeyPerJob(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer", "keeper")
	_, stop := r.open(nil)
	if _, err := Open(context.Background(), r.cfg); err == nil || !strings.Contains(err.Error(), "another gate uses") {
		t.Fatalf("a second gate opened the folder: %v", err)
	}
	stop()
	open := func(change func(k *JobConfig), want string) {
		t.Helper()
		saved := r.cfg.Jobs["keeper"]
		k := saved
		change(&k)
		r.cfg.Jobs["keeper"] = k
		defer func() { r.cfg.Jobs["keeper"] = saved }()
		g, err := Open(context.Background(), r.cfg)
		if err == nil {
			g.lock.Close()
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v; want %q", err, want)
		}
	}
	open(func(k *JobConfig) { k.Keystore = r.cfg.Jobs["relayer"].Keystore }, "same key")
	open(func(k *JobConfig) { k.TokenFile = r.cfg.Jobs["relayer"].TokenFile }, "same token")
	open(func(k *JobConfig) { k.PasswordFile = k.TokenFile }, "does not open")
	// An open order of a job that is no longer configured stops the start.
	s, err := openOrders(filepath.Join(r.cfg.StateDir, "orders"))
	if err != nil {
		t.Fatal(err)
	}
	o := order("orphan", 1)
	o.State, o.Job = Queued, "gone"
	if err := s.write(o); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), r.cfg); err == nil || !strings.Contains(err.Error(), "orphan is open") {
		t.Fatalf("an orphaned order was not noticed: %v", err)
	}
}

func TestSettingsAreChecked(t *testing.T) {
	good := func() *Config {
		return &Config{StateDir: "s", Chains: map[int64]ChainConfig{5: {RPCs: []string{"http://a", "http://b"}, Genesis: slot(1), MaxGwei: 1, MaxCostUSD: 1, NativeUSD: 1}},
			Jobs: map[string]JobConfig{"j": {Keystore: "k", PasswordFile: "p", TokenFile: "t", Chains: []int64{5}}}}
	}
	if err := good().check(); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Config, *ChainConfig, *JobConfig){
		"one host":                       func(_ *Config, c *ChainConfig, _ *JobConfig) { c.RPCs = []string{"http://a/1", "http://a/2"} },
		"a final block without a hash":   func(_ *Config, c *ChainConfig, _ *JobConfig) { c.Final = &FinalBlock{Number: 5} },
		"a final block without a number": func(_ *Config, c *ChainConfig, _ *JobConfig) { c.Final = &FinalBlock{Hash: slot(1)} },
		"no genesis":                     func(_ *Config, c *ChainConfig, _ *JobConfig) { c.Genesis = common.Hash{} },
		"no gwei":                        func(_ *Config, c *ChainConfig, _ *JobConfig) { c.MaxGwei = 0 },
		"no cost":                        func(_ *Config, c *ChainConfig, _ *JobConfig) { c.MaxCostUSD = 0 },
		"no price":                       func(_ *Config, c *ChainConfig, _ *JobConfig) { c.NativeUSD = 1e-9 },
		"no state":                       func(c *Config, _ *ChainConfig, _ *JobConfig) { c.StateDir = "" },
		"no key":                         func(_ *Config, _ *ChainConfig, j *JobConfig) { j.Keystore = "" },
		"no password":                    func(_ *Config, _ *ChainConfig, j *JobConfig) { j.PasswordFile = "" },
		"no token":                       func(_ *Config, _ *ChainConfig, j *JobConfig) { j.TokenFile = "" },
		"strange home":                   func(_ *Config, _ *ChainConfig, j *JobConfig) { j.Chains = []int64{6} },
	} {
		c := good()
		ch, j := c.Chains[5], c.Jobs["j"]
		spoil(c, &ch, &j)
		c.Chains[5], c.Jobs["j"] = ch, j
		if c.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(`{"stateDir":"s","maxGewi":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfig(p); err == nil || !strings.Contains(err.Error(), "maxGewi") {
		t.Errorf("a misspelled field was accepted: %v", err)
	}
	for addr, ok := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "0.0.0.0:1": false, ":1": false, "10.0.0.1:1": false, "localhost:1": false} {
		if (Loopback(addr) == nil) != ok {
			t.Errorf("listen %s: ok=%v", addr, !ok)
		}
	}
}

// =============================================================================
// Reads and the HTTP side
// =============================================================================

func post(t *testing.T, h http.Handler, path, bearer, body string) (int, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %v: %s", path, err, w.Body)
	}
	return w.Code, out
}

func TestReadsAreAnswered(t *testing.T) {
	n := startNode(t, "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	h := g.Handler()
	ask := func(method, params string) map[string]interface{} {
		t.Helper()
		_, out := post(t, h, "/rpc/31337", token("relayer"), `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":`+params+`}`)
		if out["id"] != float64(7) {
			t.Fatalf("%s: id %v", method, out["id"])
		}
		return out
	}
	head := n.num("eth_blockNumber")
	recent := hexutil.EncodeUint64(head - 3)
	var real map[string]interface{}
	if err := json.Unmarshal(n.do("eth_getBlockByNumber", recent, false), &real); err != nil {
		t.Fatal(err)
	}
	if b := ask("eth_getBlockByNumber", `["latest",false]`)["result"].(map[string]interface{}); b["hash"] != real["hash"] || b["number"] != recent || b["timestamp"] != real["timestamp"] {
		t.Fatalf("latest is %v %v; want %v", b["number"], b["hash"], recent)
	}
	if b := ask("eth_getBlockByHash", fmt.Sprintf(`["%s",false]`, real["hash"]))["result"].(map[string]interface{}); b["number"] != recent {
		t.Fatalf("by hash: %v", b)
	}
	if b := ask("eth_getBlockByNumber", `["finalized",false]`)["result"].(map[string]interface{}); b["number"] != hexutil.EncodeUint64(head-2) {
		t.Fatalf("finalized is %v at head %d", b["number"], head)
	}
	call := fmt.Sprintf(`{"to":"%s","data":"%s"}`, counter, slot(0))
	for method, want := range map[string]struct{ params, result string }{
		"eth_chainId":      {`[]`, "0x7a69"},
		"eth_blockNumber":  {`[]`, recent},
		"eth_getCode":      {fmt.Sprintf(`["%s","latest"]`, counter), counterCode},
		"eth_getBalance":   {fmt.Sprintf(`["%s"]`, r.from["relayer"]), "0xde0b6b3a7640000"},
		"eth_getStorageAt": {fmt.Sprintf(`["%s","%s","latest"]`, counter, slot(1)), common.Hash{}.Hex()},
	} {
		if got := ask(method, want.params)["result"]; got != want.result {
			t.Errorf("%s = %v; want %s", method, got, want.result)
		}
	}
	// A refusal by the contract comes back with its data; with the code replaced, the same call runs.
	e := ask("eth_call", `[`+call+`,"latest"]`)["error"].(map[string]interface{})
	if e["code"] != float64(3) || e["data"] != "0x"+strings.Repeat("0", 62)+"aa" {
		t.Fatalf("revert: %v", e)
	}
	if got := ask("eth_call", fmt.Sprintf(`[%s,"latest",{"%s":{"code":"0x60015f5260205ff3"}}]`, call, counter))["result"]; got != slot(1).Hex() {
		t.Fatalf("with the code replaced: %v", got)
	}
	if got := ask("eth_call", fmt.Sprintf(`[%s,"latest",{"%s":{"code":"0x425f5260205ff3"}},{"time":"0x70000000"}]`, call, counter))["result"]; got != slot(0x70000000).Hex() {
		t.Errorf("the block override is not used: %v", got)
	}
	if e := ask("eth_estimateGas", `[`+call+`,"latest"]`)["error"].(map[string]interface{}); e["code"] != float64(3) {
		t.Errorf("the estimate of a call that reverts: %v", e)
	}
	gas, _ := ask("eth_estimateGas", fmt.Sprintf(`[%s,"latest",{"%s":{"code":"0x60015f5260205ff3"}}]`, call, counter))["result"].(string)
	if n, err := hexutil.DecodeUint64(gas); err != nil || n < 21000 || n > 40000 {
		t.Errorf("estimate %q", gas)
	}
	runs := fmt.Sprintf(`{"%s":{"code":"0x60015f5260205ff3"}}`, counter)
	for _, params := range []string{`[]`, `[` + call + `,"finalized",` + runs + `]`, `[` + call + `,"latest",` + runs + `,{}]`} { // the same call, which runs
		if ask("eth_estimateGas", params)["error"] == nil {
			t.Errorf("eth_estimateGas %s was answered", params)
		}
	}
	if ask("eth_call", `[`+call+`,"latest",{},{},{}]`)["error"] == nil {
		t.Error("a parameter nobody reads was passed over")
	}
	if out := ask("eth_getTransactionReceipt", fmt.Sprintf(`["%s"]`, slot(9))); out["result"] != nil || out["error"] != nil {
		t.Fatalf("unknown receipt: %v", out)
	}
	if out := ask("eth_getLogs", fmt.Sprintf(`[{"address":"%s","fromBlock":"0x0","toBlock":"latest"}]`, counter)); out["error"] != nil || len(out["result"].([]interface{})) != 0 {
		t.Fatalf("logs: %v", out)
	}
	for method, params := range map[string]string{"eth_sendRawTransaction": `["0x"]`, "eth_getLogs": `[{"fromBlock":"0x0"}]`, "eth_getBlockByNumber": `["0xffffff",false]`,
		"eth_call": `[` + call + `,"pending"]`, "eth_getBalance": `[]`, "debug_traceTransaction": `[]`, "eth_getBlockByHash": `["latest"]`} {
		if out := ask(method, params); out["error"] == nil {
			t.Errorf("%s %s was answered: %v", method, params, out["result"])
		}
	}
	if _, out := post(t, h, "/rpc/1", token("relayer"), `{"id":1,"method":"eth_chainId"}`); out["error"] == nil {
		t.Error("a chain that is not served was answered")
	}
}

// Two nodes of one chain id that hold different chains: nothing is answered and nothing is sent.
func TestProvidersThatDisagreeAnswerNothing(t *testing.T) {
	a, b := startNode(t, "--no-mining"), startNode(t, "--no-mining")
	r := newRig(t, a, "relayer")
	b.do("anvil_setBalance", r.from["relayer"], "0xde0b6b3a7640000")
	b.do("evm_increaseTime", 5000)
	b.do("anvil_mine", "0x8")
	c := r.cfg.Chains[31337]
	c.RPCs = []string{a.urls()[0], b.urls()[1]}
	r.cfg.Chains[31337] = c
	g, _ := r.open(nil)
	_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), `{"id":1,"method":"eth_blockNumber"}`)
	if e, _ := out["error"].(map[string]interface{}); e == nil || !strings.Contains(e["message"].(string), "providers disagree") {
		t.Fatalf("answered %v", out)
	}
	place(t, g, order("a", 1))
	time.Sleep(time.Second)
	if o := named(g, "a"); o.State != Queued || a.num("eth_getTransactionCount", r.from["relayer"], "pending") != 0 {
		t.Fatalf("sent while the providers disagree: %+v", o)
	}
	_, health := 0, httptest.NewRecorder()
	g.Handler().ServeHTTP(health, httptest.NewRequest("GET", "/health", nil))
	if !strings.Contains(health.Body.String(), "providers disagree") || !strings.Contains(health.Body.String(), `"queued":1`) {
		t.Fatalf("health does not say so: %s", health.Body)
	}
}

func TestOrdersOverHTTP(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer", "keeper")
	g, _ := r.open(nil)
	h := g.Handler()
	end := time.Now().Add(time.Hour).Unix()
	body := fmt.Sprintf(`{"id":"x","chain":31337,"to":"%s","data":"%s","notAfter":%d}`, counter, slot(4), end)
	for _, tok := range []string{"", "wrong", token("relayer") + "x"} {
		if code, _ := post(t, h, "/orders", tok, body); code != 401 {
			t.Fatalf("token %q got %d", tok, code)
		}
	}
	for _, bad := range []string{fmt.Sprintf(`{"id":"v","chain":31337,"to":"%s","value":1,"notAfter":%d}`, counter, end),
		fmt.Sprintf(`{"id":"v","chain":31337,"data":"0x01","notAfter":%d}`, end), `{`} {
		if code, _ := post(t, h, "/orders", token("relayer"), bad); code != 400 {
			t.Fatalf("%s got %d", bad, code)
		}
	}
	if code, o := post(t, h, "/orders", token("relayer"), body); code != 200 || o["state"] != "queued" || o["job"] != "relayer" {
		t.Fatalf("%d %v", code, o)
	}
	for tok, want := range map[string]int{token("relayer"): 200, token("keeper"): 404, "": 401} {
		req := httptest.NewRequest("GET", "/orders/x", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("reading the order: %d, want %d", w.Code, want)
		}
	}
	until(t, g, "x", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })

	if code, o := post(t, h, "/orders", token("relayer"), fmt.Sprintf(`{"id":"tick","chain":31337,"notAfter":%d}`, end)); code != 200 ||
		o["to"] != strings.ToLower(r.from["relayer"].Hex()) {
		t.Fatalf("a tick: %d %v", code, o)
	}
	until(t, g, "tick", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	if code, o := post(t, h, "/orders", token("relayer"), fmt.Sprintf(`{"id":"t2","chain":5,"notAfter":%d}`, end)); code != 409 || o["error"] != "UNKNOWN_CHAIN_OR_JOB" {
		t.Fatalf("a tick of a chain that is not served: %d %v", code, o)
	}
}

// =============================================================================
// What several providers' answers add up to
// =============================================================================

type codedErr struct {
	code int
	msg  string
	data interface{}
}

func (e codedErr) Error() string          { return e.msg }
func (e codedErr) ErrorCode() int         { return e.code }
func (e codedErr) ErrorData() interface{} { return e.data }

func TestVerdicts(t *testing.T) {
	ok, poor, late, known := reply[struct{}]{}, reply[struct{}]{err: errors.New("insufficient funds for gas")},
		reply[struct{}]{err: errors.New("timeout")}, reply[struct{}]{err: errors.New("already known")}
	for i, c := range []struct {
		rs       []reply[struct{}]
		sent, no bool
	}{{[]reply[struct{}]{poor, ok}, true, false}, {[]reply[struct{}]{poor, known}, true, false}, {[]reply[struct{}]{poor, poor}, false, true},
		{[]reply[struct{}]{poor, late}, false, false}, {[]reply[struct{}]{late, poor}, false, false}, {nil, false, false}} {
		err := sendVerdict(c.rs)
		if (err == nil) != c.sent || (err != nil && isDefinitiveRejection(err.Error()) != c.no) {
			t.Errorf("send %d: %v", i, err)
		}
	}

	est := func(v uint64) reply[uint64] { return reply[uint64]{val: v} }
	rev := reply[uint64]{err: codedErr{3, "execution reverted", "0xaabb"}}
	down := reply[uint64]{err: errors.New("503")}
	for i, c := range []struct {
		rs    []reply[uint64]
		want  uint64
		fails bool
	}{{[]reply[uint64]{est(5), est(9), down}, 9, false}, {[]reply[uint64]{est(5), est(1000)}, 0, false},
		{[]reply[uint64]{est(5), est(6), est(1000)}, 6, false}, {[]reply[uint64]{est(1), est(6), est(5)}, 5, false}, {[]reply[uint64]{rev, rev, down}, 0, true}, {[]reply[uint64]{rev, est(5)}, 0, false},
		{[]reply[uint64]{rev, down}, 0, false}, {[]reply[uint64]{est(5), down}, 0, false}, {[]reply[uint64]{rev, rev, est(5)}, 0, false}} {
		got, err := estimateVerdict(1, c.rs)
		var would *WouldFailError
		if got != c.want || errors.As(err, &would) != c.fails || (err == nil) != (c.want > 0) {
			t.Errorf("estimate %d: %d %v", i, got, err)
		}
		if c.fails && (strings.Contains(strings.ToLower(err.Error()), "revert") || !strings.Contains(err.Error(), "0xaabb")) {
			t.Errorf("estimate %d: %q must carry the data and not the word the sender sends on", i, err)
		}
	}

	num := func(vs ...int64) (rs []reply[*big.Int]) {
		for _, v := range vs {
			rs = append(rs, reply[*big.Int]{val: big.NewInt(v)})
		}
		return append(rs, reply[*big.Int]{err: errors.New("down")})
	}
	for _, c := range []struct {
		in   []reply[*big.Int]
		want int64
	}{{num(9, 1), 1}, {num(5, 900, 1), 5}, {num(4, 1, 900, 3), 3}} {
		if got, err := lowerMiddle(1, "x", c.in); err != nil || got.Int64() != c.want {
			t.Errorf("lowerMiddle = %v %v; want %d", got, err, c.want)
		}
	}
	if _, err := lowerMiddle(1, "x", num(5)); err == nil {
		t.Error("one answer set a price")
	}
	if asRevert(errors.New("execution reverted")) != nil || asRevert(codedErr{-32000, "header not found", nil}) != nil {
		t.Error("an error that is no refusal by the contract was read as one")
	}
}
