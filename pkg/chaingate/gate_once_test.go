package chaingate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// =============================================================================
// An order runs once, whatever happens to keys, files, nonces and refused transactions
// =============================================================================

// D3. The key of a job is changed, or its record is lost, while an order is in flight.
func TestChangedKeyAndLostRecordStopTheStart(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	stop()
	refused := func(want string) {
		t.Helper()
		g, err := Open(context.Background(), r.cfg)
		if err == nil {
			g.lock.Close()
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v; want %q", err, want)
		}
	}
	ks := r.cfg.Jobs["relayer"].Keystore
	old, err := os.ReadFile(ks)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := crypto.GenerateKey()
	blob, _ := keystore.EncryptKey(&keystore.Key{Address: crypto.PubkeyToAddress(key.PublicKey), PrivateKey: key}, "pw", 2, 1)
	write := func(b []byte) {
		if err := os.WriteFile(ks, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(blob)
	refused("bring the old key back")
	write(old)
	rec := filepath.Join(r.cfg.StateDir, "sent", fmt.Sprintf("31337-%s.json", strings.ToLower(r.from["relayer"].Hex())))
	if err := os.Rename(rec, rec+".away"); err != nil {
		t.Fatal(err)
	}
	refused("is gone")
	if err := os.Rename(rec+".away", rec); err != nil {
		t.Fatal(err)
	}
	g, stop = r.open(nil)
	n.mine(1, 0)
	until(t, g, "a", "mined", is(Mined))
	n.do("anvil_mine", "0x60")
	until(t, g, "a", "final", is(Final))
	once(t, n, 1)
	// With everything ended, a new key may come. An order that ended after it was signed with the old one is not taken again.
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.State = Failed }); err != nil {
		t.Fatal(err)
	}
	stop()
	write(blob)
	g, _ = r.open(nil)
	_, err = g.Place(order("a", 1))
	refusedAs(t, err, "OTHER_KEY")
}

// failing is a sender's client whose first broadcast is refused by everybody, with something done at that moment.
type failing struct {
	senderBackend
	first func()
}

func (f *failing) EstimateGas(ctx context.Context, m ethereum.CallMsg) (uint64, error) {
	return f.senderBackend.(gasEstimator).EstimateGas(ctx, m)
}

func (f *failing) SendTransaction(ctx context.Context, tx *types.Transaction) error {
	if f.first != nil {
		f.first()
		f.first = nil
		return errors.New("insufficient funds")
	}
	return f.senderBackend.SendTransaction(ctx, tx)
}

// D4a. The refused record could not be removed from the disk, so a restart finds it in flight beside the queued order.
func TestRefusedRecordComesBackWithARestart(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	block := ""
	g, stop := r.open(func(w *worker) {
		like(w)
		block = w.sender.outbox.path + ".tmp"
		w.every = time.Hour // no second try in this process
		w.sender.client = &failing{w.sender.client, func() { _ = os.Mkdir(block, 0o700) }}
	})
	place(t, g, order("a", 1))
	until(t, g, "a", "refused", func(o *Order) bool { return o.State == Queued && o.Reason != "" })
	stop()
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	g, _ = r.open(like)
	n.mine(20, 200*time.Millisecond)
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	once(t, n, 1)
}

// What was signed is saved in the order before it can leave: when that cannot be written, nothing goes out.
func TestUnsavedSignatureIsNotSent(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	w := g.workers[31337]["relayer"]
	place(t, g, order("a", 1))
	block := g.orders.file("relayer/a") + ".tmp"
	sign := w.sender.sign
	w.sender.sign = func(tx *types.Transaction) (*types.Transaction, error) {
		if err := os.Mkdir(block, 0o700); err != nil {
			t.Fatal(err)
		}
		return sign(tx)
	}
	_ = w.send(context.Background(), named(g, "a"))
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "pending"); c != 0 || len(named(g, "a").Tries) != 0 {
		t.Fatalf("%d transactions went out without a trace", c)
	}
}

// D4b. A state folder whose name looks like a pattern. And an order's file that cannot be read stops the start.
func TestOrdersAreReadFromAnyFolder(t *testing.T) {
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	r.cfg.StateDir = filepath.Join(t.TempDir(), "gate[1]")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "final", is(Final))
	stop()
	g, stop = r.open(nil)
	if o := place(t, g, order("a", 1)); o.State != Final {
		t.Fatalf("the order was forgotten: %s", o.State)
	}
	stop()
	once(t, n, 1)
	if err := os.WriteFile(g.orders.file("relayer/a"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openOrders(g.orders.dir); err == nil {
		t.Fatal("an unreadable order was passed over")
	}
}

// Two jobs may use one name: they are two orders.
func TestEachJobHasItsOwnNames(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer", "keeper")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	k := order("a", 2)
	k.Job = "keeper"
	place(t, g, k)
	for end := time.Now().Add(20 * time.Second); n.times(1) != 1 || n.times(2) != 1; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("ran %d and %d times", n.times(1), n.times(2))
		}
	}
}

// D6. Both providers refuse a transaction, one keeps it and uses it later: the order is found to have run.
func TestRefusedTransactionThatRunsAnyway(t *testing.T) {
	for _, later := range []string{"before the next try", "beside the next try"} {
		t.Run(later, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
			r := newRig(t, n, "relayer")
			var mu sync.Mutex
			kept, taken := "", false
			p := startProxy(t, n, 2, func(m string, p []json.RawMessage, _ json.RawMessage) string {
				mu.Lock()
				defer mu.Unlock()
				if m != "eth_sendRawTransaction" || taken {
					return ""
				}
				if kept == "" {
					_ = json.Unmarshal(p[0], &kept)
				}
				return `"error":{"code":-32000,"message":"insufficient funds for gas * price + value"}`
			})
			r.rpcs(n.urls()[0], p.url)
			n.do("anvil_setBalance", r.from["relayer"], "0x0")
			n.do("anvil_mine", "0x8")
			g, stop := r.open(like)
			place(t, g, order("a", 1))
			until(t, g, "a", "refused", func(o *Order) bool { return o.State == Queued && strings.Contains(o.Reason, "nsufficient") })
			stop() // so that the order of what follows is fixed
			mu.Lock()
			first := kept
			taken = true
			mu.Unlock()
			n.do("anvil_setBalance", r.from["relayer"], "0xde0b6b3a7640000")
			if later == "beside the next try" { // the gate's next transaction is in flight when the kept one is mined in its place
				n.do("anvil_mine", "0x5") // another base fee, so another transaction
				g, stop = r.open(like)
				until(t, g, "a", "sent again", func(o *Order) bool { return o.State == Sent && len(o.Tries) > 1 })
				stop()
				n.do("anvil_dropAllTransactions")
			}
			n.do("eth_sendRawTransaction", first)
			n.do("anvil_mine", "0x1")
			once(t, n, 1)
			g, _ = r.open(like)
			n.mine(25, 200*time.Millisecond)
			until(t, g, "a", "final", is(Final))
			once(t, n, 1)
		})
	}
}

// What was signed for a spent nonce may have run with its receipt still missing: nothing is sent until that has lasted.
func TestMissingReceiptOfASpentNonceIsWaitedFor(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	w := g.workers[31337]["relayer"]
	place(t, g, order("a", 1))
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.From, o.Tries = w.from, []Try{{0, slot(1)}, {1, slot(2)}} }); err != nil {
		t.Fatal(err)
	}
	look := func(nonce uint64) bool {
		t.Helper()
		ok, err := w.earlier(context.Background(), named(g, "a"), nonce)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if look(0) || named(g, "a").Reason != signedAhead {
		t.Fatal("a transaction was signed for a later nonce; a new one could run beside it")
	}
	if look(2) {
		t.Fatal("not waited at all")
	}
	if time.Sleep(150 * time.Millisecond); look(2) {
		t.Fatal("not waited long enough")
	}
	if time.Sleep(300 * time.Millisecond); !look(2) {
		t.Fatal("waited for ever")
	}
	if look(2) {
		t.Fatal("the wait of one try counted for the next")
	}
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.State = Failed }); err != nil {
		t.Fatal(err)
	}
	if o := place(t, g, order("a", 1)); o.State != Queued || o.From != w.from || len(o.Tries) != 2 {
		t.Fatalf("what was signed for it is forgotten when it is asked for again: %s %v", o.State, o.Tries)
	}
}

// Before a new signature: an unclear answer about an earlier one stops it, and so does the sender's own record.
func TestNothingIsSignedWhileAnEarlierOneIsUnclear(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined })
	stop()
	w, ctx := g.workers[31337]["relayer"], context.Background()
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.State, o.Nonce, o.Tries = Queued, nil, nil }); err != nil { // its state was lost
		t.Fatal(err)
	}
	if ok, err := w.earlier(ctx, named(g, "a"), 1); ok || err != nil || named(g, "a").State != Sent {
		t.Fatalf("the record says it ran: go on %v, %v, %s", ok, err, named(g, "a").State)
	}
	place(t, g, order("b", 2))
	if _, err := g.orders.change("relayer/b", func(o *Order) { o.From, o.Tries = w.from, []Try{{1, slot(1)}} }); err != nil {
		t.Fatal(err)
	}
	p.set(answer("eth_getTransactionReceipt", `"error":{"code":-32603,"message":"broken"}`))
	if ok, err := w.earlier(ctx, named(g, "b"), 1); ok || err == nil {
		t.Fatalf("nobody knows whether the earlier one ran: go on %v, %v", ok, err)
	}
	p.set(nil)
	if ok, err := w.earlier(ctx, named(g, "b"), 1); !ok || err != nil {
		t.Fatalf("it did not run and its nonce is free: go on %v, %v", ok, err)
	}
}

// A foreign transaction takes the nonce: the order goes out again, once, after the wait.
func TestNonceUsedByAnotherTransaction(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, stop := r.open(like)
	place(t, g, order("a", 1))
	until(t, g, "a", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	stop()
	n.do("anvil_dropAllTransactions")
	n.do("anvil_setNonce", r.from["relayer"], "0x3")
	n.do("anvil_mine", "0x5")
	g, _ = r.open(like)
	time.Sleep(300 * time.Millisecond)
	if o := named(g, "a"); o.State != Sent || *o.Nonce != 0 {
		t.Fatalf("given up before the wait was over: %s", o.State)
	}
	n.mine(25, 200*time.Millisecond)
	o := until(t, g, "a", "final", is(Final))
	if *o.Nonce != 3 || len(o.Tries) != 2 {
		t.Fatalf("nonce %d after %v", *o.Nonce, o.Tries)
	}
	once(t, n, 1)
}

// Two orders at one time: the second waits for the first and follows it in the nonces.
func TestOneAtATime(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	place(t, g, order("b", 2))
	until(t, g, "a", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	time.Sleep(2500 * time.Millisecond)
	if o := named(g, "b"); o.State != Queued || len(o.Tries) != 0 {
		t.Fatalf("b went out while a is open: %s", o.State)
	}
	n.mine(1, 0)
	until(t, g, "b", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	if o := named(g, "b"); o.Tries[0].Nonce != 1 {
		t.Fatalf("b has nonce %d", o.Tries[0].Nonce)
	}
}

// The chain still shows the old nonce after the gate's own transaction: the gate's record counts.
func TestOwnRecordGoesBeforeASlowNonce(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(append(n.urls(), p.url)...)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined })
	p.set(answer("eth_getTransactionCount", `"result":"0x0"`))
	place(t, g, order("b", 2))
	if o := until(t, g, "b", "sent", func(o *Order) bool { return len(o.Tries) > 0 }); o.Tries[0].Nonce != 1 {
		t.Fatalf("b was signed for nonce %d", o.Tries[0].Nonce)
	}
}

// The order is final with its block, not one before it.
func TestFinalWithItsBlock(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "4")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	n.mine(1, 0)
	o := until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 })
	final := func() uint64 {
		var b struct{ Number string }
		var v uint64
		_ = json.Unmarshal(n.do("eth_getBlockByNumber", "finalized", false), &b)
		_, _ = fmt.Sscanf(b.Number, "0x%x", &v)
		return v
	}
	for final() < o.Block-1 {
		n.mine(1, 0)
	}
	time.Sleep(700 * time.Millisecond)
	if s := named(g, "a").State; s != Mined {
		t.Fatalf("its block %d is not final yet (%d): %s", o.Block, final(), s)
	}
	n.mine(1, 0)
	until(t, g, "a", "final", is(Final))
}

// A transaction that runs and fails is reported so.
func TestFailedTransactionIsNotASuccess(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "sent", func(o *Order) bool { return len(o.Tries) > 0 })
	time.Sleep(300 * time.Millisecond)
	n.do("anvil_setCode", counter, "0x5f5ffd") // it would have run when it was asked for
	n.do("anvil_mine", "0x6")
	if o := until(t, g, "a", "final", is(Final)); o.Success == nil || *o.Success {
		t.Fatalf("a reverted transaction: success %v", o.Success)
	}
}

func TestBlockGasLimitHolds(t *testing.T) {
	n := startNode(t, "--block-time", "1", "--gas-limit", "1000000")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	o := order("a", 1)
	o.GasFloor = 995_000 // under the gate's limit, above 99 % of a block
	place(t, g, o)
	if o := until(t, g, "a", "failed", is(Failed)); !strings.Contains(o.Reason, "the limit here is 990000") {
		t.Fatal(o.Reason)
	}
}

// The stop file: orders are refused while it is there or cannot be looked at, and taken again after it is gone (A10).
func TestStopAndResume(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	f := filepath.Join(r.cfg.StateDir, "stop-new")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := g.Place(order("a", 1))
	refusedAs(t, err, "STOPPED")
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	place(t, g, order("a", 1))
	until(t, g, "a", "mined", func(o *Order) bool { return o.State == Mined || o.State == Final })
	if !(&Gate{stateDir: "bad\x00name"}).stopped() {
		t.Error("a stop file that cannot be looked at counts as absent")
	}
}

func TestShortTokenIsRefused(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	if err := os.WriteFile(r.cfg.Jobs["relayer"].TokenFile, []byte(strings.Repeat("x", 31)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), r.cfg); err == nil || !strings.Contains(err.Error(), "shorter than 32") {
		t.Fatalf("%v", err)
	}
}
