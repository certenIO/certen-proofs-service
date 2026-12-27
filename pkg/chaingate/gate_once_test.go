package chaingate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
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
	inPool(t, n, g, "a")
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
	t.Parallel()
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
	until(t, g, "a", "mined", func(o *Order) bool { n.mine(1, 50*time.Millisecond); return o.State == Mined || o.State == Final })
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
	t.Parallel()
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

// refuser is two providers in front of a node that refuse transactions while on. What they refused is kept.
type refuser struct {
	mu        sync.Mutex
	on        bool
	kept      []string
	sent      int // how often one provider was given a transaction
	callsOnly bool
	only      []byte // when set: refuses only transactions with this in their data
	why       string
	refused   func() // called at each refusal
	a, b      *proxy
}

func refuseAll(t *testing.T, n *node, r *rig) *refuser {
	x := &refuser{on: true, why: "insufficient funds for gas * price + value"}
	f := func(m string, p []json.RawMessage, _ json.RawMessage) string {
		x.mu.Lock()
		defer x.mu.Unlock()
		if m != "eth_sendRawTransaction" || !x.on {
			return ""
		}
		var raw string
		_ = json.Unmarshal(p[0], &raw)
		tx := new(types.Transaction)
		if err := tx.UnmarshalBinary(common.FromHex(raw)); err != nil || (x.callsOnly && len(tx.Data()) == 0) || !bytes.Contains(tx.Data(), x.only) {
			return ""
		}
		if !slices.Contains(x.kept, raw) {
			x.kept = append(x.kept, raw)
		}
		x.sent++
		if x.refused != nil {
			x.refused()
		}
		return `"error":{"code":-32000,"message":"` + x.why + `"}`
	}
	x.a, x.b = startProxy(t, n, 2, f), startProxy(t, n, 3, f)
	r.rpcs(x.a.url, x.b.url)
	return x
}

// first is the first transaction that was refused. From now on they take what they are given.
func (x *refuser) first() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.on = false
	return x.kept[0]
}

func isRefused(o *Order) bool {
	return o.State == Queued && len(o.Tries) > 0 && strings.Contains(o.Reason, "nsufficient")
}

// Both providers refuse a transaction, one keeps it and uses it later: the order is found to have run.
func TestRefusedTransactionThatRunsAnyway(t *testing.T) {
	for _, later := range []string{"before the next try", "beside the next try"} {
		t.Run(later, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
			r := newRig(t, n, "relayer")
			x := refuseAll(t, n, r)
			n.do("anvil_mine", "0x8")
			g, stop := r.open(like)
			place(t, g, order("a", 1))
			until(t, g, "a", "refused", isRefused)
			stop() // so that the order of what follows is fixed
			first := x.first()
			if later == "beside the next try" { // the gate's next transaction is in flight when the kept one is mined in its place
				n.do("anvil_mine", "0x5") // another base fee, so another transaction
				g, stop = r.open(like)
				until(t, g, "a", "sent again", func(o *Order) bool { return o.State == Sent && len(o.Tries) > 1 })
				inPool(t, n, g, "a")
				stop()
				n.do("anvil_dropAllTransactions")
			}
			n.do("eth_sendRawTransaction", first)
			n.do("anvil_mine", "0x1")
			once(t, n, 1)
			g, _ = r.open(like)
			finalWhileMining(t, n, g, "a")
			once(t, n, 1)
		})
	}
}

// Order a was refused and kept; order b was sent with the same nonce; a's transaction takes it. Until that is final a
// reorganisation can give the nonce back to b's, so b is not signed for a second one. Neither waits for ever.
func TestKeptTransactionAndReorganisation(t *testing.T) {
	for _, reorg := range []bool{true, false} {
		t.Run(fmt.Sprint("reorganisation ", reorg), func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
			r := newRig(t, n, "relayer")
			x := refuseAll(t, n, r)
			g, stop := r.open(like)
			place(t, g, order("a", 1))
			until(t, g, "a", "refused", isRefused)
			stop()
			first := x.first()
			if _, err := g.orders.change("relayer/a", func(o *Order) { o.Created = o.Created.Add(time.Hour) }); err != nil { // b goes first
				t.Fatal(err)
			}
			place(t, g, order("b", 2))
			g, _ = r.open(like)
			inPool(t, n, g, "b")
			n.do("anvil_dropAllTransactions")
			snap := n.do("evm_snapshot")
			n.do("eth_sendRawTransaction", first)
			n.mine(20, 150*time.Millisecond) // five times the wait after which a missing receipt is believed
			once(t, n, 1)
			if o := named(g, "b"); n.times(2) != 0 || len(o.Tries) != 1 {
				t.Fatalf("a reorganisation could still bring b's first transaction back: ran %d, signed %v", n.times(2), o.Tries)
			}
			if reorg {
				n.do("evm_revert", snap)
				n.do("anvil_dropAllTransactions")
			}
			finalWhileMining(t, n, g, "b")
			finalWhileMining(t, n, g, "a")
			once(t, n, 1)
			once(t, n, 2)
		})
	}
}

// The kept transaction is found mined and has no record here. Nothing is sent above it until it is final: if its block were
// dropped, nobody could fill the nonce below.
func TestNothingIsSentAboveAForeignNonceThatIsNotFinal(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "refused", isRefused)
	snap := n.do("evm_snapshot")
	n.do("eth_sendRawTransaction", x.first())
	n.do("anvil_mine", "0x1")
	until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 })
	n.do("anvil_mine", "0x4")
	place(t, g, order("b", 2))
	if o := until(t, g, "b", "waiting", func(o *Order) bool { return o.Reason != "" }); len(o.Tries) != 0 || !strings.Contains(o.Reason, "no record of") {
		t.Fatalf("%v %q", o.Tries, o.Reason)
	}
	n.do("evm_revert", snap)
	n.do("anvil_dropAllTransactions")
	for _, id := range []string{"a", "b"} {
		until(t, g, id, "mined", func(o *Order) bool { n.mine(1, 50*time.Millisecond); return o.Block > 0 && n.times(1) == 1 })
	}
	n.do("anvil_mine", "0x60")
	until(t, g, "a", "final", is(Final))
	until(t, g, "b", "final", is(Final))
	once(t, n, 1)
	once(t, n, 2)
}

// The sender's records are dropped after a time; the gate's own final orders still say whose the nonce below was.
func TestOwnFinalOrderIsKnownWithoutItsRecord(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "8")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	n.do("anvil_mine", "0x40")
	until(t, g, "a", "final", is(Final))
	stop()
	if err := saveOutbox(g.workers[31337]["relayer"].sender.outbox.path, nil); err != nil {
		t.Fatal(err)
	}
	g, _ = r.open(nil)
	place(t, g, order("b", 2))
	inPool(t, n, g, "b") // no new block: there is nothing to wait for
}

// The record at a nonce can be another order's: it is not put back in flight for this one.
func TestReopenOnlyTheOrdersOwnRecord(t *testing.T) {
	b, err := openTxOutbox(filepath.Join(t.TempDir(), "r.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.put(&outboxEntry{Nonce: 3, Owner: "relayer/b"}); err != nil {
		t.Fatal(err)
	}
	b.resolve(3, "consumed elsewhere")
	if b.reopen(3, "relayer/a"); b.has(3) {
		t.Fatal("b's transaction goes out again for a")
	}
	if b.reopen(3, "relayer/b"); !b.has(3) {
		t.Fatal("its own does not")
	}
}

// refuseCalls refuses only transactions with data, so the gate's own empty transfer goes through.
func (x *refuser) refuseCalls() { x.mu.Lock(); x.callsOnly = true; x.mu.Unlock() }

func freedBy(t *testing.T, g *Gate, id string) []*Order {
	t.Helper()
	return g.orders.view(named(g, id)).FreedBy
}

// The clock of the machine steps back after an order has ended and its nonce was used up. The order stays ended, also after a restart, and is never signed again.
func TestAnEndedOrderStaysEnded(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart ", restart), func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "8")
			r := newRig(t, n, "relayer")
			x := refuseAll(t, n, r)
			x.refuseCalls()
			var back atomic.Int64
			tune := func(w *worker) { w.clock = func() time.Time { return time.Now().Add(-time.Duration(back.Load())) } }
			g, stop := r.open(tune)
			a := order("a", 1)
			a.NotAfter = time.Now().Add(2 * time.Second).Unix()
			place(t, g, a)
			until(t, g, "a", "being freed", func(*Order) bool { return n.num("eth_getTransactionCount", r.from["relayer"], "pending") == 1 })
			back.Store(int64(time.Hour))
			if restart {
				stop()
				g, _ = r.open(tune)
			}
			tries := len(named(g, "a").Tries)
			o := until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Failed })
			if used := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); used != 1 || len(o.Tries) != tries || n.times(1) != 0 || !strings.HasPrefix(o.Reason, "expired") {
				t.Fatalf("%d nonces are used, and it was signed %d times, %d of them after its end: %s", used, len(o.Tries), len(o.Tries)-tries, o.Reason)
			}
		})
	}
}

// The same when only the sender saw the end: it raised no fee because of it, every provider refused the old transaction as too cheap,
// and the clock steps back before the order is looked at again.
func TestAnEndThatOnlyTheSenderSawStays(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	a := order("a", 1)
	a.NotAfter = time.Now().Add(time.Hour).Unix()
	x.on, x.only, x.why = false, a.Data, "max fee per gas less than block base fee"
	var ahead atomic.Int64
	x.refused = func() { ahead.Store(0) }
	g, _ := r.open(func(w *worker) {
		w.sender.stuckAfter = 300 * time.Millisecond
		w.clock = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	})
	place(t, g, a)
	inPool(t, n, g, "a")
	ahead.Store(int64(2 * time.Hour))
	time.Sleep(100 * time.Millisecond) // a pass that read the clock before goes on without the end
	x.mu.Lock()
	x.on = true
	x.mu.Unlock()
	n.do("anvil_dropAllTransactions")
	until(t, g, "a", "refused", func(o *Order) bool { return o.State != Sent })
	place(t, g, order("b", 2))
	finalWhileMining(t, n, g, "b")
	o := until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return !o.open() })
	if o.State != Failed || len(o.Tries) != 1 || n.times(1) != 0 || !strings.HasPrefix(o.Reason, "expired") {
		t.Fatalf("%s %q, signed %d times, ran %d times", o.State, o.Reason, len(o.Tries), n.times(1))
	}
	once(t, n, 2)
}

// The same with a clock that was ahead for a moment only, while the order stays in flight: the transfer comes the usual time after
// the end was written down, and not only when the end time has come by the right clock.
func TestAnEndWrittenDownFreesTheNonceSoon(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	var ahead atomic.Int64
	g, _ := r.open(func(w *worker) {
		w.sender.stuckAfter = 3 * time.Second
		w.clock = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	})
	a := order("a", 1)
	a.NotAfter = time.Now().Add(time.Hour).Unix()
	place(t, g, a)
	inPool(t, n, g, "a")
	time.Sleep(3500 * time.Millisecond) // it is in flight for longer than that already, which is not what counts
	ended := time.Now()
	ahead.Store(int64(2 * time.Hour))
	until(t, g, "a", "written down as ended", func(o *Order) bool { return o.Ended })
	ahead.Store(0)
	until(t, g, "a", "being freed", func(o *Order) bool { return o.State != Sent && len(freedBy(t, g, "a")) == 1 })
	if d := freedBy(t, g, "a")[0].Created.Sub(ended); d < 3*time.Second {
		t.Fatalf("the transfer came %s after the end", d)
	}
	o := until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return !o.open() })
	if (o.State == Final) != (n.times(1) == 1) { // the block may take either of the two
		t.Fatalf("%s %q, ran %d times", o.State, o.Reason, n.times(1))
	}
}

// An order ends as failed only when nothing signed for it can run any more. Until then it is open and says why, and is not sent
// again. On a key without other orders the gate uses the nonce up itself; what that cost is shown with the order.
func TestEndedOrderThatCanStillRun(t *testing.T) {
	for _, then := range []string{"it runs", "another order takes the nonce", "nobody else comes", "it runs beside the transfer"} {
		t.Run(then, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "8")
			r := newRig(t, n, "relayer")
			x := refuseAll(t, n, r)
			var tune func(*worker)
			if then == "another order takes the nonce" {
				// Each order is refused once and then rests, so no send is cut in the middle by the stop below: one that is stays in flight, and may run.
				tune = func(w *worker) { w.every, w.maxPause = time.Minute, time.Minute }
			}
			g, stop := r.open(tune)
			a := order("a", 1)
			a.NotAfter = time.Now().Add(3 * time.Second).Unix()
			place(t, g, a)
			until(t, g, "a", "refused", isRefused)
			tries := len(named(g, "a").Tries)
			if then == "another order takes the nonce" { // it is there before a ends, and can be sent only after that
				place(t, g, order("b", 2))
				until(t, g, "b", "refused", isRefused)
				stop()
				x.first()
				g, _ = r.open(func(w *worker) { // the end time of a is over, whatever the clock of the machine does meanwhile
					w.clock = func() time.Time { return time.Now().Add(10 * time.Minute) }
				})
			}
			o := until(t, g, "a", "ended", func(o *Order) bool { return o.State == Failed || strings.HasPrefix(o.Reason, "ended") })
			if o.State != Queued || !strings.Contains(o.Reason, "nonce 0") {
				t.Fatalf("%s %q", o.State, o.Reason)
			}
			nonce := func() uint64 { return n.num("eth_getTransactionCount", r.from["relayer"], "latest") }
			switch then {
			case "it runs":
				n.do("eth_sendRawTransaction", x.first())
				finalWhileMining(t, n, g, "a")
				once(t, n, 1)
			case "it runs beside the transfer":
				x.refuseCalls()
				until(t, g, "a", "being freed", func(*Order) bool { return n.num("eth_getTransactionCount", r.from["relayer"], "pending") == 1 })
				for i := 0; ; i++ { // the gate may send its transfer again between the two calls
					n.do("anvil_dropAllTransactions")
					var h string
					if err := n.c.Call(&h, "eth_sendRawTransaction", x.first()); err == nil {
						break
					} else if i == 20 {
						t.Fatal(err)
					}
				}
				finalWhileMining(t, n, g, "a")
				once(t, n, 1)
				for _, f := range freedBy(t, g, "a") { // the transfer lost its nonce, so it is not needed and does not run after that
					if f := until(t, g, f.ID, "over", is(Failed)); !strings.HasPrefix(f.Reason, "not needed") || f.FeeWei != "" {
						t.Fatalf("%+v", f)
					}
				}
			case "another order takes the nonce":
				inPool(t, n, g, "b")
				n.do("anvil_mine", "0x1")
				until(t, g, "b", "mined", func(o *Order) bool { return o.Block > 0 })
				n.mine(8, 150*time.Millisecond) // three times the grace, and not final yet
				if o := named(g, "a"); o.State != Queued || !strings.HasPrefix(o.Reason, "ended") {
					t.Fatalf("a reorganisation could still let it run: %s %q", o.State, o.Reason)
				}
				n.do("anvil_mine", "0x20")
				until(t, g, "a", "failed", is(Failed))
				if f := freedBy(t, g, "a"); len(f) != 0 || n.times(2) != 1 || n.times(1) != 0 {
					t.Fatalf("b was about to take the nonce: %v, ran %d", f, n.times(2))
				}
			case "nobody else comes":
				x.refuseCalls()
				before := n.balance(r.from["relayer"], "latest")
				until(t, g, "a", "being freed", func(*Order) bool { return n.num("eth_getTransactionCount", r.from["relayer"], "pending") == 1 })
				n.do("anvil_mine", "0x1")
				n.mine(8, 150*time.Millisecond)
				if o := named(g, "a"); o.State != Queued {
					t.Fatalf("the transfer is not final yet: %s %q", o.State, o.Reason)
				}
				if o := until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Failed }); !strings.HasPrefix(o.Reason, "expired") {
					t.Fatal(o.Reason)
				}
				f := freedBy(t, g, "a")
				paid := new(big.Int).Sub(before, n.balance(r.from["relayer"], "latest")).String()
				if len(f) != 1 || f[0].State != Final || f[0].FeeWei != paid || n.times(1) != 0 || named(g, "a").FeeWei != "" {
					t.Fatalf("it paid %s; %+v", paid, f)
				}
				req := httptest.NewRequest("GET", "/orders/a", nil)
				req.Header.Set("Authorization", "Bearer "+token("relayer"))
				w := httptest.NewRecorder()
				g.Handler().ServeHTTP(w, req)
				var v struct {
					State   string
					FreedBy []struct{ FeeWei, State string }
				}
				if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.State != "failed" || len(v.FreedBy) != 1 || v.FreedBy[0].FeeWei != paid {
					t.Fatalf("a caller reads %s", w.Body)
				}
			}
			time.Sleep(500 * time.Millisecond) // and nothing more is sent
			if o := named(g, "a"); len(o.Tries) != tries || nonce() != 1 || n.num("eth_getTransactionCount", o.From, "pending") != 1 {
				t.Fatalf("nonce %d, signed %v", nonce(), o.Tries)
			}
		})
	}
}

// In flight past its end time, because no provider takes it and none says that it never will, or because no block takes it: it gets
// no higher fee, an empty transfer takes its nonce, and the next order goes on. When it is too cheap for the node to take it again,
// the next order takes the nonce itself.
func TestEndedInFlight(t *testing.T) {
	for _, how := range []string{"nobody takes it", "nobody takes it, at the fee limit", "in the pool", "too cheap", "it runs after all"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			for i := 1; !endedInFlight(t, how); i++ {
				if i == 3 {
					t.Fatal("the gate raised the fee of an order after its end time, or the machine is too slow to tell")
				}
				t.Log("the gate raised the fee just before the end time: again")
			}
		})
	}
}

// endedInFlight is one run. It gives false when "too cheap" was not what happened: a pass of the gate that began before the end time
// saw the higher price and replaced the transaction. Then it ran, once, and is final.
func endedInFlight(t *testing.T, how string) bool {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	block := func(fee string) { n.do("anvil_setNextBlockBaseFeePerGas", fee); n.do("anvil_mine", "0x1") }
	r := newRig(t, n, "relayer")
	for i := 0; i < 4; i++ { // the price is read three blocks below the head
		block("0x77359400") // 2 gwei
	}
	x := refuseAll(t, n, r)
	x.why, x.callsOnly, x.on = "internal error", true, how != "too cheap" && how != "in the pool"
	if strings.Contains(how, "limit") {
		cc := r.cfg.Chains[31337]
		cc.MaxGwei = 3.5 // the first transaction is at the limit already
		r.cfg.Chains[31337] = cc
	}
	g, _ := r.open(func(w *worker) { w.sender.stuckAfter = time.Second })
	a := order("a", 1)
	a.NotAfter = time.Now().Add(2 * time.Second).Unix()
	place(t, g, a)
	until(t, g, "a", "in flight", func(o *Order) bool { return o.State == Sent && len(o.Tries) > 0 })
	place(t, g, order("b", 2)) // now, so that a goes first whatever the clock of the machine does
	if how == "too cheap" {
		inPool(t, n, g, "a")
		time.Sleep(time.Until(time.Unix(a.NotAfter+1, 0)))
		for i := 0; i < 4; i++ {
			block("0x2540be400") // 10 gwei
		}
	}
	time.Sleep(time.Until(time.Unix(a.NotAfter+1, 0)))
	tries := len(named(g, "a").Tries)
	f := until(t, g, "a", "given up", func(o *Order) bool {
		f := freedBy(t, g, "a")
		return len(f) == 1 && f[0].State == Sent || how == "too cheap" && (o.State == Queued || o.State == Final && len(o.Tries) > 1)
	})
	if f.State != Queued && how != "too cheap" || how != "too cheap" && !strings.HasPrefix(f.Reason, "ended") {
		t.Fatalf("%s %q", f.State, f.Reason)
	}
	if how == "it runs after all" {
		inPool(t, n, g, freedBy(t, g, "a")[0].ID)
		n.do("anvil_dropAllTransactions")
		n.do("eth_sendRawTransaction", x.first())
		n.do("anvil_mine", "0x1")
	} else {
		until(t, g, "b", "sent", func(o *Order) bool {
			if how == "too cheap" {
				block("0x2540be400")
			} else {
				block("0x77359400")
			}
			return o.State != Queued
		})
		x.mu.Lock()
		x.on = false
		x.mu.Unlock()
	}
	finalWhileMining(t, n, g, "b")
	once(t, n, 2)
	if how == "it runs after all" {
		finalWhileMining(t, n, g, "a")
		once(t, n, 1)
		f := until(t, g, freedBy(t, g, "a")[0].ID, "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return !o.open() })
		if f.State != Failed || f.TxHash != (common.Hash{}) || f.FeeWei != "" {
			t.Fatalf("the transfer did not run: %+v", f)
		}
		return true
	}
	if how == "too cheap" && len(named(g, "a").Tries) > 1 {
		finalWhileMining(t, n, g, "a")
		once(t, n, 1)
		return false
	}
	o := until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Failed })
	fr := freedBy(t, g, "a")
	if len(o.Tries) != tries || n.times(1) != 0 || how != "too cheap" && (len(fr) != 1 || fr[0].State != Final || fr[0].FeeWei == "") {
		t.Fatalf("it ran %d times; %d tries at its end, now %v; %d transfers", n.times(1), tries, o.Tries, len(fr))
	}
	return true
}

// fixed answers two of the sender's questions as told.
type fixed struct {
	senderBackend
	receipt error // nil: there is one
	nonce   uint64
	send    error
}

func (c *fixed) SendTransaction(ctx context.Context, tx *types.Transaction) error {
	if c.send != nil {
		return c.send
	}
	return c.senderBackend.SendTransaction(ctx, tx)
}

func (c *fixed) TransactionReceipt(context.Context, common.Hash) (*types.Receipt, error) {
	return &types.Receipt{Status: 1}, c.receipt
}
func (c *fixed) NonceAt(context.Context, common.Address, *big.Int) (uint64, error) {
	return c.nonce, nil
}
func (c *fixed) EstimateGas(ctx context.Context, m ethereum.CallMsg) (uint64, error) {
	return c.senderBackend.(gasEstimator).EstimateGas(ctx, m)
}

// When an empty transfer takes the nonce of an order in flight past its end time, and when not.
func TestWhenTheNonceIsUsedUp(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	place(t, g, order("b", 2))
	stop()
	ctx, w := context.Background(), g.workers[31337]["relayer"]
	e := w.sender.outbox.entries()[0]
	c := &fixed{w.sender.client, ethereum.NotFound, 0, nil}
	w.sender.client = c
	tx, err := w.sender.latestTx(e)
	if err != nil {
		t.Fatal(err)
	}
	c.send = errors.New("insufficient funds")
	for _, next := range []bool{false, true} { // a refusal counts only when the chain is at the nonce
		if _, refused := w.sender.unstick(ctx, e, tx, next, nil); (refused != nil) != next {
			t.Fatal(next, refused)
		}
	}
	c.send = nil
	made := func() int { return len(freedBy(t, g, "a")) }
	w.sender.stuckAfter = time.Hour
	since := func(end, updated time.Duration) {
		t.Helper()
		g.orders.mu.Lock()
		g.orders.byKey["relayer/a"].NotAfter, g.orders.byKey["relayer/a"].Updated = time.Now().Add(-end).Unix(), time.Now().Add(-updated)
		g.orders.mu.Unlock()
		if err := w.useUp(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if since(time.Minute, 3*time.Hour); made() != 0 {
		t.Fatal("it has only just ended")
	}
	if since(3*time.Hour, time.Minute); made() != 0 {
		t.Fatal("it was only just sent, or sent again")
	}
	c.receipt = nil
	if since(3*time.Hour, 3*time.Hour); made() != 0 {
		t.Fatal("it is mined")
	}
	c.receipt = errors.New("busy")
	if err := w.useUp(ctx); err == nil || made() != 0 {
		t.Fatal("nobody knows whether it is mined")
	}
	c.receipt, c.nonce = ethereum.NotFound, 1
	if since(3*time.Hour, 3*time.Hour); made() != 0 {
		t.Fatal("the nonce is spent")
	}
	c.nonce = 0
	ceiling := w.sender.ceiling
	w.sender.ceiling = func(_, _ *big.Int, _ uint64) (*big.Int, error) { return nil, errors.New("too dear") }
	if err := w.pass(ctx); err == nil || !strings.Contains(err.Error(), "not used up yet") || len(freedBy(t, g, "a")[0].Tries) != 0 {
		t.Fatal("it must say why it cannot", err)
	}
	w.sender.ceiling = ceiling
	// It was begun: no second wait, and the transfer there is, whichever order it is for, is used.
	if _, err := g.orders.change("relayer/free/0/a", func(o *Order) { o.State = Failed }); err != nil {
		t.Fatal(err)
	}
	x, err := w.transfer(named(g, "b"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.useUp(ctx); err != nil {
		t.Fatal(err)
	}
	if y := named(g, x.ID); y.State != Sent || len(y.Tries) != 1 || made() != 1 || w.sender.outbox.entries()[0].Owner != x.key() || len(named(g, "a").Tries) != 1 {
		t.Fatalf("%+v", y)
	}
	// A transfer is not replaced by a transfer.
	up := *e
	up.Nonce, up.Owner = 1, "relayer/b"
	if err := w.sender.outbox.put(&up); err != nil {
		t.Fatal(err)
	}
	if err := w.letGo(ctx, &RefusedInFlightError{0, errors.New("intrinsic gas too low")}); err == nil || len(freedBy(t, g, x.ID)) != 0 {
		t.Fatal("a transfer for a transfer", err)
	}
	g.orders.mu.Lock()
	g.orders.byKey[x.key()].NotAfter, g.orders.byKey[x.key()].Updated = 1, time.Time{}
	g.orders.mu.Unlock()
	if err := w.useUp(ctx); err != nil || len(freedBy(t, g, x.ID)) != 0 {
		t.Fatal("a transfer has no end time", err)
	}
}

// In flight when the gate was stopped, and refused by every provider from then on: the order says so, and the next one takes the
// nonce before this one's end. When the refusals stop it runs, once.
func TestRefusedWhileInFlight(t *testing.T) {
	for why, good := range map[string]bool{"intrinsic gas too low": false, "insufficient funds": true} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
			r := newRig(t, n, "relayer")
			x := refuseAll(t, n, r)
			x.why, x.only = "internal error", slot(1).Bytes()
			g, stop := r.open(nil)
			place(t, g, order("a", 1))
			until(t, g, "a", "in flight", func(o *Order) bool { return o.State == Sent && len(o.Tries) > 0 })
			for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				if o := named(g, "a"); o.State != Sent { // it is sent again in this time, and an unknown refusal can get better
					t.Fatalf("%s %q", o.State, o.Reason)
				}
			}
			stop()
			x.mu.Lock()
			x.why = why
			x.mu.Unlock()
			var alarms atomic.Int64
			g, _ = r.open(func(w *worker) {
				w.logf = func(f string, _ ...interface{}) {
					if strings.HasPrefix(f, "ALARM") {
						alarms.Add(1)
					}
				}
			})
			place(t, g, order("b", 2))
			finalWhileMining(t, n, g, "b")
			o := until(t, g, "a", "refused", func(o *Order) bool { return o.State == Queued && strings.Contains(o.Reason, why) })
			if strings.HasPrefix(o.Reason, noGood) == good || strings.Contains(health(t, g), `"refusedForGood":1`) == good || (alarms.Load() == 0) != good {
				t.Errorf("%q, %d alarms, %s", o.Reason, alarms.Load(), health(t, g))
			}
			if n.times(1) != 0 || len(freedBy(t, g, "a")) != 0 {
				t.Fatal("it ran, or was given up")
			}
			x.first()
			finalWhileMining(t, n, g, "a")
			once(t, n, 1)
			once(t, n, 2)
			if strings.Contains(health(t, g), "refusedForGood") {
				t.Error("health still counts it")
			}
		})
	}
}

// A reorganisation drops two orders, and then every provider refuses the lower one: its nonce is filled, or the other one would wait
// for ever.
func TestRefusedBelowAnotherInFlight(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	x.why, x.only, x.on = "intrinsic gas too low", slot(1).Bytes(), false
	g, _ := r.open(nil)
	snap := n.do("evm_snapshot")
	for i, id := range []string{"a", "b"} {
		place(t, g, order(id, i+1))
		inPool(t, n, g, id)
		n.do("anvil_mine", "0x1")
		until(t, g, id, "mined", func(o *Order) bool { return o.State == Mined && o.Block > 0 })
	}
	x.mu.Lock()
	x.on = true
	x.mu.Unlock()
	n.do("evm_revert", snap)
	n.do("anvil_dropAllTransactions")
	n.do("anvil_mine", "0x2")
	finalWhileMining(t, n, g, "b")
	if f := freedBy(t, g, "a"); n.times(1) != 0 || n.times(2) != 1 || len(f) != 1 {
		t.Fatalf("a ran %d times, b %d; %+v", n.times(1), n.times(2), f)
	}
	x.first()
	finalWhileMining(t, n, g, "a")
	once(t, n, 1)
	once(t, n, 2)
}

func TestWhichRefusalsCanGetBetter(t *testing.T) {
	for msg, want := range map[string][2]bool{ // refused for sure, refused for good
		"intrinsic gas too low": {true, true}, "exceeds block gas limit": {true, true}, "invalid sender": {true, true}, "invalid chain id": {true, true},
		"chain id mismatch": {true, true}, "oversized data": {true, true}, "gas uint64 overflow": {true, true}, "negative value": {true, true},
		"insufficient gas for floor data gas cost: gas 1, minimum needed 2": {true, true}, "transaction gas limit too high": {true, true}, "sender not an eoa: address": {true, true},
		"transaction gas price below minimum: gas tip cap 1": {true, false}, "account limit exceeded": {true, false},
		"insufficient funds for gas * price + value": {true, false}, "transaction underpriced": {true, false}, "nonce too high": {true, false},
		"replacement transaction underpriced": {false, false}, "internal error": {false, false}, "something new": {false, false},
	} {
		if got := [2]bool{isDefinitiveRejection(msg), isHopeless(1, msg)}; got != want {
			t.Errorf("%s: %v", msg, got)
		}
	}
	if isHopeless(421614, "intrinsic gas too low") || !isHopeless(421614, "oversized data") {
		t.Error("on Arbitrum a new estimate can cure the first, and nothing the second")
	}
}

// Two orders ended with the same nonce open: one transfer serves both.
func TestOneTransferForOneNonce(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	g, _ := r.open(nil)
	end := time.Now().Add(4 * time.Second).Unix() // one for both, or the second goes on after the first has been freed
	for i, id := range []string{"a", "b"} {
		o := order(id, i+1)
		o.NotAfter = end
		place(t, g, o)
		until(t, g, id, "refused", isRefused)
	}
	x.refuseCalls()
	for _, id := range []string{"a", "b"} {
		until(t, g, id, "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Failed })
	}
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); c != 1 || len(freedBy(t, g, "a"))+len(freedBy(t, g, "b")) != 1 {
		t.Fatalf("%d transactions", c)
	}
}

// A refusal by the contract ends an order too, with the same condition.
func TestRefusedCallWithASignatureStaysOpen(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	until(t, g, "a", "refused", isRefused)
	n.do("anvil_setCode", counter, "0x5f5ffd")
	n.do("anvil_mine", "0x4")
	o := until(t, g, "a", "refused by the contract", func(o *Order) bool { return strings.Contains(o.Reason, "would fail") })
	if o.State != Queued || !strings.Contains(o.Reason, "can still be used") {
		t.Fatalf("%s %q", o.State, o.Reason)
	}
	n.do("anvil_setCode", counter, counterCode) // before its end time it may go on
	n.do("anvil_mine", "0x4")
	x.first()
	until(t, g, "a", "mined", func(o *Order) bool { n.mine(1, 50*time.Millisecond); return o.Block > 0 })
	once(t, n, 1)
}

// A key without money: nothing is signed, the order says so, and it goes out when there is money.
func TestKeyWithoutMoneySignsNothing(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	n.do("anvil_setBalance", r.from["relayer"], "0x0")
	n.do("anvil_mine", "0x4")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	// Waited for, not looked at once: while it is judged again, the order says "sent" and no reason for a moment.
	poor := func(o *Order) bool { return strings.Contains(o.Reason, "too little money") }
	until(t, g, "a", "waiting for money", poor)
	time.Sleep(4 * time.Second)
	if o := until(t, g, "a", "still waiting for money", poor); len(o.Tries) != 0 {
		t.Fatalf("%d signatures", len(o.Tries))
	}
	if c := p.count("eth_getTransactionReceipt") + p.count("eth_sendRawTransaction"); c != 0 {
		t.Fatalf("%d needless requests", c)
	}
	n.do("anvil_setBalance", r.from["relayer"], "0xde0b6b3a7640000")
	until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 })
	once(t, n, 1)
}

// A refusal that repeats: the pauses grow, the same transaction is not noted twice, and the end time is kept.
func TestRepeatedRefusalsGetRarer(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	g, stop := r.open(nil)
	a := order("a", 1)
	a.NotAfter = time.Now().Add(time.Minute).Unix()
	place(t, g, a)
	time.Sleep(5 * time.Second)
	x.mu.Lock()
	sent := x.sent / 2
	x.mu.Unlock()
	if o := named(g, "a"); sent < 3 || sent > 9 || len(o.Tries) != 1 { // after 50 ms, 100 ms, 200 ms, .. up to 4 s
		t.Fatalf("given out %d times in 5 s; signatures %v", sent, o.Tries)
	}
	stop()
	w := g.workers[31337]["relayer"]
	w.paused["relayer/a"] = pause{wait: time.Hour}
	if err := w.wait(named(g, "a"), "x", 9*time.Hour); err != nil || w.paused["relayer/a"].until.After(time.Unix(a.NotAfter+1, 0)) {
		t.Fatalf("its end would be noticed late: %v %v", w.paused["relayer/a"], err)
	}
}

func TestDataNoNodeTakesIsRefused(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	o := order("a", 1)
	o.Data = append(o.Data, make([]byte, maxData+1-len(o.Data))...)
	_, err := g.Place(o)
	refusedAs(t, err, "TOO_LARGE")
	o.Data = o.Data[:maxData]
	place(t, g, o)
	until(t, g, "a", "mined", func(o *Order) bool { return o.Block > 0 }) // the largest that is taken does go through
}

// A transaction below the price is replaced by a process that did not sign it.
func TestReplacedAfterARestart(t *testing.T) {
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	stop()
	dearer := func() {
		n.do("anvil_setNextBlockBaseFeePerGas", "0x9502f9000") // 40 gwei
		n.do("anvil_mine", "0x1")
	}
	for i := 0; i < 4; i++ {
		dearer()
	}
	if n.times(1) != 0 {
		t.Fatal("the price was not too low")
	}
	g, _ = r.open(nil)
	until(t, g, "a", "replaced", func(o *Order) bool { return len(o.Tries) > 1 })
	until(t, g, "a", "mined", func(o *Order) bool { time.Sleep(200 * time.Millisecond); dearer(); return o.Block > 0 })
	once(t, n, 1)
}

// Two orders were mined, the gate is down, a reorganisation drops both and the nodes have forgotten them: the nonce below is
// filled first, with its own transaction.
func TestNonceGapAfterARestart(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	snap := n.do("evm_snapshot")
	g, stop := r.open(nil)
	for i, id := range []string{"a", "b"} {
		place(t, g, order(id, i+1))
		inPool(t, n, g, id)
		n.do("anvil_mine", "0x1")
		until(t, g, id, "mined", func(o *Order) bool { return o.Block > 0 })
	}
	stop()
	n.do("evm_revert", snap)
	n.do("anvil_dropAllTransactions")
	n.do("anvil_mine", "0x4")
	if n.num("eth_getTransactionCount", r.from["relayer"], "latest") != 0 {
		t.Fatal("the blocks were not dropped")
	}
	g, _ = r.open(nil)
	for i, id := range []string{"a", "b"} {
		if o := finalWhileMining(t, n, g, id); *o.Nonce != uint64(i) || len(o.Tries) != 1 {
			t.Errorf("%s: nonce %d, signed %v", id, *o.Nonce, o.Tries)
		}
		once(t, n, i+1)
	}
}

// No provider answers for a time, with one order in flight and one waiting: both go on by themselves and run once.
func TestAllProvidersDownForATime(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	a, b := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(a.url, b.url)
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	down := func(string, []json.RawMessage, json.RawMessage) string { return "down" }
	a.set(down)
	b.set(down)
	place(t, g, order("b", 2))
	n.mine(20, 200*time.Millisecond) // a is mined meanwhile
	if o, q := named(g, "a"), named(g, "b"); o.State != Sent || q.State != Queued || !strings.Contains(health(t, g), "providers") {
		t.Fatalf("concluded from nothing: a %s, b %s", o.State, q.State)
	}
	a.set(nil)
	b.set(nil)
	for _, id := range []string{"a", "b"} {
		until(t, g, id, "final", func(o *Order) bool { n.mine(1, 50*time.Millisecond); return o.State == Final })
	}
	once(t, n, 1)
	once(t, n, 2)
}

// What was signed for a spent nonce can run after a reorganisation, or may have run with its receipt still missing. Nothing is
// signed until the nonce is spent in a final block and "no receipt" has then lasted.
func TestMissingReceiptOfASpentNonceIsWaitedFor(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "32")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	stop()
	w := g.workers[31337]["relayer"]
	w.sender.grace = 2 * time.Second // long beside what the looks themselves take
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
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.NotAfter = 1 }); err != nil {
		t.Fatal(err)
	}
	if look(0) || named(g, "a").Reason != "ended, but "+signedAhead || named(g, "a").State != Queued {
		t.Fatalf("past its end time: %q", named(g, "a").Reason)
	}
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.NotAfter = time.Now().Add(time.Hour).Unix() }); err != nil {
		t.Fatal(err)
	}
	n.do("anvil_setNonce", w.from, "0x1")
	n.do("anvil_mine", "0x5")
	look(2)
	n.do("anvil_mine", "0x60")
	look(2)
	if time.Sleep(2200 * time.Millisecond); look(2) {
		t.Fatal("only the lower one of its nonces is spent for good")
	}
	n.do("anvil_setNonce", w.from, "0x2")
	n.do("anvil_mine", "0x5")
	for i := 0; i < 3; i++ {
		if look(2) {
			t.Fatal("the nonce can still be given back")
		}
		time.Sleep(200 * time.Millisecond)
	}
	n.do("anvil_mine", "0x60")
	if look(2) {
		t.Fatal("not waited at all")
	}
	if time.Sleep(300 * time.Millisecond); look(2) {
		t.Fatal("not waited long enough")
	}
	p.set(answer("eth_getTransactionReceipt", `"error":{"code":-32603,"message":"broken"}`))
	if _, err := w.earlier(context.Background(), named(g, "a"), 2); err == nil {
		t.Fatal("one provider cannot say that there is no receipt")
	}
	p.set(nil)
	if time.Sleep(2 * time.Second); look(2) {
		t.Fatal("a failed read between two clean ones counted as clean")
	}
	if time.Sleep(2200 * time.Millisecond); !look(2) {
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

// A nonce counts as spent for good with the block it was seen spent in: not before that is final, and not if it was dropped.
func TestFinalNonce(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "8")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	want := func(v uint64, when string) {
		t.Helper()
		if got, err := g.chains[31337].finalNonce(context.Background(), r.from["relayer"]); err != nil || got != v {
			t.Fatalf("%s: %d %v; want %d", when, got, err, v)
		}
	}
	n.do("anvil_mine", "0x20")
	snap := n.do("evm_snapshot")
	n.do("anvil_setNonce", r.from["relayer"], "0x1")
	n.do("anvil_mine", "0x5")
	want(0, "just spent")
	n.do("evm_revert", snap)
	n.do("anvil_mine", "0x40")
	want(0, "the block was dropped")
	n.do("anvil_setNonce", r.from["relayer"], "0x1")
	n.do("anvil_mine", "0x5")
	want(0, "spent again")
	n.do("anvil_setNonce", r.from["relayer"], "0x2")
	n.do("anvil_mine", "0x5")
	want(0, "a second one")
	for c := g.chains[31337]; ; n.do("anvil_mine", "0x1") { // to the very block
		fin, err := c.finalized(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if first := c.spent[r.from["relayer"]].Seen[0].Number; fin.Number.Uint64() == first {
			break
		} else if fin.Number.Uint64() > first {
			t.Fatal("stepped over it")
		}
		want(0, "not final yet")
	}
	want(1, "the first is final")
	n.do("anvil_mine", "0x20")
	want(2, "both are")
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
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, stop := r.open(like)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	stop()
	n.do("anvil_dropAllTransactions")
	n.do("anvil_setNonce", r.from["relayer"], "0x3")
	n.do("anvil_mine", "0x5")
	g, _ = r.open(func(w *worker) { like(w); w.sender.grace, w.sender.resumeWait = 2*time.Second, 100*time.Millisecond }) // shorter than the wait it must see through
	time.Sleep(300 * time.Millisecond)
	if o := named(g, "a"); o.State != Sent || *o.Nonce != 0 {
		t.Fatalf("given up before the wait was over: %s", o.State)
	}
	o := finalWhileMining(t, n, g, "a")
	if *o.Nonce != 3 || len(o.Tries) != 2 {
		t.Fatalf("nonce %d after %v", *o.Nonce, o.Tries)
	}
	once(t, n, 1)
}

// Two orders at one time: the second waits for the first and follows it in the nonces.
func TestOneAtATime(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	place(t, g, order("b", 2))
	inPool(t, n, g, "a")
	time.Sleep(2500 * time.Millisecond)
	if o := named(g, "b"); o.State != Queued || len(o.Tries) != 0 {
		t.Fatalf("b went out while a is open: %s", o.State)
	}
	n.mine(1, 0)
	inPool(t, n, g, "b")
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
	if o := inPool(t, n, g, "b"); o.Tries[0].Nonce != 1 {
		t.Fatalf("b was signed for nonce %d", o.Tries[0].Nonce)
	}
}

// The order is final with its block, not one before it.
func TestFinalWithItsBlock(t *testing.T) {
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "4")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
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
	inPool(t, n, g, "a")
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

// A transfer was not needed, because something else had the nonce; a reorganisation gives the nonce back: there is a new one.
func TestNonceIsFreeAgain(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	place(t, g, order("a", 1))
	w := g.workers[31337]["relayer"]
	for _, before := range []State{"", Failed, Sent} {
		if f := freedBy(t, g, "a"); before != "" {
			if _, err := g.orders.change(f[0].key(), func(o *Order) { o.State = before }); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.free(named(g, "a"), 0); err != nil {
			t.Fatal(err)
		}
		if f := freedBy(t, g, "a"); len(f) != 1 || (f[0].State == Queued) != (before != Sent) {
			t.Fatalf("after %q: %+v", before, f)
		}
	}
}

// The gate uses the nonce up itself only when no other order is about to do it.
func TestWhoUsesTheNonce(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	place(t, g, order("a", 1))
	place(t, g, order("b", 2))
	w := g.workers[31337]["relayer"]
	free := func() int {
		if err := w.free(named(g, "a"), 0); err != nil {
			t.Fatal(err)
		}
		return len(freedBy(t, g, "a"))
	}
	if free() != 0 {
		t.Fatal("b is about to take it")
	}
	for _, k := range []string{"relayer/a", "relayer/b"} {
		if _, err := g.orders.change(k, func(o *Order) { o.NotAfter = 1 }); err != nil {
			t.Fatal(err)
		}
	}
	if free() != 1 {
		t.Fatal("b has ended too")
	}
	f := freedBy(t, g, "a")[0]
	if err := w.free(f, 0); err != nil || len(freedBy(t, g, f.ID)) != 0 {
		t.Fatal("a transfer for a transfer", err)
	}
	place(t, g, order("c", 3))
	if err := w.free(named(g, "a"), 1); err != nil || len(freedBy(t, g, "a")) != 1 {
		t.Fatal("c is about to take it", err)
	}
	w.paused["relayer/c"] = pause{until: time.Now().Add(time.Hour)}
	if err := w.free(named(g, "a"), 1); err != nil || len(freedBy(t, g, "a")) != 2 {
		t.Fatal("c could not be sent and may wait for days", err)
	}
	if one := uint64(1); w.ended(&Order{NotAfter: 1, Frees: &one}) != "" || w.ended(&Order{NotAfter: 1}) == "" {
		t.Fatal("only the transfer has no end time")
	}
}

// What was signed for an ended order is for a later nonce than the key is at: each nonce up to that one is used up.
func TestEveryNonceUpToTheSignedOne(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	place(t, g, order("a", 1))
	if _, err := g.orders.change("relayer/a", func(o *Order) { o.From, o.Tries, o.NotAfter = r.from["relayer"], []Try{{2, slot(7)}}, 1 }); err != nil {
		t.Fatal(err)
	}
	g, _ = r.open(nil)
	until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 20*time.Millisecond); return o.State == Failed })
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); c != 3 || len(freedBy(t, g, "a")) != 3 || n.times(1) != 0 {
		t.Fatalf("%d transactions, %d shown", c, len(freedBy(t, g, "a")))
	}
}

// The balance must be known, and enough for all the gas at the bid.
func TestWhatIsEnough(t *testing.T) {
	w := new(worker)
	for _, c := range []struct {
		have *big.Int
		gas  uint64
		ok   bool
	}{{nil, 1, false}, {common.Big2, 3, false}, {common.Big2, 2, true}} {
		w.balance = c.have
		_, err := w.affordable(func(_, bid *big.Int, _ uint64) (*big.Int, error) { return bid, nil })(common.Big1, common.Big1, c.gas)
		if (err == nil) != c.ok {
			t.Errorf("%v for %d gas: %v", c.have, c.gas, err)
		}
	}
}

// An ended order is over only when what its empty transfer cost is settled too.
func TestEndWaitsForTheTransfer(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer")
	g, stop := r.open(nil)
	stop()
	place(t, g, order("a", 1))
	w := g.workers[31337]["relayer"]
	if err := w.free(named(g, "a"), 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []State{Queued, Sent, Mined, Final} {
		if _, err := g.orders.change(freedBy(t, g, "a")[0].key(), func(o *Order) { o.State = s }); err != nil {
			t.Fatal(err)
		}
		if err := w.end(named(g, "a"), 1, "expired"); err != nil {
			t.Fatal(err)
		}
		if o := named(g, "a"); (o.State == Failed) != (s == Final) {
			t.Errorf("the transfer is %s, the order %s", s, o.State)
		}
	}
}

// A final order of another key says nothing about this key's nonces.
func TestAnotherKeysOrderDoesNotGroundANonce(t *testing.T) {
	n := startNode(t)
	r := newRig(t, n, "relayer", "keeper")
	g, stop := r.open(nil)
	stop()
	k := order("k", 1)
	k.Job = "keeper"
	place(t, g, k)
	zero := uint64(0)
	if _, err := g.orders.change("keeper/k", func(o *Order) { o.State, o.Nonce, o.From = Final, &zero, r.from["keeper"] }); err != nil {
		t.Fatal(err)
	}
	for job, want := range map[string]bool{"keeper": true, "relayer": false} {
		if ok, err := g.workers[31337][job].grounded(context.Background(), 1); err != nil || ok != want {
			t.Errorf("%s: %v %v", job, ok, err)
		}
	}
}

// The final block cannot be read: nobody knows whether the nonce is spent for good, so the order stays with it.
func TestUnreadFinalNonceIsNotSpent(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	p := startProxy(t, n, 2, nil)
	r.rpcs(n.urls()[0], p.url)
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	stop()
	n.do("anvil_dropAllTransactions")
	n.do("anvil_setNonce", r.from["relayer"], "0x1")
	n.do("anvil_mine", "0x9")
	w := g.workers[31337]["relayer"]
	p.set(func(m string, q []json.RawMessage, _ json.RawMessage) string {
		if m == "eth_getBlockByNumber" && string(q[0]) == `"finalized"` {
			return `"error":{"code":-32603,"message":"broken"}`
		}
		return ""
	})
	w.sender.resumeWait = 2 * time.Second // five times the grace
	_ = w.sender.Resume(context.Background())
	if rec := w.sender.outbox.record("relayer/a"); rec.Resolved {
		t.Fatalf("believed to be used elsewhere: %s", rec.Outcome)
	}
}

// Starts more often than a block takes to become final: what was seen before them counts, and the wait ends.
func TestRestartsDuringTheFinalWait(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "4") // final after about 8 s
	r := newRig(t, n, "relayer")
	n.do("anvil_setNonce", r.from["relayer"], "0x3")
	n.mine(30, 5*time.Millisecond)
	for i := 0; i < 8 && n.times(1) == 0; i++ {
		g, stop := r.open(nil)
		if i == 0 {
			place(t, g, order("a", 1))
		}
		time.Sleep(4 * time.Second)
		stop()
	}
	once(t, n, 1)
	// A file that cannot be read costs time only.
	files, _ := filepath.Glob(filepath.Join(r.cfg.StateDir, "nonces", "31337-*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if err := os.WriteFile(files[0], []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, stop := r.open(nil)
	stop()
	if v, err := g.chains[31337].finalNonce(context.Background(), r.from["relayer"]); err != nil || v != 0 {
		t.Fatalf("%d %v", v, err)
	}
}

// A reorganisation gives a lower nonce back while an ended order still waits for its transfer: the transfer keeps the nonce it was
// made for, or the gate would believe that one used up and the order would stand for ever.
func TestTransferKeepsItsNonce(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "16")
	r := newRig(t, n, "relayer")
	x := refuseAll(t, n, r)
	x.on = false
	key := r.from["relayer"]
	money := func(v string) { n.do("anvil_setBalance", key, v); n.do("anvil_mine", "0x5") }
	g, _ := r.open(func(w *worker) { w.maxPause = 2 * time.Second })
	snap := n.do("evm_snapshot")
	place(t, g, order("p", 1))
	inPool(t, n, g, "p")
	n.do("anvil_mine", "0x1")
	until(t, g, "p", "mined", func(o *Order) bool { return o.Block > 0 })
	x.mu.Lock()
	x.on = true
	x.mu.Unlock()
	a := order("a", 2)
	a.NotAfter = time.Now().Add(2 * time.Second).Unix()
	place(t, g, a)
	until(t, g, "a", "refused", isRefused)
	n.do("anvil_setBalance", key, "0x1")
	n.mine(4, 10*time.Millisecond)
	until(t, g, "a", "waiting for its transfer", func(*Order) bool {
		f := freedBy(t, g, "a")
		return len(f) == 1 && strings.Contains(f[0].Reason, "too little")
	})
	n.do("evm_revert", snap)
	n.do("anvil_dropAllTransactions")
	money("0x1")
	n.do("anvil_mine", "0x4")
	until(t, g, "p", "refused", func(o *Order) bool { return o.State == Queued })
	x.refuseCalls()
	money("0xde0b6b3a7640000")
	until(t, g, "a", "over", func(o *Order) bool { n.mine(1, 50*time.Millisecond); return o.State == Failed })
	for _, f := range freedBy(t, g, "a") {
		if f.Nonce == nil || *f.Nonce != *f.Frees {
			t.Errorf("%s was made for nonce %d and sent with %v", f.ID, *f.Frees, f.Nonce)
		}
	}
}

// One provider says it took the order and did nothing: a person hears of it, again and again, and not any more once it is mined.
func TestLongInFlightIsAnAlarm(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	var alarms atomic.Int64
	g, _ := r.open(func(w *worker) {
		w.stuck = 1200 * time.Millisecond
		w.logf = func(f string, _ ...interface{}) {
			if strings.HasPrefix(f, "ALARM") && strings.Contains(f, "in flight") {
				alarms.Add(1)
			}
		}
	})
	place(t, g, order("a", 1))
	inPool(t, n, g, "a")
	if alarms.Load() != 0 {
		t.Fatal("at once")
	}
	for end := time.Now().Add(30 * time.Second); alarms.Load() < 2; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d alarms", alarms.Load())
		}
	}
	if !strings.Contains(health(t, g), `"inFlightSeconds":`) {
		t.Error(health(t, g))
	}
	finalWhileMining(t, n, g, "a")
	was := alarms.Load()
	time.Sleep(1500 * time.Millisecond)
	if alarms.Load() != was || strings.Contains(health(t, g), `"inFlightSeconds":`) {
		t.Error("it is still called in flight")
	}
}
