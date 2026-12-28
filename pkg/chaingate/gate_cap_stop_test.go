package chaingate

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// VR C06-A12: a leg whose worst case is above the dollar cap is not sent, and says that it is the cap. The price per gas is far below its own
// limit all the while, so nothing else holds it. With a cap that is enough, the same order runs once.
func TestALegAboveTheDollarCapIsNotSentAndSaysSo(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining")
	r := newRig(t, n, "relayer")
	cap := func(usd float64) {
		c := r.cfg.Chains[31337]
		c.MaxCostUSD = usd // the native token is 1000 dollars; at 1 to 3 gwei the least a call may cost is about 0.02 dollars
		r.cfg.Chains[31337] = c
	}
	cap(0.001)
	g, stop := r.open(nil)
	place(t, g, order("a", 1))
	o := until(t, g, "a", "held by the cap", func(o *Order) bool { return o.State == Queued && o.Reason != "" })
	if !strings.HasPrefix(o.Reason, "price: ") || !strings.Contains(o.Reason, "the cap of $0.001 for one transaction") {
		t.Fatalf("the refusal does not name the cap: %q", o.Reason)
	}
	time.Sleep(time.Second)
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "pending"); c != 0 || len(named(g, "a").Tries) != 0 {
		t.Fatalf("%d transactions above the cap were sent, signed %v", c, named(g, "a").Tries)
	}
	stop()
	cap(5)
	g, _ = r.open(nil)
	finalWhileMining(t, n, g, "a")
	once(t, n, 1)
}

// The cap is named only when it is the cap that holds: here the limit per gas is lower than what the cap allows.
func TestTheLimitPerGasIsNotCalledTheCap(t *testing.T) {
	t.Parallel()
	gwei := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e9)) }
	ceiling := newCeiling(gwei(2), 1_000_000_000, 5_000_000) // 5 dollars at 1000 dollars a token: 50 gwei for 100,000 gas
	if _, err := ceiling(gwei(3), gwei(3), 100_000); err == nil || strings.Contains(err.Error(), "the cap of") {
		t.Fatalf("held by the limit per gas: %v", err)
	}
	if _, err := newCeiling(gwei(200), 1_000_000_000, 5_000_000)(gwei(60), gwei(60), 100_000); err == nil || !strings.Contains(err.Error(), "the cap of $5 for one transaction") {
		t.Fatalf("held by the cap: %v", err)
	}
}

// VR C06-A10: the switch (the file stop-new) with work in hand. What was taken is finished, also by a gate that is started again while the switch
// is on; what is new is refused by name; and when it is gone everything runs, each once.
func TestTheStopSwitchDrainsAndResumes(t *testing.T) {
	t.Parallel()
	n := startNode(t, "--no-mining", "--slots-in-an-epoch", "2")
	r := newRig(t, n, "relayer", "keeper")
	g, stop := r.open(nil)
	place(t, g, order("in-flight", 1))
	inPool(t, n, g, "in-flight")
	place(t, g, order("waiting", 2)) // the one before it is not mined
	f := filepath.Join(r.cfg.StateDir, "stop-new")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	late := func() error { _, err := g.Place(order("late", 3)); return err }
	refusedAs(t, late(), "STOPPED")
	if s := health(t, g); !strings.Contains(s, `"stopNew":true`) {
		t.Fatalf("health does not say that it is stopped: %s", s)
	}
	stop() // killed while it drains
	g, stop = r.open(nil)
	refusedAs(t, late(), "STOPPED")
	upkeep := order("upkeep", 4) // the light clients are kept alive all the while
	upkeep.Job = "keeper"
	place(t, g, upkeep)
	for _, id := range []string{"in-flight", "waiting", "upkeep"} {
		if o := finalWhileMining(t, n, g, id); o.Success == nil || !*o.Success {
			t.Fatalf("%s: %+v", id, o)
		}
	}
	if o := place(t, g, order("in-flight", 1)); o.State != Final { // its caller may still ask what became of it
		t.Fatalf("a finished order is %s while the gate is stopped", o.State)
	}
	if named(g, "late") != nil || n.times(3) != 0 {
		t.Fatal("a new order was taken while the gate was stopped")
	}
	stop()
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	g, _ = r.open(nil)
	if err := late(); err != nil {
		t.Fatal(err)
	}
	finalWhileMining(t, n, g, "late")
	for i := 1; i <= 4; i++ {
		once(t, n, i)
	}
	if c := n.num("eth_getTransactionCount", r.from["relayer"], "latest"); c != 3 {
		t.Fatalf("%d transactions for three orders", c)
	}
}
