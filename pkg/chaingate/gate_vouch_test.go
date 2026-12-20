package chaingate

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Who may say which chain is the pinned one (review 5 of the relayer: S-5, S-6, and rules that had no test).
func TestWhoVouches(t *testing.T) {
	ctx := context.Background()
	n, strange := startNode(t, "--no-mining"), startNode(t, "--no-mining")
	n.do("evm_increaseTime", 1000)
	n.do("anvil_mine", "0x100")
	strange.do("evm_increaseTime", 2000)
	strange.do("anvil_mine", "0x100")
	pruned := func(m string, p []json.RawMessage, _ json.RawMessage) string {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"0x0"` {
			return `"error":{"code":4444,"message":"pruned history unavailable"}`
		}
		return ""
	}
	liar := startProxy(t, strange, 2, onTag("0x0", string(n.do("eth_getBlockByNumber", "0x0", false)))) // block 0 is public; all else is of another chain
	a, b, full, second := startProxy(t, n, 3, pruned), startProxy(t, n, 4, pruned), startProxy(t, n, 5, nil), startProxy(t, n, 6, nil)
	r := newRig(t, n, "relayer")
	open := func(u ...string) *chain {
		t.Helper()
		r.rpcs(u...)
		g, stop := r.open(nil)
		stop()
		return g.chains[31337]
	}
	again := func(c *chain) {
		c.vouched = nil
		for _, h := range c.reader.Hosts() {
			c.provider(h).pinnedAt = time.Time{}
		}
	}

	c := open(full.url, a.url, b.url)
	if _, err := c.finalized(ctx); err != nil || c.met.Number == 0 {
		t.Fatalf("no final block is kept: %+v %v", c.met, err)
	}
	if h, by := c.vouch(ctx, "nobody"); h == nil || by != "127.0.0.5" {
		t.Fatalf("the full one vouches, not %q", by)
	}
	c.vouched = nil
	if _, by := c.vouch(ctx, "127.0.0.5"); by != "" { // those that are tied themselves speak for nobody, and nobody speaks for himself
		t.Fatalf("%s vouches", by)
	}
	c.provider("127.0.0.5").restUntil = time.Now().Add(time.Minute)
	if _, by := c.vouch(ctx, "nobody"); by != "" {
		t.Fatalf("%s vouches while it rests", by)
	}
	c.provider("127.0.0.5").restUntil = time.Time{}

	// An answer is kept for a while, not for ever, and not once its giver serves another chain.
	old, _ := c.vouch(ctx, "nobody")
	n.do("anvil_mine", "0x10")
	if h, _ := c.vouch(ctx, "nobody"); h != old {
		t.Fatal("asked again at once")
	}
	c.vouchAt = time.Now().Add(-c.recheck)
	if h, _ := c.vouch(ctx, "nobody"); h == nil || h.Number.Cmp(old.Number) <= 0 {
		t.Fatalf("an old answer is kept: %v", h)
	}
	c.provider("127.0.0.5").pinnedAt = time.Time{}
	full.set(onTag("0x0", string(strange.do("eth_getBlockByNumber", "0x1", false))))
	for _, l := range c.reader.Locators() {
		if l.Host == "127.0.0.5" && c.pinned(ctx, l.Host, c.provider(l.Host), l.Client) == nil {
			t.Fatal("another block 0 was accepted")
		}
	}
	if h, by := c.vouch(ctx, "nobody"); h != nil {
		t.Fatalf("%s serves another chain and goes on vouching", by)
	}
	full.set(nil)

	// The kept block goes up, never down, and is looked for once in a while.
	low, err := c.headerAt(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	kept := c.met
	if c.meet(low); c.met != kept {
		t.Fatalf("the kept block went down to %d", c.met.Number)
	}
	c.metAt = time.Now()
	var looked atomic.Int32
	full.set(func(m string, p []json.RawMessage, _ json.RawMessage) string {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
			looked.Add(1)
		}
		return ""
	})
	if _, err := c.latest(ctx); err != nil || looked.Load() != 0 {
		t.Fatalf("the final block is looked for at every read: %v", err)
	}
	c.metAt = time.Now().Add(-metEvery)
	if _, err := c.latest(ctx); err != nil || looked.Load() == 0 {
		t.Fatalf("the final block is not looked for when it is due: %v", err)
	}

	full.set(nil)

	// The right block 0 and another chain after it: it does not show the kept final block, so it turns no honest provider away.
	c = open(liar.url, a.url, b.url)
	if h, by := c.vouch(ctx, "nobody"); h != nil {
		t.Fatalf("%s vouches and does not show the final block", by)
	}
	for _, l := range c.reader.Locators() {
		if err := c.pinned(ctx, l.Host, c.provider(l.Host), l.Client); l.Host != "127.0.0.2" && err != nil {
			t.Fatalf("the liar keeps %s out: %v", l.Host, err)
		}
	}
	c = open(liar.url, second.url, a.url)
	if h, by := c.vouch(ctx, "nobody"); h == nil || by != "127.0.0.6" {
		t.Fatalf("after the liar the honest one is asked, not %q", by)
	}

	// A damaged file is as good as none: it neither turns honest providers away nor stays.
	raw, err := os.ReadFile(c.metFile())
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"another hash": strings.Replace(string(raw), c.met.Hash.Hex()[2:10], "deadbeef", 1), "a height far above": strings.Replace(string(raw), `"number":`, `"number":9`, 1)} {
		if text == string(raw) {
			t.Fatal("nothing was damaged")
		}
		if err := os.WriteFile(c.metFile(), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		c = open(full.url, a.url, b.url)
		again(c)
		if c.met.Number > 0x200 {
			t.Fatalf("%s: believed", what)
		}
		if _, err := c.finalized(ctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if now, _ := os.ReadFile(c.metFile()); string(now) == text {
			t.Fatalf("%s: the file stays as it was", what)
		}
	}
}
