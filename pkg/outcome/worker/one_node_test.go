package worker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// What one node alone says, or does not say, costs time and never a leg.

// before puts a third node in front of the two honest ones.
func (w *world) before(x *Worker, e simchain.Edit) *simchain.Provider {
	w.t.Helper()
	bad := w.s.Provider(3)
	bad.Set(e)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: w.s.BlockHash(0)}, []chain.Provider{{Operator: "bad", URL: bad.URL}, {Operator: "a", URL: w.nodes[0].URL},
		{Operator: "b", URL: w.nodes[1].URL}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(c.Close)
	x.Chains[base].Chain = c
	return bad
}

// within looks until the leg has its evidence, so many times at most, while the chain goes on.
func (w *world) within(x *Worker, l store.Leg, passes int, pause time.Duration) store.State {
	w.t.Helper()
	var s store.State
	for range passes {
		if s = look(w.t, x, l); s.Phase == store.Built {
			return s
		}
		w.s.Finish()
		later(x, pause)
	}
	w.t.Errorf("%d passes are not enough: %+v", passes, s)
	return s
}

// A node says once that its newest block is one that will never be, and no node keeps old states.
func TestFalseNewestBlock(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.set(w.pruned())
	w.without()
	w.s.Mine(cfdcEnd-2, 0)
	w.s.Mine(cfdcEnd-1, 0)
	w.s.Mine(cfdcEnd+1, 0)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	add(t, x, l)
	honest := w.s.Ahead(w.nodes[0], 1<<40)
	_ = x.Pass(ctx)
	honest()
	w.s.Finish()
	w.within(x, l, 3, time.Minute)
}

// On Adiri nobody contradicts the node. The block that it made up is forgotten when the chain has another one of that number, or after some hours when
// the chain does not come so far.
func TestFalseNewestBlockOfTheOnlyNode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		ahead  uint64
		pause  time.Duration
		passes int
	}{
		"a number that comes soon": {3, time.Minute, 3},
		"one that comes late":      {500, 7 * time.Hour, 3},
		"one that never comes":     {1 << 40, time.Minute, 2},
	} {
		t.Run(name, func(t *testing.T) {
			w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6}, when{2, over + 4000}, when{2, over + 4001})
			w.node.Also(w.pruned())
			l := w.leg2017(cfdc, T)
			add(t, x, l)
			w.com.to = w.s.Head() - 2
			honest := w.s.Ahead(w.node, w.s.Head()+c.ahead)
			_ = x.Pass(ctx)
			honest()
			if took := len(x.Chains[chain.Adiri].taken) == 1; took != (c.ahead < 1<<40) {
				t.Fatalf("the state of the block that the node made up was taken: %v", took)
			}
			w.node.Also(w.pruned())
			var s store.State
			for range c.passes {
				later(x, c.pause)
				w.s.Finish()
				w.com.to = w.s.Head() - 2
				if s = look(t, x, l); s.Phase == store.Built {
					return
				}
			}
			t.Fatalf("%+v", s)
		})
	}
}

// One of three nodes always gives a newest block that is not on the chain, and no node keeps old states.
func TestNewestBlockOfALiar(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd-1, 0)
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	w.set(w.pruned())
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.before(x, func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"latest"` {
			var h types.Header
			_ = json.Unmarshal(r, &h)
			stamped(&h)
			return json.Marshal(struct {
				*types.Header
				Hash common.Hash `json:"hash"`
			}{&h, h.Hash()})
		}
		return w.pruned()(m, p, r)
	})
	add(t, x, l)
	w.within(x, l, 4, 7*time.Hour)
}

// The first node gives a trace in which nothing is, the others the right one. Both what a trace is for, a hop and the salt of a CONTROL, are found.
func TestTraceOfALiar(t *testing.T) {
	t.Parallel()
	empty := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			return json.RawMessage(`{"to":"0x0000000000000000000000000000000000000001","input":"0x"}`), nil
		}
		return r, nil
	}
	t.Run("a hop", func(t *testing.T) {
		w := wrapped(t)
		w.nodes[0].Set(empty)
		x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		add(t, x, l)
		w.within(x, l, 2, time.Minute)
	})
	t.Run("a salt", func(t *testing.T) {
		w := start(t)
		w.s.Until(simchain.ControlCff7, false)
		tx, via := w.s.Find(simchain.ControlCff7), common.Address{0xab}
		w.s.Code(via, simchain.Hider)
		w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
		w.s.Skip()
		w.s.Mine(cfdcEnd+1, 0)
		w.s.Finish()
		w.nodes[0].Set(empty)
		x := w.worker(nil)
		l := legOf(t, w.s.Intents[cfdc], 1796886605, func(g *derivation.Leg) {
			g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), 1796886605-60, 1796886605+60, [32]byte{1}
		})
		add(t, x, l)
		w.within(x, l, 1, time.Minute)
	})
}

// The one node of Adiri shows a newest final block once that nobody signed for. A leg of another kernel, whose anchors are the same, has its answer.
func TestForgedFinalBlockLeavesNoCursor(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001}, when{0, 1796890002})
	x.Chains[base] = x.Chains[chain.Adiri]
	w.com.refuses, w.com.to = isForged, w.blockOf(simchain.RunCfdc)
	l := w.leg(cfdc, cfdcTime)
	final, err := x.Chains[base].Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	honest := simchain.Forge(w.node, final.Hash(), stamped)
	judge(t, x, l)
	honest()
	other := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.Kernel = [20]byte{1} })
	for range 2 {
		w.s.Finish()
		wantHold(t, judge(t, x, other), "kernel_not_deployed")
	}
}

// A node that hangs is asked no more after the first time, and a round that had too little time is gone on with, not begun again.
func TestHangingNodeIsLeft(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd-1, 0)
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	x := w.worker(nil)
	end := make(chan struct{})
	bad := w.before(x, func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
		<-end
		return nil, errors.New("late")
	})
	defer close(end)
	add(t, x, l)
	if s := look(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if n := bad.Asked.Load(); n > 4 {
		t.Errorf("the node that hangs was asked %d times", n)
	}
}

func TestRoundGoesOn(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd-1, 0)
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	slow := func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" {
			time.Sleep(60 * time.Millisecond)
		}
		return r, nil
	}
	w.set(slow)
	full := w.worker(nil)
	add(t, full, l)
	began := time.Now()
	want := look(t, full, l)
	whole := time.Since(began)
	x := w.worker(nil)
	add(t, x, l)
	var s store.State
	for range 8 {
		if err := x.round(ctx, x.Chains[base], whole/2); err != nil {
			t.Fatal(err)
		}
		if s, _ = x.Store.State(ctx, l.Key); s.Phase == store.Built {
			break
		}
	}
	if s != want {
		t.Fatalf("eight rounds of half the time (%s) are not enough: %+v", whole, s)
	}
}

// What a round left behind is used once. If it was wrong, the look after that reads all of it again.
func TestBegunIsUsedOnce(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	h, err := x.Chains[base].Header(ctx, w.blockOf(simchain.ProveCfdc))
	if err != nil {
		t.Fatal(err)
	}
	stamped(h)
	x.Chains[base].begun = map[store.Key]begun{l.Key: {map[uint64]*types.Header{h.Number.Uint64(): h}, map[uint64]*ethproof.Block{}}}
	if s := judge(t, x, l); s.Phase == store.Built {
		t.Fatal("the test shows too little")
	}
	if s := judge(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
}

// A hiccup of long ago, that is over, does not make a new one last longer.
func TestOldDoubtIsForgotten(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	hide := simchain.Dropping(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })
	add(t, x, l)
	see := func() store.State {
		s, err := x.Judge(ctx, l)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	w.set(hide)
	see()
	w.set(nil)
	if s := see(); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	later(x, 30*24*time.Hour)
	w.set(hide)
	if err := x.Store.DropLogs(ctx, base, w.s.Kernel); err != nil {
		t.Fatal(err)
	}
	see()
	see()
	w.set(nil)
	later(x, 15*time.Minute)
	see() // throws the logs away
	if s := see(); s.Phase != store.Built {
		t.Fatalf("after a quarter of an hour: %+v", s)
	}
}

// A leg that is held for good, and an outage of a minute every 20 hours: nobody is called for those. When the leg is finished nothing of its
// troubles stays.
func TestShortTroublesAreOver(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	add(t, x, l)
	trace := down("debug_traceTransaction")
	for range 3 {
		w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getBlockByHash" {
				return nil, errors.New("busy")
			}
			return trace(m, p, r)
		})
		glance(t, x, l)
		w.set(trace)
		later(x, time.Minute)
		wantHold(t, look(t, x, l), "step_hop_missing")
		later(x, 20*time.Hour)
	}
	if all := strings.Join(*heard, "\n"); strings.Contains(all, noAnswer) {
		t.Errorf("an outage of a minute calls an operator:\n%s", all)
	}
	w.set(nil)
	if s := look(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if now, err := x.Store.Trouble(ctx, subject(l.Key), "step_hop_missing", x.now(), time.Hour); err != nil || now {
		t.Error("the trouble of a finished leg stays", err)
	}
}

// A CONTROL whose transaction has a payload too many still shows its salt there: the hash proves the bytes. The same transaction as a leg has no
// evidence that a verifier would take, and is held under a name of its own.
func TestPayloadTooMany(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	raw := w.s.Intents[cfdc]
	l := w.leg(cfdc, cfdcTime)
	// the index stays, and its payload is there twice
	in, err := accumulate.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	index := derivation.EncodeIndex(in.Legs)
	l.Record.Transaction = withIndex(raw, index, index, true)
	if in, err = accumulate.Open(l.Record.Transaction); err != nil {
		t.Fatal("it cannot be a leg at all: ", err)
	}
	l.Key = Key(in.Legs[0], in.TxHash)
	heard := alarms(x)
	add(t, x, l)
	for range 3 {
		wantHold(t, look(t, x, l), "payloads_do_not_match")
		later(x, 25*time.Hour)
	}
	if n := strings.Count(strings.Join(*heard, "\n"), "payloads_do_not_match"); n != 2 {
		t.Fatalf("%d alarms in three days: %v", n, *heard)
	}
}

// On Adiri the node alone says that a leg ran. The customer hears of it at once, and the outcome only when the committee has signed.
func TestFinalOnlyWithTheCertificate(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	x.Chains[base] = x.Chains[chain.Adiri]
	run, l := w.blockOf(simchain.RunCfdc), w.leg(cfdc, cfdcTime)
	said := func() string {
		all, err := x.Store.Pushes(ctx, l.Key)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, p := range all {
			var m struct {
				Phase, HoldReason, Outcome, ExecuteTx string
				Final                                 bool
			}
			if err := json.Unmarshal(p.Body, &m); err != nil {
				t.Fatal(err)
			}
			if m.Phase == "seen" && (m.Outcome != "" || m.Final || m.ExecuteTx == "") {
				t.Errorf("%s", p.Body)
			}
			if out += " " + m.Phase + m.HoldReason; m.Final {
				out += "!"
			}
		}
		return strings.TrimSpace(out)
	}
	w.com.to = run - 1
	wantHold(t, judge(t, x, l), "awaiting_committee")
	if got := said(); got != "seen heldawaiting_committee" {
		t.Error("before the certificate:", got)
	}
	w.com.to = run
	if s := judge(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if got := said(); got != "seen heldawaiting_committee held observed evidence_built" {
		t.Error("after it:", got)
	}
}
