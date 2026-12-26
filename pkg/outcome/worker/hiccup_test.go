package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Short troubles one after another: what each leaves behind, and who hears of it.

// A leg that can still run ends a doubt as an answer does. So the second hiccup of a leg that waits for weeks is over as fast as the first.
func TestDoubtEndsWhileTheLegIsOpen(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	hide := simchain.Dropping(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })
	add(t, x, l)
	see := func() store.State {
		t.Helper()
		s, err := x.Judge(ctx, l)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	w.set(hide)
	if see().Phase != store.Held {
		t.Fatal("the test shows too little")
	}
	w.set(nil)
	for range 2 {
		if s := see(); s != (store.State{}) {
			t.Fatalf("%+v", s)
		}
		later(x, 30*24*time.Hour)
	}
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	if err := x.Store.DropLogs(ctx, base, w.s.Kernel); err != nil {
		t.Fatal(err)
	}
	w.set(hide)
	see()
	see()
	w.set(nil)
	later(x, 15*time.Minute)
	see() // throws the logs away
	if s := see(); s.Phase != store.Built {
		t.Fatalf("after a quarter of an hour: %+v", s)
	}
}

// The doubt of one leg is not ended by another leg of the same kernel that has none: it may last, and would else read the chain again in every pass.
func TestDoubtOfAnotherLegStays(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	w.s.Finish()
	x, l, other := w.worker(nil), w.leg(cfdc, cfdcTime), w.leg(cff7, cff7Time)
	c := x.Chains[base]
	anchor := common.HexToAddress(w.list[0].On(base)[0].Anchor)
	for by, want := range map[store.Key]int{l.Key: 0, {}: 0, other.Key: 2} {
		c.dropped = nil
		if err := x.doubt(ctx, c, by, w.s.Kernel, anchor); err != nil || len(c.dropped) != 2 {
			t.Fatal(err)
		}
		if s := judge(t, x, l); s != (store.State{}) {
			t.Fatalf("%+v", s)
		}
		if len(c.dropped) != want {
			t.Errorf("doubts by %+v: %d are left, not %d", by, len(c.dropped), want)
		}
	}
}

// dropping counts how often logs are thrown away, of one address or of all.
type dropping struct {
	store.Store
	of common.Address
	n  int
}

func (d *dropping) DropLogs(c context.Context, id uint64, a common.Address) error {
	if d.of == (common.Address{}) || d.of == a {
		d.n++
	}
	return d.Store.DropLogs(c, id, a)
}

// The logs give an answer in every look, and the state never fits it. That does not end the doubt, and the chain is not read again each time.
func TestDoubtOfAnAnswerStays(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Do(nil, "anvil_setStorageAt", w.s.Kernel, slot(1), common.Hash{1})
	w.s.Finish()
	w.s.Finish()
	d := &dropping{Store: store.NewMemory()}
	x, l := w.worker(d), w.leg(cfdc, cfdcTime)
	add(t, x, l)
	for range 5 {
		wantHold(t, look(t, x, l), "log_gap")
		later(x, time.Minute)
	}
	if d.n != 1 {
		t.Errorf("thrown away %d times in five minutes", d.n)
	}
}

// The same for two troubles that are told in other ways: a log of the light client with a transaction that no node has, and a proof that the state
// shows and no log.
func TestTheseDoubtsStayToo(t *testing.T) {
	t.Parallel()
	five := func(w *world, lie simchain.Edit, part string, a common.Address) {
		t.Helper()
		d := &dropping{Store: store.NewMemory(), of: a}
		x, l := w.worker(d), w.leg(cfdc, cfdcTime)
		w.set(lie)
		add(t, x, l)
		for range 5 {
			s, err := x.Judge(ctx, l)
			if err != nil {
				t.Fatal(err)
			}
			if wantHold(t, s, "log_gap"); !strings.Contains(s.Detail, part) {
				t.Fatal(s.Detail)
			}
			later(x, time.Minute)
		}
		if d.n != 1 {
			t.Errorf("%s: thrown away %d times in five minutes", part, d.n)
		}
	}
	w := start(t)
	row := w.list[0].On(base)[0]
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	five(w, func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		return bytes.ReplaceAll(r, []byte(w.s.Find(simchain.HeaderCfdc).Hash.Hex()), []byte(common.Hash{7}.Hex())), nil
	}, "no such transaction", common.HexToAddress(row.LightClient))
	w = start(t)
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	five(w, onlyLogs(func(_ common.Address, topics []common.Hash) bool { return topics[0] == intentProven }), "proof_event_missing", common.HexToAddress(row.Anchor))
}

// Anybody can write a leg for a kernel that is not there yet. What was doubted for it ends when it is held as a leg of another account: a doubt of weeks
// ago would let the logs of the kernel wait for hours after a hiccup.
func TestDoubtOfAStrangerEnds(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	w.s.Finish()
	w.set(onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel }))
	raw := []byte(strings.Replace(string(w.s.Intents[cfdc]), "79009d", "79009e", 1))
	x, l := w.worker(nil), legOf(t, raw, cfdcTime, nil)
	add(t, x, l)
	wantHold(t, look(t, x, l), "log_gap")
	if len(x.Chains[base].dropped) != 1 {
		t.Fatal("the test shows too little")
	}
	w.set(nil)
	later(x, 10*24*time.Hour)
	look(t, x, l) // throws the logs away
	wantHold(t, look(t, x, l), "not_the_kernels_account")
	if n := len(x.Chains[base].dropped); n != 0 {
		t.Errorf("%d doubts are left", n)
	}
}

// Money can be sent to an address before anything is there. That is no code, and no log is missing.
func TestMoneyIsNoCode(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.DeployKernel, false)
	w.s.Finish()
	x := w.worker(nil)
	c := x.Chains[base]
	here := map[common.Address][]common.Hash{w.s.Kernel: {}} // the history sends it 1 wei early, so the simulation has given it some
	if st, err := c.StateAt(ctx, mustFinal(t, c), here); err != nil {
		t.Fatal(err)
	} else if _, _, err := st.Read(here); err != nil {
		t.Fatal("the test shows too little: ", err)
	}
	wantHold(t, judge(t, x, w.leg(cfdc, cfdcTime)), "kernel_not_deployed")
	w.s.Until(simchain.HeaderCfdc, true)
	w.s.Finish()
	w.set(onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel }))
	wantHold(t, judge(t, x, w.leg(cfdc, cfdcTime)), "log_gap")
}

// Its window is over and no final block says so, and in every second look the nodes contradict each other. Neither name lasts, and an operator must hear.
func TestOpenAndHeldInTurn(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd, 0)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	add(t, x, l)
	hide := onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })
	for i := range 60 {
		w.set(nil)
		if i%2 == 1 {
			w.set(hide)
			if err := x.Store.DropLogs(ctx, base, w.s.Kernel); err != nil {
				t.Fatal(err)
			}
		}
		if s := look(t, x, l); s.Phase != []string{store.Open, store.Held}[i%2] {
			t.Fatalf("look %d: %+v", i, s)
		}
		later(x, time.Hour)
	}
	all := strings.Join(slices.DeleteFunc(slices.Clone(*heard), func(a string) bool { return !strings.Contains(a, "leg 0x") }), "\n")
	if n := strings.Count(all, stillOpen); n != 3 { // after 3, 27 and 51 hours
		t.Errorf("%d alarms that its window is over:\n%s", n, all)
	}
	if n := strings.Count(all, stillHeld); n != 2 { // after 24 and 48 hours
		t.Errorf("%d alarms that it is held again and again:\n%s", n, all)
	}
}

// The only node of Adiri shows another block than the committee has signed for. That is one fault of one chain, however many legs stand on it. When it
// lasts, the legs are called by their names.
func TestOneAlarmForOneFalseAnswer(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	heard := alarms(x)
	w.com.to = w.s.Head() - 3 // a final block
	w.com.hash = w.shown(x, w.com.to)
	for i := range 10 {
		add(t, x, legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.ChainID.SetUint64(chain.Adiri); g.PayloadHash[0] = byte(i) }))
	}
	pass := func() {
		t.Helper()
		if err := x.Pass(ctx); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	if len(*heard) != 0 {
		t.Fatal(*heard)
	}
	honest := simchain.Forge(w.node, w.com.hash, stamped)
	if h := w.shown(x, w.com.to); h == w.com.hash {
		t.Fatal("the test shows too little")
	}
	for range 5 {
		pass()
		later(x, time.Minute)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], "chain_reset") {
		t.Fatalf("%d alarms:\n%s", len(*heard), strings.Join(*heard, "\n"))
	}
	later(x, 50*time.Minute)
	pass()
	later(x, 10*time.Minute)
	pass()
	if n := strings.Count(strings.Join(*heard, "\n"), "ALARM leg"); n != 10 {
		t.Errorf("%d legs are named after an hour:\n%s", n, strings.Join(*heard, "\n"))
	}
	honest()
}

// What is final on Adiri has a certificate, also when the node stands behind the committee, and an error is no certificate.
func TestNoCertificateNoBlock(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6}, when{2, over + 4000})
	c := x.Chains[chain.Adiri]
	final := mustFinal(t, c)
	w.com.to, w.com.hash = final.Number.Uint64()+10, common.Hash{1} // a block that the node does not have yet
	if h, err := x.signed(ctx, c, final); err != nil || h == nil || h.Hash() != final.Hash() {
		t.Fatal(h, err)
	}
	w.com.refuses = func(*types.Header) bool { return true }
	if h, err := x.signed(ctx, c, final); err != nil || h != nil {
		t.Errorf("a final block that nobody signed for: %v %v", h, err)
	}
	w.com.refuses, w.com.fails = nil, func(*types.Header) error { return errors.New("busy") }
	if h, err := x.signed(ctx, c, final); err == nil || h != nil {
		t.Errorf("nobody knows whether it is signed for: %v %v", h, err)
	}
	w.com.fails, w.com.lost = nil, errors.New("busy")
	if h, err := x.signed(ctx, c, final); err == nil || h != nil {
		t.Errorf("nobody knows what is signed for: %v %v", h, err)
	}
}

// The leg ran, and what the committee says is an error. The customer hears that it ran, and no outcome. Once the committee has signed for the block of the run the
// state is final, though no answer comes for another block, and the customer hears nothing new before the evidence is built.
func TestFinalIsToldWhenItIsKnown(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	x.Chains[base] = x.Chains[chain.Adiri]
	run, l := w.blockOf(simchain.RunCfdc), w.leg(cfdc, cfdcTime)
	add(t, x, l)
	w.com.to = run
	said := func() (out []string) {
		t.Helper()
		if _, err := x.Judge(ctx, l); err == nil {
			t.Fatal("the test shows too little")
		}
		all, err := x.Store.Pushes(ctx, l.Key)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range all {
			var m struct {
				Phase string
				Final bool
			}
			if err := json.Unmarshal(p.Body, &m); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(m.Phase, " ", m.Final))
		}
		return out
	}
	w.com.fails = func(*types.Header) error { return errors.New("busy") }
	for range 2 {
		if got := said(); !slices.Equal(got, []string{"seen false"}) {
			t.Errorf("without an answer of the committee: %v", got)
		}
	}
	w.com.fails = func(h *types.Header) error {
		if h.Number.Uint64() == run {
			return nil
		}
		return errors.New("busy")
	}
	if got := said(); !slices.Equal(got, []string{"seen false"}) {
		t.Errorf("its block has a certificate: %v", got)
	}
	if s, err := x.Store.State(ctx, l.Key); err != nil || !s.Final {
		t.Errorf("its block has a certificate: %+v %v", s, err)
	}
}

// A transaction with a payload too few is like one with a payload too many: no verifier takes its evidence.
func TestPayloadTooFew(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	in, err := accumulate.Open(l.Record.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	second := in.Legs[0]
	second.Kernel[0]++
	two := derivation.EncodeIndex([]derivation.Leg{in.Legs[0], second})
	l.Record.Transaction = withIndex(l.Record.Transaction, derivation.EncodeIndex(in.Legs), two, false)
	if in, err = accumulate.Open(l.Record.Transaction); err != nil || in.Payloads >= len(in.Legs) {
		t.Fatal("the test shows too little: ", in.Payloads, len(in.Legs), err)
	}
	l.Key = Key(in.Legs[0], in.TxHash)
	wantHold(t, judge(t, x, l), "payloads_do_not_match")
}

// Only a round whose time was over leaves its headers to the next one. After any other error all of it is read again.
func TestErrorLeavesNothingBegun(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	add(t, x, l)
	w.set(down("eth_getLogs"), down("eth_getLogs"))
	if _, err := x.Judge(ctx, l); err == nil {
		t.Fatal("the test shows too little")
	}
	if n := len(x.Chains[base].begun); n != 0 {
		t.Errorf("%d legs are begun", n)
	}
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockReceipts" {
			time.Sleep(300 * time.Millisecond)
		}
		return r, nil
	})
	c, stop := context.WithTimeout(ctx, 250*time.Millisecond)
	defer stop()
	if _, err := x.Judge(c, l); err == nil || len(x.Chains[base].begun) != 1 {
		t.Errorf("%v, and %d legs are begun", err, len(x.Chains[base].begun))
	}
}

// The certificate that the worker sees may be an older one than the last time. Logs that it has kept are not read and counted a second time.
func TestLogsAreCountedOnce(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	c := x.Chains[chain.Adiri]
	final := mustFinal(t, c)
	all, err := x.read(ctx, c, final, false, w.s.Kernel)
	if err != nil || len(all) == 0 {
		t.Fatal(len(all), err)
	}
	w.com.to = w.blockOf(simchain.RunCfdc) - 1
	again, err := x.read(ctx, c, final, false, w.s.Kernel)
	if err != nil || len(again) != len(all) {
		t.Errorf("%d logs, then %d, %v", len(all), len(again), err)
	}
}

// A state that waits for its block to become final stays when no node answers for that block: where all have pruned the older ones it cannot be read again.
func TestWaitingStateStaysInAnOutage(t *testing.T) {
	t.Parallel()
	w := start(t)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	c := x.Chains[base]
	w.s.Until(simchain.HeaderCfdc, true)
	final := mustFinal(t, c)
	newest, err := c.Newest(ctx, final)
	if err != nil || newest.Number.Cmp(final.Number) <= 0 {
		t.Fatal(err)
	}
	p := &pass{w: x, chain: c, leg: l, final: final}
	p.keep(chain.State{Header: newest})
	w.set(down(""), down(""))
	if _, ok := p.waiting(ctx); !ok || len(c.taken) != 1 {
		t.Error("the state was thrown away")
	}
	w.set(nil)
	if _, ok := p.waiting(ctx); !ok {
		t.Error("the state of a block that is there was thrown away")
	}
}

// A node that names a newest block more than three hours of blocks after the final one makes it up.
func TestNewestBlockIsNear(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	c := w.worker(nil).Chains[base]
	final := mustFinal(t, c)
	for after, want := range map[uint64]bool{54_000: false, 54_001: true} {
		one, two := w.s.Ahead(w.nodes[0], final.Number.Uint64()+after), w.s.Ahead(w.nodes[1], final.Number.Uint64()+after)
		_, err := c.Newest(ctx, final)
		one()
		two()
		if got := err != nil && strings.Contains(err.Error(), "is said to be"); got != want {
			t.Errorf("%d blocks after the final one: %v", after, err)
		}
	}
}
