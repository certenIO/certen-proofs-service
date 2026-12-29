package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Rules of the worker that the review found no test for.

// onlyLogs is a lie about eth_getLogs, and nothing else.
func onlyLogs(hide func(a common.Address, topics []common.Hash) bool) simchain.Edit {
	drop := simchain.Dropping(hide)
	return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		return drop(m, p, r)
	}
}

// Two of four operators lie alike. What they say cannot be, so the next question goes to others first.
func TestDoubtAsksOthers(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	list := []chain.Provider{{Operator: "c"}, {Operator: "d"}, {Operator: "a", URL: w.nodes[0].URL}, {Operator: "b", URL: w.nodes[1].URL}}
	for i := range 2 {
		bad := w.s.Provider(3 + i)
		bad.Set(onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel }))
		list[i].URL = bad.URL
	}
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: w.s.BlockHash(0)}, list)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x.Chains[base].Chain = c
	for range 4 {
		if judge(t, x, l).Phase == store.Built {
			return
		}
	}
	t.Fatal("the two that lie are asked again and again")
}

// Logs that were left out show only later: by a salt that does not fit, or by a record on the anchor that no log tells of. They are read again.
func TestMissingLogsAreReadAgain(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.ControlCff7, true)
	w.s.Mine(1796895200, 0)
	w.s.Finish()
	first := w.blockOf(simchain.ControlFirst)
	const at = 1796886605
	left := legOf(t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), at-60, at+60, [32]byte{1}
	})
	x := w.worker(nil)
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var all, out []map[string]any
		if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil {
			return r, nil
		}
		for _, l := range all {
			if l["blockNumber"] != hexutil.EncodeUint64(first) || common.HexToAddress(l["address"].(string)) != w.s.Kernel {
				out = append(out, l)
			}
		}
		return json.Marshal(out)
	})
	wantHold(t, judge(t, x, left), "control_salt_unknown")
	w.set(nil)
	if s, err := x.Judge(ctx, left); err != nil || s.Phase != store.Built || s.Reason != rules.EpochMoved { // at once: it is another search now
		t.Fatalf("%+v %v", s, err)
	}

	w = start(t)
	w.without()
	D := w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	x = w.worker(nil)
	w.set(onlyLogs(func(_ common.Address, topics []common.Hash) bool { return topics[0] == intentProven }))
	if s := judge(t, x, w.leg(cfdc, cfdcTime)); s.Hold != "log_gap" || !strings.Contains(s.Detail, "proof_event_missing") {
		t.Fatalf("%+v", s)
	}
	w.set(nil)
	built(t, x, judge(t, x, w.leg(cfdc, cfdcTime)), rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, D)
}

// One of three operators stands still, and the lowest final block counts. When nothing moves, others are asked.
func TestStandingNodeIsLeft(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	w.s.Finish()
	old := w.s.Head() - 2
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.before(x, func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
			var h json.RawMessage
			w.s.Do(&h, "eth_getBlockByNumber", hexutil.Uint64(old), false)
			return h, nil
		}
		return r, nil
	})
	add(t, x, l)
	for range 3 {
		if look(t, x, l).Phase == store.Built {
			return
		}
	}
	t.Fatal("the node that stands still is asked again and again")
}

// Nodes that disagree about the chain itself hold each leg under that name, so that the customer hears it.
func TestDisagreementIsTold(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.nodes[1].Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_chainId" {
			return json.RawMessage(`"0x1"`), nil
		}
		return r, nil
	})
	add(t, x, l)
	wantHold(t, glance(t, x, l), "providers_disagree")
}

// A hop that is there, and that no node can be asked about now, is not missing. The leg has no answer in this pass, and keeps the hop.
func TestHopThatNobodyJudges(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	want := judge(t, x, l)
	if err := x.Store.SetState(ctx, l.Key, store.State{}); err != nil {
		t.Fatal(err)
	}
	w.set(down("eth_call"))
	if s, err := x.Judge(ctx, l); err == nil {
		t.Fatalf("%+v", s)
	}
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		return down("debug_traceTransaction")(m, p, r)
	})
	if s := judge(t, x, l); s != want {
		t.Fatalf("%+v", s)
	}
}

// A log of the light client with a transaction that no node has: the log is wrong, and is read again.
func TestLogOfNoTransaction(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		return bytes.ReplaceAll(r, []byte(w.s.Find(simchain.HeaderCfdc).Hash.Hex()), []byte(common.Hash{7}.Hex())), nil
	})
	wantHold(t, judge(t, x, l), "log_gap")
	w.set(nil)
	if s := judge(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
}

// The state that was taken early lacks what came to be known after: it is taken again. And it has what a proof behind another contract needs, so a leg
// with such a proof has its answer after one finality from nodes that forget.
func TestEarlyState(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	D := w.s.Mine(cfdcEnd+1, 0) // the proof is not final yet
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	if s := judge(t, x, l); s != (store.State{}) || x.Chains[base].taken[l.Key].Header == nil {
		t.Fatalf("%+v", s)
	}
	w.s.Finish()
	later(x, -6*time.Hour)
	built(t, x, judge(t, x, l), rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, D)

	w = start(t)
	w.s.Until(simchain.HeaderCfdc, false)
	tx, via := w.s.Find(simchain.HeaderCfdc), common.Address{0xaa}
	w.s.Code(via, simchain.Hider)
	w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
	w.s.Skip()
	w.without()
	w.s.Mine(cfdcEnd-2, 0)
	w.s.Mine(cfdcEnd-1, 0)
	D = w.s.Mine(cfdcEnd+1, 0)
	w.set(w.pruned())
	x = w.worker(nil)
	if s := judge(t, x, l); s != (store.State{}) {
		t.Fatalf("%+v", s)
	}
	w.s.Finish()
	built(t, x, judge(t, x, l), rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, D)
}

// How long each trouble lasts before an operator is called, and that a second one of the same name does not begin where the first one ended.
func TestWhenAnOperatorIsCalled(t *testing.T) {
	t.Parallel()
	for kind, hours := range map[string]int{"log_gap": 1, "providers_disagree": 1, "state_pending": 3, "awaiting_committee": 14, "kernel_not_deployed": 24, "kernel_salt_unknown": 24,
		"evidence_unverifiable:state": 3, "evidence_refused:format": 0, "chain_reset": 0, "epoch_too_short": 0} {
		x := &Worker{Store: store.NewMemory(), Now: func() time.Time { return after }}
		heard := alarms(x)
		for h := range hours + 1 {
			if len(*heard) != 0 {
				t.Errorf("%s: after %d hours", kind, h-1)
			}
			if err := x.trouble(ctx, "s", kind, ""); err != nil {
				t.Fatal(err)
			}
			later(x, time.Hour)
		}
		if len(*heard) != 1 {
			t.Errorf("%s: not after %d hours", kind, hours)
		}
	}

	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Now = func() time.Time { return time.Unix(cfdcTime, 0) } // its window is open
	heard := alarms(x)
	add(t, x, l)
	client := w.list[0].On(base)[0].LightClient
	outage := func(part string) {
		t.Helper()
		w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getLogs" && bytes.Contains(p[0], []byte(part)) {
				return nil, errors.New("busy")
			}
			return r, nil
		})
		w.s.Finish()
		glance(t, x, l)
		w.set(nil)
		later(x, time.Minute)
		if s := look(t, x, l); s != (store.State{}) {
			t.Fatalf("%+v", s)
		}
	}
	for _, part := range []string{l.Kernel, client} {
		for range 3 {
			outage(part)
			later(x, 5*time.Hour)
			w.s.Finish()
			look(t, x, l)
		}
	}
	if len(*heard) != 0 {
		t.Errorf("outages of a minute: %v", *heard)
	}
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" && bytes.Contains(p[0], []byte(client)) {
			return nil, errors.New("busy")
		}
		return r, nil
	})
	for range 3 {
		w.s.Finish()
		glance(t, x, l)
		later(x, time.Hour)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], "light client") {
		t.Errorf("a light client that cannot be read for three hours: %v", *heard)
	}
}

// A trouble of a light client that lasts is said when it begins, when it changes, and once an hour.
func TestLastingTroubleIsSaidNowAndThen(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	client, said := w.list[0].On(base)[0].LightClient, 0
	x.Log = func(f string, a ...any) {
		if line := fmt.Sprintf(f, a...); strings.HasPrefix(line, "light client "+client) {
			said++
		}
	}
	lie := func(what string) simchain.Edit {
		return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if what != "" && m == "eth_getLogs" && bytes.Contains(p[0], []byte(client)) {
				return nil, errors.New(what)
			}
			return r, nil
		}
	}
	for i, c := range []struct {
		lie   string
		after time.Duration
		want  int
	}{{"one", 0, 1}, {"one", 30 * time.Second, 0}, {"one", 59 * time.Minute, 0}, {"one", time.Minute, 1}, {"one", time.Minute, 0}, {"two", time.Minute, 1},
		{"two", time.Minute, 0}, {"", time.Minute, 0}, {"two", time.Minute, 1}, {"HTTP 503", time.Minute, 1}, {"HTTP 500", time.Minute, 1},
		{"code -32010", time.Minute, 1}, {"code -32000", time.Minute, 1}} {
		later(x, c.after)
		w.set(lie(c.lie))
		w.s.Finish()
		if said = 0; x.Pass(ctx) != nil || said != c.want {
			t.Errorf("look %d: said %d times, not %d", i, said, c.want)
		}
	}
}

// The same for a chain and for a leg that get no answer.
func TestNoAnswerIsSaidNowAndThen(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	for what, method := range map[string]string{"chain 84532: ": "", "leg 0x": "eth_getLogs"} {
		x, said := w.worker(nil), 0
		add(t, x, w.leg(cfdc, cfdcTime))
		x.Log = func(f string, a ...any) {
			if line := fmt.Sprintf(f, a...); f == "%s: %v" && strings.HasPrefix(line, what) {
				said++
			}
		}
		for i, c := range []struct {
			lie   simchain.Edit
			after time.Duration
			want  int
		}{{down(method), 0, 1}, {down(method), time.Minute, 0}, {down(method), 58 * time.Minute, 0}, {down(method), time.Minute, 1}, {nil, time.Minute, 0}} {
			later(x, c.after)
			w.set(c.lie)
			if said = 0; x.Pass(ctx) != nil || said != c.want {
				t.Errorf("%s look %d: said %d times, not %d", what, i, said, c.want)
			}
		}
		if n := len(x.Chains[base].said); n != 0 {
			t.Errorf("%s %d troubles are left", what, n)
		}
	}
}

// Under a config that wants two operators, a leg that one gave is not finished. An operator hears of it, and with the word of two it goes on.
func TestLegOfTooFewOperators(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Operators, l.Operators = 2, 1
	heard := alarms(x)
	add(t, x, l)
	for range 2 {
		if s := look(t, x, l); s != (store.State{}) {
			t.Fatalf("%+v", s)
		}
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], subject(l.Key)) || !strings.Contains((*heard)[0], "of 1 operators gave it, and the config wants 2") {
		t.Errorf("%v", *heard)
	}
	l.Operators = 2
	add(t, x, l)
	if s := look(t, x, l); s.Phase != store.Built {
		t.Errorf("%+v", s)
	}
}

// Free nodes give the logs of few blocks at once, and not all the same. Each refuses some requests of the first walk and none later, and what one of
// them says of another trouble makes no request shorter.
func TestNodesThatGiveFewBlocks(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Do(nil, "anvil_mine", hexutil.Uint64(2000))
	w.s.Finish()
	var lock sync.Mutex
	asked, refused := 0, 0
	few := func(most uint64, says string) simchain.Edit {
		return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var q struct{ FromBlock, ToBlock hexutil.Uint64 }
			if m != "eth_getLogs" || json.Unmarshal(p[0], &q) != nil {
				return r, nil
			}
			lock.Lock()
			defer lock.Unlock()
			if asked++; uint64(q.ToBlock-q.FromBlock)+1 > most {
				refused++
				return nil, errors.New(says)
			}
			return r, nil
		}
	}
	w.set(few(50, "eth_getLogs is limited to a 50 block range"), few(200, "ranges over 200 blocks are not supported"))
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	add(t, x, l)
	if s := look(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	t.Logf("%d requests for logs, %d of them refused", asked, refused)
	if refused == 0 || refused > 20 || asked > 600 {
		t.Errorf("%d requests, %d of them refused", asked, refused)
	}
	w.s.Do(nil, "anvil_mine", hexutil.Uint64(1000))
	w.s.Finish()
	asked, refused = 0, 0
	if _, err := x.read(ctx, x.Chains[base], mustFinal(t, x.Chains[base]), false, w.s.Kernel); err != nil || asked == 0 || refused != 0 {
		t.Errorf("later: %d requests, %d of them refused, %v", asked, refused, err)
	}
	// A node that gives few blocks is not asked for more while two others do.
	third := w.s.Provider(3)
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: w.s.BlockHash(0)}, []chain.Provider{{Operator: "a", URL: w.nodes[0].URL}, {Operator: "b", URL: w.nodes[1].URL}, {Operator: "c", URL: third.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	z := w.worker(nil)
	z.Chains[base].Chain = c
	if _, err := z.read(ctx, z.Chains[base], mustFinal(t, z.Chains[base]), false, w.s.Kernel); err != nil {
		t.Fatal(err)
	}
	asked, refused = 0, 0
	for i := range uint64(6) {
		if _, err := c.Logs(ctx, 1+i, 150+i, []common.Address{w.s.Kernel}); err != nil {
			t.Fatal(err)
		}
	}
	if refused != 0 {
		t.Errorf("a node was asked %d times for more than it gives", refused)
	}
	y := w.worker(nil)
	w.set(few(1, "block range extends beyond current head block"))
	if _, err := y.read(ctx, y.Chains[base], mustFinal(t, y.Chains[base]), false, w.s.Kernel); err == nil || y.Chains[base].Span() < mostBlocks {
		t.Errorf("a node that is behind makes a request %d blocks short, %v", y.Chains[base].Span(), err)
	}
}

// busyAt lets every request for the logs of an address wait a moment, and refuses more than 50 blocks.
func busyAt(address string, wait time.Duration, asked *atomic.Int64) simchain.Edit {
	return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var q struct{ FromBlock, ToBlock hexutil.Uint64 }
		if m != "eth_getLogs" || json.Unmarshal(p[0], &q) != nil {
			return r, nil
		}
		if bytes.Contains(p[0], []byte(address)) {
			asked.Add(1)
			time.Sleep(wait)
		}
		if q.ToBlock-q.FromBlock >= 50 {
			return nil, errors.New("limited to a 50 block range")
		}
		return r, nil
	}
}

// The leg came before its kernel was there. When the kernel is there, nobody says any more that it is not: not while its logs are looked for, not while
// no node gives them, and not before its block is final.
func TestKernelThatCameLater(t *testing.T) {
	t.Parallel()
	for name, lie := range map[string]func(kernel string) simchain.Edit{
		"no logs":       func(string) simchain.Edit { return down("eth_getLogs") },
		"a slow search": func(kernel string) simchain.Edit { return busyAt(kernel, 100*time.Millisecond, new(atomic.Int64)) }} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			w.s.Until(simchain.DeployKernel, false)
			w.s.Finish()
			x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
			add(t, x, l)
			wantHold(t, glance(t, x, l), notDeployed)
			w.s.Until(simchain.DeployKernel, true)
			if s := glance(t, x, l); s != (store.State{}) {
				t.Fatalf("before its block is final: %+v", s)
			}
			w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
				var n hexutil.Uint64
				if m == "eth_getCode" && json.Unmarshal(p[1], &n) == nil && uint64(n) != w.s.Head() {
					return nil, errors.New("missing trie node")
				}
				return r, nil
			})
			if s := glance(t, x, l); s != (store.State{}) {
				t.Fatalf("before its block is final, from nodes that forget: %+v", s)
			}
			w.s.Until(simchain.HeaderCfdc, true)
			w.s.Do(nil, "anvil_mine", hexutil.Uint64(2000))
			w.s.Finish()
			if err := x.Store.SetState(ctx, l.Key, store.State{Phase: store.Held, Hold: notDeployed}); err != nil { // as an older version left it
				t.Fatal(err)
			}
			w.set(lie(l.Kernel))
			x.Chains[base].births = nil // the program was started anew
			if err := x.round(ctx, x.Chains[base], 4*time.Second); err != nil {
				t.Fatal(err)
			}
			if s, _ := x.Store.State(ctx, l.Key); s != (store.State{}) {
				t.Fatalf("%+v", s)
			}
			w.set(nil)
			look(t, x, l)
			all, err := x.Store.Pushes(ctx, l.Key)
			if err != nil || len(all) == 0 || strings.Contains(string(all[len(all)-1].Body), notDeployed) {
				t.Errorf("the gateway still hears it: %v %v", all, err)
			}
		})
	}
}

// A kernel is made when the chain is long already. Its first leg is judged after a few requests, and not after a walk over the whole chain.
func TestYoungKernelIsFoundAtOnce(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.DeployKernel, false)
	w.s.Do(nil, "anvil_mine", hexutil.Uint64(3000))
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	if err := x.Pass(ctx); err != nil { // the contracts of the release are read
		t.Fatal(err)
	}
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	var asked atomic.Int64
	w.set(busyAt(l.Kernel, 0, &asked))
	add(t, x, l)
	if s := look(t, x, l); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if n := asked.Load(); n > 40 {
		t.Errorf("%d requests for the logs of a young kernel", n)
	}
	// All that the search did not say stays: the state is the one of a worker that has read everything.
	if y := w.worker(nil); y != nil {
		w.set(nil)
		if a, b := judge(t, y, l), judge(t, x, l); a != b {
			t.Errorf("%+v\n%+v", a, b)
		}
	}
}

// The search for one kernel takes several rounds. The other legs get an answer in the first of them, and the search goes on where it stopped.
func TestLongSearchKeepsNoOtherWaiting(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	old := common.Address{0xee} // it has code, and no log of a creation
	w.s.Code(old, simchain.Accepts)
	w.s.Do(nil, "anvil_mine", hexutil.Uint64(2000))
	w.s.Finish()
	x, good := w.worker(nil), w.leg(cfdc, cfdcTime)
	slow := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.Kernel = old })
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	// The nodes answer the first questions about the kernel at once, and then take a second for each: 46 seconds in all, and the search has at most half of
	// the first round's 30. The rest of it is for the other leg. How far the search comes in a round, and in how many rounds it ends, is the machine's affair.
	var asked atomic.Int64
	quick, busy := busyAt(slow.Kernel, 0, &asked), busyAt(slow.Kernel, time.Second, &asked)
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if asked.Load() < 40 {
			return quick(m, p, r)
		}
		return busy(m, p, r)
	})
	add(t, x, slow)
	add(t, x, good)
	heard := alarms(x)
	rounds := 0
	for ; rounds < 12; rounds++ {
		if err := x.round(ctx, x.Chains[base], 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if rounds == 0 {
			if s, _ := x.Store.State(ctx, good.Key); s.Phase != store.Built {
				t.Fatalf("after the first round: %+v", s)
			}
			if s, _ := x.Store.State(ctx, slow.Key); s != (store.State{}) {
				t.Fatalf("the test shows too little: %+v", s)
			}
			w.set(quick) // a search from the beginning would need all of its questions again
		}
		if s, _ := x.Store.State(ctx, slow.Key); s.Hold == "log_gap" {
			break
		}
		later(x, time.Hour)
	}
	if strings.Contains(strings.Join(*heard, " "), noAnswer) {
		t.Errorf("a search that goes on is called a standstill: %v", *heard)
	}
	if n := asked.Load(); rounds == 12 || n > 170 { // 66 pieces from each of two nodes, and some that the end of a round cut off
		t.Errorf("after %d rounds and %d requests the search is at no end", rounds+1, n)
	}
	// Nothing was found. It is looked for again at once, and then less and less often.
	w.set(busyAt(slow.Kernel, 0, &asked))
	look(t, x, slow)
	asked.Store(0)
	for range 5 {
		later(x, time.Minute)
		wantHold(t, look(t, x, slow), "log_gap")
	}
	if n := asked.Load(); n > 20 {
		t.Errorf("%d requests in five minutes", n)
	}
}

// The light clients and anchors of the releases are read in one walk, and not one walk for each.
func TestOneWalkForTheReleases(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Do(nil, "anvil_mine", hexutil.Uint64(1000))
	w.s.Finish()
	var asked atomic.Int64
	w.set(busyAt("", 0, &asked))
	x := w.worker(nil)
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if n := asked.Load(); n == 0 || n > 100 { // 1,040 blocks in pieces of 32 from two nodes are 66
		t.Errorf("%d requests", n)
	}
	row, final := w.list[0].On(base)[0], mustFinal(t, x.Chains[base])
	for _, a := range []string{row.LightClient, row.Anchor} {
		if at, _, err := x.Store.Logs(ctx, base, common.HexToAddress(a)); err != nil || at.Number != final.Number.Uint64() {
			t.Errorf("%s is read up to %d: %v", a, at.Number, err)
		}
	}
}

// Two addresses were read to blocks of one number, and one of the blocks is not on the chain. That is seen, whichever is looked at first.
func TestTwoCursorsOfOneNumber(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	a, b := common.Address{1}, common.Address{2}
	for range 10 {
		x := w.worker(nil)
		for a, hash := range map[common.Address]common.Hash{a: w.s.BlockHash(5), b: {1}} {
			if err := x.Store.AddLogs(ctx, base, []common.Address{a}, lights.Cursor{}, lights.Cursor{Number: 5, Hash: hash}, nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := x.read(ctx, x.Chains[base], mustFinal(t, x.Chains[base]), false, a, b); !errors.Is(err, chain.ErrReset) {
			t.Fatal(err)
		}
	}
}

// Anybody can write a leg for a contract that is no kernel. Its logs are not read, and where it is a contract of the release, whose logs all legs need,
// they are not thrown away.
func TestOtherContractsAsKernels(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	row := w.list[0].On(base)[0]
	for a, want := range map[string]string{row.LightClient: "kernel_code_unknown", row.Anchor: "kernel_code_unknown", "": "log_gap"} {
		d := &dropping{Store: store.NewMemory()}
		x := w.worker(d)
		if a == "" {
			x.Releases = nil // so that the light client is any contract that writes logs
			a = row.LightClient
		}
		l := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.Kernel = common.HexToAddress(a) })
		var all atomic.Int64
		w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getLogs" && bytes.Contains(p[0], []byte(l.Kernel)) && !bytes.Contains(p[0], []byte("topics")) {
				all.Add(1)
			}
			return r, nil
		})
		if s := judge(t, x, l); s.Hold != want || want == "log_gap" && !strings.Contains(s.Detail, "no log of its creation") {
			t.Errorf("%s: %+v", a, s)
		}
		at, _, err := x.Store.Logs(ctx, base, common.HexToAddress(a))
		if err != nil || at != (lights.Cursor{}) || want != "log_gap" && d.n != 0 || all.Load() != 0 {
			t.Errorf("%s: read up to %d with %d requests, thrown away %d times, %v", a, at.Number, all.Load(), d.n, err)
		}
	}
}

// The nodes gave the log of the creation when it was looked for, and leave it out afterwards. That is a gap, and the kernel is there.
func TestCreationThatIsGoneAgain(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	want := judge(t, w.worker(nil), l)
	hide := onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" && bytes.Contains(p[0], []byte("topics")) {
			return r, nil
		}
		return hide(m, p, r)
	})
	wantHold(t, judge(t, x, l), "log_gap")
	w.set(nil)
	if s := judge(t, x, l); s != want {
		t.Errorf("%+v", s)
	}
}

// Two legs that both need more time than a round has take turns.
func TestLegsTakeTurns(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	var lock sync.Mutex
	var order []string
	names := map[string]string{}
	for i := range 2 {
		l := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.Kernel = [20]byte{0xe0, byte(i)} })
		w.s.Code(common.HexToAddress(l.Kernel), simchain.Accepts)
		add(t, x, l)
		names[l.Kernel] = fmt.Sprint(i)
	}
	w.s.Finish()
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		for k, n := range names {
			if (m == "eth_getLogs" || m == "eth_getCode") && bytes.Contains(p[0], []byte(k)) {
				lock.Lock()
				if len(order) == 0 || order[len(order)-1] != n {
					order = append(order, n)
				}
				lock.Unlock()
				time.Sleep(3 * time.Second)
			}
		}
		return r, nil
	})
	for range 4 {
		if err := x.round(ctx, x.Chains[base], time.Second); err != nil {
			t.Fatal(err)
		}
	}
	lock.Lock()
	defer lock.Unlock()
	if got := strings.Join(order, ""); !strings.Contains(got, "0101") && !strings.Contains(got, "1010") {
		t.Errorf("the turns: %s", got)
	}
}

// A leg that goes from one hold to the next never has one of them for long. After a day somebody hears of it.
func TestHoldsInTurn(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	add(t, x, l)
	hide := onlyLogs(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })
	for i := range 60 {
		w.set(nil, hide)
		if i%2 == 0 {
			w.set(hide)
		}
		if err := x.Store.DropLogs(ctx, base, w.s.Kernel); err != nil {
			t.Fatal(err)
		}
		delete(x.Chains[base].births, w.s.Kernel)
		w.s.Finish()
		if s := look(t, x, l); s.Phase != store.Held {
			t.Fatalf("%+v", s)
		}
		later(x, 30*time.Minute)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], stillHeld) {
		t.Fatalf("%v", *heard)
	}
}

// strict fails as a database does when its context is over.
type strict struct{ store.Store }

func (s strict) Trouble(c context.Context, a, b string, now time.Time, d time.Duration) (bool, error) {
	if c.Err() != nil {
		return false, c.Err()
	}
	return s.Store.Trouble(c, a, b, now, d)
}

func (s strict) SetState(c context.Context, k store.Key, v store.State, p ...[]byte) error {
	if c.Err() != nil {
		return c.Err()
	}
	return s.Store.SetState(c, k, v, p...)
}

// The trouble of a leg that takes all the time of a round is written down although the time is over.
func TestTroubleAtTheEndOfARound(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(strict{store.NewMemory()}), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	add(t, x, l)
	end := make(chan struct{})
	defer close(end)
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" && bytes.Contains(p[0], []byte(l.Kernel)) {
			<-end
		}
		return r, nil
	})
	for range 2 {
		if err := x.round(ctx, x.Chains[base], time.Second); err != nil {
			t.Fatal(err)
		}
		later(x, 2*time.Hour)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], noAnswer) {
		t.Fatalf("%v", *heard)
	}
}

type faulty struct{ store.Store }

func (faulty) Legs(context.Context) ([]store.Leg, error) { panic("a fault") }

// A fault of this program in one leg calls an operator and keeps no other leg waiting.
func TestFaultInOneLeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.ControlCff7, true)
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	x := w.worker(nil)
	const at = 1796886605
	l := legOf(t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), at-60, at+60, [32]byte{1}
	})
	good := w.leg(cfdc, cfdcTime)
	x.Payload = func(context.Context, [32]byte) ([]byte, error) { panic("a fault") }
	heard := alarms(x)
	add(t, x, l)
	add(t, x, good)
	for range 2 {
		glance(t, x, l)
	}
	if s, _ := x.Store.State(ctx, good.Key); s.Phase != store.Built {
		t.Errorf("%+v", s)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], panicked) {
		t.Errorf("%v", *heard)
	}
	x.Store = faulty{x.Store} // and one that is not in a leg
	*heard = nil
	if err := x.Pass(ctx); !errors.Is(err, errPanic) || !strings.Contains(strings.Join(*heard, "\n"), "the round of chain 84532") {
		t.Errorf("%v %v", err, *heard)
	}
}

// A pause between two readings of doubted logs grows with the age of the doubt, and never over six hours.
func TestDoubtIsNeverOlderThanSixHours(t *testing.T) {
	t.Parallel()
	w := start(t)
	x := w.worker(nil)
	c, a := x.Chains[base], common.Address{1}
	at := lights.Cursor{Number: 5, Hash: common.Hash{5}}
	dropped := func() bool {
		if err := x.doubt(ctx, c, store.Key{}, a); err != nil {
			t.Fatal(err)
		}
		was, _, err := x.Store.Logs(ctx, base, a)
		if err != nil {
			t.Fatal(err)
		}
		if was == (lights.Cursor{}) {
			if err := x.Store.AddLogs(ctx, base, []common.Address{a}, lights.Cursor{}, at, nil); err != nil {
				t.Fatal(err)
			}
			return true
		}
		return false
	}
	if err := x.Store.AddLogs(ctx, base, []common.Address{a}, lights.Cursor{}, at, nil); err != nil {
		t.Fatal(err)
	}
	if !dropped() || dropped() {
		t.Fatal("at once, and not twice")
	}
	later(x, 10*time.Minute)
	if !dropped() {
		t.Fatal("after ten minutes")
	}
	later(x, 90*24*time.Hour)
	if !dropped() {
		t.Fatal("after three months")
	}
	later(x, 5*time.Hour)
	if dropped() {
		t.Fatal("again after five hours")
	}
	later(x, time.Hour)
	if !dropped() {
		t.Fatal("not after six hours")
	}
	// A request for logs never spans more than nodes give.
	c.step, c.good = mostBlocks, 7
	w.s.Mine(1796774500, 0)
	w.s.Finish()
	w.s.Finish()
	if _, err := x.read(ctx, c, mustFinal(t, c), false, a, common.Address{2}); err != nil || c.step != mostBlocks {
		t.Fatal(c.step, err)
	}
}

func mustFinal(t *testing.T, c *Chain) *types.Header {
	t.Helper()
	h, err := c.Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Where the logs of Adiri's only node were read on a block that was never signed for, they are read again, whatever way they were read. Another block
// than the one that the committee has signed for is another chain.
func TestCursorOnAdiri(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	on := func(x *Worker) *Worker { x.Chains[base] = x.Chains[chain.Adiri]; return x }
	l := w.leg(cfdc, cfdcTime)
	want := judge(t, on(x), l)
	row := w.list[0].On(base)[0]
	for name, a := range map[string]common.Address{"the kernel": w.s.Kernel, "the light client": common.HexToAddress(row.LightClient), "the anchor": common.HexToAddress(row.Anchor)} {
		y := on(w.worker2017(nil))
		if err := y.Store.AddLogs(ctx, chain.Adiri, []common.Address{a}, lights.Cursor{}, lights.Cursor{Number: 5, Hash: common.Hash{1}}, nil); err != nil {
			t.Fatal(err)
		}
		if a != w.s.Kernel { // a kernel without logs is looked for anew anyway
			wantHold(t, judge(t, y, l), "log_gap")
		}
		if s := judge(t, y, l); s != want {
			t.Errorf("%s: %+v", name, s)
		}
	}
	y := on(w.worker2017(nil))
	w.com.to = w.blockOf(simchain.RunCfdc)
	w.com.hash = w.shown(y, w.com.to)
	honest := simchain.Forge(w.node, w.com.hash, stamped)
	judge(t, y, l) // the first time the node itself learns the hash
	wantHold(t, judge(t, y, l), "chain_reset")
	honest()
	if s := judge(t, y, l); s != want {
		t.Errorf("%+v", s)
	}
}

// At a rate at which a leg takes several times the time of a round it is late, and it is not lost: the round stands while it waits for its turn at the nodes, and the
// report does not grow old.
func TestASlowRateLosesNoLeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	w.onAccumulate(x)
	if err := x.Store.AddLeg(ctx, w.leg(cfdc, cfdcTime)); err != nil {
		t.Fatal(err)
	}
	const rate, whole = 8, 2 * time.Second
	if err := x.Chains[base].Rate(rate); err != nil {
		t.Fatal(err)
	}
	var said []string
	x.Log = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	began := time.Now()
	if err := x.round(ctx, x.Chains[base], whole); err != nil {
		t.Fatal(err)
	}
	took := time.Since(began)
	if all := strings.Join(said, "\n"); !strings.Contains(all, "chain 84532: requestsPerSecond is low for the work: this round has waited 2s") || !strings.Contains(all, "1 of its 1 legs are not looked at yet") {
		t.Errorf("nobody hears that the rate is low: %s", all)
	}
	is, err := x.Store.State(ctx, w.leg(cfdc, cfdcTime).Key)
	if err != nil || is.Phase != store.Built && is.Phase != store.Verified {
		t.Fatalf("after %s: %+v %v", took, is, err)
	}
	if took <= whole {
		t.Fatalf("the round took %s only, so this shows nothing", took)
	}
	t.Logf("one round of %s took %s", whole, took)
}
