package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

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

// What one wrong answer may leave behind: nothing that outlasts it, and nothing that nobody hears of.

var forgery = []byte("forged")

func stamped(h *types.Header)       { h.Extra = forgery }
func isForged(h *types.Header) bool { return bytes.Equal(h.Extra, forgery) }

// noted remembers whether a file was written.
type noted struct {
	store.Store
	files int
}

func (n *noted) PutFile(c context.Context, hash string, raw []byte) error {
	n.files++
	return n.Store.PutFile(c, hash, raw)
}

// alarms counts the alarms of a worker from now on, and tells which. The kernel of the history has run more than the one leg that most tests give to the worker,
// and it rightly calls for these runs: TestTheRoundTellsAnUnexplainedExecution counts them, and they are left out here.
func alarms(x *Worker) *[]string {
	var lock sync.Mutex // the chains are looked at side by side: without it one alarm can take the place of another
	var out []string
	x.Log = func(f string, a ...any) {
		if strings.HasPrefix(f, "ALARM") && !slices.Contains(a, any(unexplained)) {
			lock.Lock()
			defer lock.Unlock()
			out = append(out, fmt.Sprintf(f, a...))
		}
	}
	return &out
}

func add(t *testing.T, x *Worker, l store.Leg) {
	t.Helper()
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
}

// look is one pass over all legs, and gives the state of this one. A leg, chain or light client that got no answer ends the test with the worker's own
// error: else the pass would show nothing, and the test would blame the worker for it.
func look(t *testing.T, x *Worker, l store.Leg) store.State {
	t.Helper()
	var lock sync.Mutex // the chains are looked at side by side
	var failed []string
	log := x.Log
	x.Log = func(f string, a ...any) {
		lock.Lock()
		defer lock.Unlock()
		log(f, a...)
		if err, ok := a[len(a)-1].(error); ok && f == "%s: %v" && !errors.Is(err, store.ErrDecided) {
			failed = append(failed, fmt.Sprintf(f, a...))
		}
	}
	defer func() { x.Log = log }()
	for _, c := range x.Chains {
		c.said = nil // a trouble that goes on is an error of this look too
	}
	s := glance(t, x, l)
	if failed != nil {
		t.Fatalf("the worker got no answer:\n%s", strings.Join(failed, "\n"))
	}
	return s
}

// glance is a look in which the worker may get no answer, because the test is about that.
func glance(t *testing.T, x *Worker, l store.Leg) store.State {
	t.Helper()
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := x.Store.State(ctx, l.Key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *adiriWorld) shown(x *Worker, n uint64) common.Hash {
	w.t.Helper()
	h, err := x.Chains[chain.Adiri].Header(ctx, n)
	if err != nil {
		w.t.Fatal(err)
	}
	return h.Hash()
}

// The one node of Adiri shows a block once that the committee never signed for. Nothing of it is kept, and once the node is honest the file is
// the one of a worker that never met it.
func TestNothingIsKeptBeforeTheCertificate(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		after []when
		epoch int
		block func(w *adiriWorld, x *Worker) uint64
	}{
		"the block of the state": {[]when{{1, T + 5}, {1, over + 5}, {1, over + 6}, {2, over + 4000}, {2, over + 4001}}, cfdc,
			func(_ *adiriWorld, x *Worker) uint64 {
				h, err := x.Chains[chain.Adiri].Final(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return h.Number.Uint64()
			}},
		"the block of a CONTROL": {[]when{{1, T - 5}, {1, T + 5}, {1, T + 3000}, {2, T + 5000}, {2, T + 5001}}, old80b4,
			func(w *adiriWorld, _ *Worker) uint64 { return w.blockOf(simchain.ControlFirst) }},
	} {
		t.Run(name, func(t *testing.T) {
			w, x := onAdiri(t, c.after...)
			l := w.leg2017(c.epoch, T)
			want := judge(t, x, l)
			file := fileOf(t, x, want)

			y := w.worker2017(nil)
			w.com.refuses = isForged
			kept := &noted{Store: y.Store}
			y.Store = kept
			honest := simchain.Forge(w.node, w.shown(y, c.block(w, y)), stamped)
			s := judge(t, y, l)
			s = judge(t, y, l) // the first time the node itself learns the hash
			if s.Phase != store.Held || kept.files != 0 {
				t.Errorf("%d files were kept on a block that nobody signed for: %+v", kept.files, s)
			}
			honest()
			for range 3 {
				if s = judge(t, y, l); s.Phase == store.Built {
					break
				}
			}
			if s != want {
				t.Fatalf("%+v\nwant %+v", s, want)
			}
			if got := fileOf(t, y, s); !bytes.Equal(got, file) {
				t.Errorf("the file still has the false block in it: %v", bytes.Contains(got, []byte(common.Bytes2Hex(forgery))))
			}
		})
	}
}

// D is the first block past the window only if the block before it is the one that D names. A node that shows another one, with an earlier time,
// moves D by one.
func TestParentMustBeTheOneNamed(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6}, when{2, over + 4000}, when{2, over + 4001})
	l := w.leg2017(cfdc, T)
	want := judge(t, x, l)
	y := w.worker2017(nil)
	w.com.refuses = isForged
	honest := simchain.Forge(w.node, w.shown(y, want.Block), func(h *types.Header) { stamped(h); h.Time = over - 1 })
	if s := judge(t, y, l); s.Phase != store.Held || s.Hold != "providers_disagree" {
		t.Errorf("block %d is said to decide, with a parent that it does not name: %+v", s.Block, s)
	}
	if got := phases(t, y.Store, l.Key); strings.Contains(got, "observed") {
		t.Error("the gateway hears", got)
	}
	honest()
	if s := judge(t, y, l); s != want {
		t.Fatalf("%+v\nwant %+v", s, want)
	}
}

// One answer that is wrong, whatever is wrong with it, costs time and no more.
func TestNoLogHoldsForGood(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	want := judge(t, w.worker(nil), l)
	client := common.HexToAddress(w.list[0].On(base)[0].LightClient)
	logs := func(e simchain.Edit) simchain.Edit {
		return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" {
				return w.pruned()(m, p, r)
			}
			return e(m, p, r)
		}
	}
	put := func(from, to string) simchain.Edit {
		return logs(func(_ string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			return bytes.ReplaceAll(r, []byte(from), []byte(to)), nil
		})
	}
	// cut takes the data out of the logs of one address
	cut := func(a common.Address) simchain.Edit {
		return logs(func(_ string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var all []map[string]any
			_ = json.Unmarshal(r, &all)
			for _, l := range all {
				if common.HexToAddress(l["address"].(string)) == a {
					l["data"] = "0x"
				}
			}
			return json.Marshal(all)
		})
	}
	for name, lie := range map[string]simchain.Edit{
		"an event of another form":      put(controlApplied.Hex(), verifierRemoved.Hex()),
		"a creation without its data":   put(kernelCreated.Hex(), verifierAdded.Hex()),
		"no data in any kernel log":     cut(w.s.Kernel),
		"no data in the light client's": cut(client),
		"no log of the kernel":          logs(simchain.Dropping(func(a common.Address, _ []common.Hash) bool { return a == w.s.Kernel })),
	} {
		t.Run(name, func(t *testing.T) {
			x := w.worker(nil)
			add(t, x, l)
			w.set(lie)
			s := glance(t, x, l)
			if s.Phase != store.Held {
				t.Errorf("the leg stands still without a name: %+v", s)
			}
			w.set(w.pruned()) // honest, and without old states, as free nodes are
			for range 3 {
				later(x, 7*time.Hour)
				s = glance(t, x, l) // the first of them may still meet the false logs
			}
			if s != want {
				t.Fatalf("after three honest passes\n%+v\nwant\n%+v", s, want)
			}
		})
	}
	// One of three operators lies without end: the other two are enough.
	t.Run("one of three lies on", func(t *testing.T) {
		bad := w.s.Provider(3)
		bad.Set(put(executed.Hex(), verifierRemoved.Hex()))
		w.set(nil)
		x := w.worker(nil)
		c, err := chain.Dial(ctx, base, &chain.Pin{Hash: w.s.BlockHash(0)}, []chain.Provider{{Operator: "bad", URL: bad.URL}, {Operator: "a", URL: w.nodes[0].URL},
			{Operator: "b", URL: w.nodes[1].URL}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		x.Chains[base].Chain = c
		add(t, x, l)
		var s store.State
		for range 4 {
			s = look(t, x, l)
			later(x, 7*time.Hour)
		}
		if s != want {
			t.Fatalf("%+v", s)
		}
	})
}

// Anybody may bring a CONTROL through a contract that shows its salt in a trace only. The salt stands in the CONTROL's own transaction.
func TestSaltIsOnAccumulate(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.ControlCff7, false)
	tx, via := w.s.Find(simchain.ControlCff7), common.Address{0xab}
	w.s.Code(via, simchain.Hider)
	w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
	w.s.Skip()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	const at = 1796886605
	l := legOf(t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), at-60, at+60, [32]byte{1}
	})
	w.set(down("debug_traceTransaction"))
	x := w.worker(nil)
	w.onAccumulate(x)
	s := judge(t, x, l)
	if s.Phase != store.Built || s.Reason != rules.EpochMoved {
		t.Errorf("%+v", s)
	}

	// Where nobody has the salt the leg waits, and the logs of the chain are not read again in every pass.
	y := w.worker(nil)
	add(t, y, l)
	look(t, y, l)
	look(t, y, l)
	from := 0
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var q struct{ FromBlock hexutil.Uint64 }
		if m == "eth_getLogs" && json.Unmarshal(p[0], &q) == nil && q.FromBlock == 1 {
			from++
		}
		return down("debug_traceTransaction")(m, p, r)
	})
	for range 5 {
		wantHold(t, look(t, y, l), "control_salt_unknown")
	}
	if from > 0 {
		t.Errorf("five passes read the logs %d times from the start", from)
	}
}

// One operator's final block stands still for three months. The leg ran, nobody can say so, and an operator must hear of it: once for each cause,
// and again after a day.
func TestStandstillIsHeard(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	w.s.Finish()
	still := w.s.Head() - 2
	w.s.Until(simchain.RunCfdc, true)
	w.s.Mine(cfdcEnd+90*86400, 0)
	w.s.Finish()
	w.nodes[1].Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
			var h json.RawMessage
			w.s.Do(&h, "eth_getBlockByNumber", hexutil.Uint64(still), false)
			return h, nil
		}
		return r, nil
	})
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	add(t, x, l)
	if look(t, x, l); len(*heard) != 0 {
		t.Fatal("at once:", *heard)
	}
	later(x, 8*time.Hour)
	for range 4 {
		look(t, x, l)
	}
	if len(*heard) != 2 || !strings.Contains(strings.Join(*heard, "\n"), "final block") || !strings.Contains(strings.Join(*heard, "\n"), l.TxHash) {
		t.Fatalf("after eight hours: %d alarms %v", len(*heard), *heard)
	}
	later(x, 25*time.Hour)
	for range 4 {
		look(t, x, l)
	}
	if len(*heard) != 4 {
		t.Fatalf("after another day: %v", *heard)
	}
	// A worker that begins again remembers how long it has been.
	y := w.worker(x.Store)
	y.Now = x.Now
	heard = alarms(y)
	if look(t, y, l); len(*heard) != 0 {
		t.Fatalf("a new start repeats them: %v", *heard)
	}
}

// Every block that an answer rests on needs the certificate. Each is taken away alone here, so that no other one hides it.
func TestEveryBlockNeedsItsCertificate(t *testing.T) {
	t.Parallel()
	without := func(t *testing.T, w *adiriWorld, l store.Leg, there func(*Worker) *Worker, blocks map[string]uint64) {
		for name, n := range blocks {
			y := there(w.worker2017(nil))
			w.com.refuses = func(h *types.Header) bool { return h.Number.Uint64() == n }
			kept := &noted{Store: y.Store}
			y.Store = kept
			if s := judge(t, y, l); s.Hold != "awaiting_committee" || kept.files != 0 {
				t.Errorf("%s, block %d: %+v, %d files", name, n, s, kept.files)
			}
		}
	}
	same := func(x *Worker) *Worker { return x }
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6}, when{2, over + 4000}, when{2, over + 4001}, when{2, over + 4002}, when{2, over + 4003})
	l := w.leg2017(cfdc, T)
	s := judge(t, x, l)
	built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, w.end+2)
	without(t, w, l, same, map[string]uint64{"the deciding block": s.Block, "the block of the state": headerOf(t, stateOf(t, x, s).Block).Number.Uint64(),
		"the creation": w.blockOf(simchain.DeployKernel), "a CONTROL": w.blockOf(simchain.ControlFirst), "the first block of the next epoch": w.end + 4,
		"the last block of D's epoch": w.end + 3})

	// a leg that ran, with a proof: on a chain with Adiri's rules under the number that the proof names
	w, _ = onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	there := func(x *Worker) *Worker { x.Chains[base] = x.Chains[chain.Adiri]; return x }
	without(t, w, w.leg(cfdc, cfdcTime), there, map[string]uint64{"the run": w.blockOf(simchain.RunCfdc), "the proof": w.blockOf(simchain.ProveCfdc)})
}

// A leg that ran has its answer, however short an epoch of the chain was after it.
func TestShortEpochAfterTheRun(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{1, cfdcEnd - 10}, when{2, cfdcEnd + 5}, when{3, cfdcEnd + 900}, when{3, cfdcEnd + 901})
	x.Chains[base] = x.Chains[chain.Adiri]
	if s := judge(t, x, w.leg(cfdc, cfdcTime)); s.Phase != store.Built || s.Status != rules.Executed {
		t.Fatalf("%+v", s)
	}
}

// Contracts in the place of the release's: the state of W shows their code, and the headers that the light client holds.
func TestStateOfOtherContracts(t *testing.T) {
	t.Parallel()
	row := func(w *world) (anchor, client common.Address) {
		r := w.list[0].On(base)[0]
		return common.HexToAddress(r.Anchor), common.HexToAddress(r.LightClient)
	}
	for name, x := range map[string]struct {
		change func(w *world)
		hold   string
	}{
		"another anchor":       {func(w *world) { a, _ := row(w); w.s.Code(a, simchain.Accepts) }, "evidence_refused:anchor_code"},
		"another light client": {func(w *world) { _, c := row(w); w.s.Code(c, simchain.Accepts) }, "evidence_refused:light_client_code"},
		"another header": {func(w *world) {
			_, c := row(w)
			for _, s := range headerSlots([]uint64{w.named()}) {
				w.s.Do(nil, "anvil_setStorageAt", c, s, common.Hash{1})
			}
		}, "evidence_refused:header_fork"},
	} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			w.without()
			w.s.Mine(cfdcEnd+1, 0)
			x.change(w)
			w.s.Finish()
			w.s.Finish()
			wantHold(t, judge(t, w.worker(nil), w.leg(cfdc, cfdcTime)), x.hold)
		})
	}
}

// named is the first header that the proof of cfdc0555 names.
func (w *world) named() uint64 {
	var r struct{ Logs []types.Log }
	w.s.Do(&r, "eth_getTransactionReceipt", w.s.Find(simchain.ProveCfdc).Hash)
	for _, l := range r.Logs {
		if l.Topics[0] == intentProven {
			return new(hexutil.Big).ToInt().SetBytes(l.Data[32:64]).Uint64()
		}
	}
	w.t.Fatal("no proof")
	return 0
}

// What the store has of blocks after the final one counts for nothing, and a final block that became another one is a reset.
func TestLogsBeyondTheFinalBlock(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	w.s.Finish()
	before := w.s.Head() - 2
	run := w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	if s := judge(t, x, l); s.Block != run {
		t.Fatalf("%+v", s)
	}
	if err := x.Store.SetState(ctx, l.Key, store.State{}); err != nil {
		t.Fatal(err)
	}
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) == `"finalized"` {
			var h json.RawMessage
			w.s.Do(&h, "eth_getBlockByNumber", hexutil.Uint64(before), false)
			return h, nil
		}
		return r, nil
	})
	if s := judge(t, x, l); s != (store.State{}) {
		t.Fatalf("a run after the final block: %+v", s)
	}
	w.set(nil)

	y := w.worker(nil)
	anchor := common.HexToAddress(w.list[0].On(base)[0].Anchor)
	if err := y.Store.AddLogs(ctx, base, []common.Address{anchor}, lights.Cursor{}, lights.Cursor{Number: 5, Hash: common.Hash{1}}, nil); err != nil {
		t.Fatal(err)
	}
	wantHold(t, judge(t, y, l), "chain_reset")
}

// A leg whose header step nobody can prove yet: that it ran is told at once, and the missing proof is one alarm, however many passes look for it.
func TestRunIsToldAtOnce(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, false)
	tx, via := w.s.Find(simchain.HeaderCfdc), common.Address{0xaa}
	w.s.Code(via, simchain.Hider)
	w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
	w.s.Skip()
	w.s.Until(simchain.RunCfdc, true)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	heard := alarms(x)
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			return json.RawMessage(`{"to":"0x0000000000000000000000000000000000000001","input":"0x"}`), nil
		}
		return r, nil
	})
	add(t, x, l)
	if look(t, x, l); phases(t, x.Store, l.Key) != "" {
		t.Fatal("told before its block is final")
	}
	w.s.Finish()
	for range 5 {
		wantHold(t, look(t, x, l), "step_hop_missing")
	}
	if got := phases(t, x.Store, l.Key); got != "seen held:step_hop_missing" {
		t.Fatal(got)
	}
	if len(*heard) != 1 || !strings.Contains((*heard)[0], "hop_to_be_proved") {
		t.Fatal(*heard)
	}
	w.set(nil)
	if look(t, x, l); phases(t, x.Store, l.Key) != "seen held:step_hop_missing observed evidence_built" {
		t.Fatal(phases(t, x.Store, l.Key))
	}

	// One node once called a hop good that is not. It is asked again before the hop is used, and a better one is found.
	y := w.worker(nil)
	judge(t, y, l)
	r := w.list[0].On(base)[0]
	raw := fileOf(t, y, judge(t, y, l))
	var f struct{ Additions []json.RawMessage }
	_ = json.Unmarshal(raw, &f)
	var h struct {
		From, To string
		Steps    []rules.Step
	}
	if err := json.Unmarshal(f.Additions[0], &h); err != nil || len(h.Steps) != 1 {
		t.Fatal(err)
	}
	from, _ := strconv.ParseUint(h.From, 10, 64)
	to, _ := strconv.ParseUint(h.To, 10, 64)
	bad := bytes.Replace(f.Additions[0], []byte(h.Steps[0].ProofB[len(h.Steps[0].ProofB)-8:]), []byte("00000000"), 1)
	z := w.worker(nil)
	if err := z.Store.PutHop(ctx, base, r.LightClient, from, to, bad); err != nil {
		t.Fatal(err)
	}
	wantHold(t, judge(t, z, l), "step_hop_missing")
	if !bytes.Equal(fileOf(t, z, judge(t, z, l)), raw) {
		t.Fatal("another file")
	}
}

// Nodes of one chain hang. The legs of another one have their answer meanwhile, and a leg that takes all the time of a round comes last in the next.
func TestHangingNodes(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	end := make(chan struct{})
	defer close(end)
	hang := func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
		<-end
		return nil, errors.New("late")
	}
	a, b := w.s.Provider(3), w.s.Provider(4)
	a.Set(hang)
	b.Set(hang)
	c, err := chain.Dial(ctx, 421614, &chain.Pin{Hash: common.Hash{1}}, []chain.Provider{{Operator: "a", URL: a.URL}, {Operator: "b", URL: b.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x.Chains[421614] = &Chain{Chain: c, From: 1}
	on := func(id int64, n byte) store.Leg {
		return legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.ChainID, g.Kernel = big.NewInt(id), [20]byte{n, 1} })
	}
	for i := range 3 {
		add(t, x, on(421614, byte(i)))
	}
	nowhere := on(11155111, 1)
	add(t, x, nowhere)
	add(t, x, l)
	run, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	done := make(chan error)
	go func() { done <- x.Run(run, time.Millisecond) }()
	for run.Err() == nil {
		s, _ := x.Store.State(ctx, l.Key)
		n, _ := x.Store.State(ctx, nowhere.Key)
		if s.Phase == store.Built && n.Hold == "chain_not_served" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if run.Err() != nil {
		t.Error("a chain that hangs holds up the others")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	y := w.worker(nil)
	slow, second, third := on(base, 7), on(base, 8), on(base, 9)
	for _, l := range []store.Leg{slow, second, third} {
		add(t, y, l)
	}
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getCode" && bytes.Contains(p[0], []byte(slow.Kernel)) {
			<-end
		}
		return r, nil
	})
	for range 2 {
		if err := y.round(ctx, y.Chains[base], 6*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range []store.Leg{second, third} {
		if s, _ := y.Store.State(ctx, l.Key); s.Hold != "kernel_not_deployed" {
			t.Errorf("%+v", s)
		}
	}
}

// The state is taken when the deciding block is there and not yet final. So a leg that did not run has its answer when that block is final, also
// from nodes that forget, and not one finality later.
func TestOneFinalityIsEnough(t *testing.T) {
	t.Parallel()
	for name, i := range map[string]int{"the window passes": cfdc, "the epoch moves": old80b4} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			l := w.leg(i, map[int]uint64{cfdc: cfdcTime, old80b4: old80b4Time}[i])
			w.set(w.pruned())
			var D uint64
			if i == cfdc {
				w.without()
				w.s.Mine(cfdcEnd-2, 0) // the proof has to be final already
				w.s.Mine(cfdcEnd-1, 0)
				D = w.s.Mine(cfdcEnd+1, 0)
			} else {
				D = w.s.Until(simchain.ControlFirst, true)
			}
			x := w.worker(nil)
			if s := judge(t, x, l); s != (store.State{}) {
				t.Fatalf("%+v", s)
			}
			if st := x.Chains[base].taken[l.Key]; st.Header == nil || st.Header.Number.Uint64() != D {
				t.Fatal("no state was taken")
			}
			w.s.Finish()
			if s := judge(t, x, l); s.Phase != store.Built || s.Block != D {
				t.Fatalf("%+v", s)
			}
			if len(x.Chains[base].taken) != 0 {
				t.Fatal("the state stays in memory when the leg is finished")
			}
		})
	}
}

// After an outage the requests for logs grow again, and a leg that waits for good writes one line and not one in each pass.
func TestQuietAndQuick(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	x.Chains[base].step = 2
	l := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.Kernel = [20]byte{1} })
	add(t, x, l)
	lines := 0
	x.Log = func(string, ...any) { lines++ }
	for range 6 {
		w.s.Finish()
		wantHold(t, look(t, x, l), "kernel_not_deployed")
	}
	if lines != 1 {
		t.Errorf("%d lines for one leg that waits", lines)
	}
	if x.Chains[base].step < 8 {
		t.Errorf("still %d blocks a request", x.Chains[base].step)
	}
}

// A window that ends where JSON cannot count any more.
func TestWindowBeyondNumbers(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	l := legOf(t, w.s.Intents[cfdc], cfdcTime, func(g *derivation.Leg) { g.NotAfter = 1 << 53; g.NotBefore = g.NotAfter - 100 })
	wantHold(t, judge(t, x, l), "window_too_far")
	if got := phases(t, x.Store, l.Key); got != "" {
		t.Fatal(got)
	}
}

// What nodes write into an error may hold anything; PostgreSQL takes no zero byte and no broken text.
func TestDetailIsText(t *testing.T) {
	t.Parallel()
	if h := held("x", "a\x00b\xff%s", strings.Repeat("\u00e9", 900)); strings.ContainsRune(h.detail, 0) || !utf8.ValidString(h.detail) || len(h.detail) > 1000 ||
		!strings.HasPrefix(h.detail, "ab") {
		t.Fatalf("%q", h.detail)
	}
}
