package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// down is a node that answers a method with an error, or every one when method is empty.
func down(method string) simchain.Edit {
	return func(m string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if method == "" || m == method {
			return nil, errors.New("the service is busy")
		}
		return result, nil
	}
}

// pruned gives state for the newest block only, as free nodes do after some minutes.
func (w *world) pruned() simchain.Edit {
	return func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			var n hexutil.Uint64
			if err := json.Unmarshal(params[2], &n); err != nil || uint64(n) != w.s.Head() {
				return nil, errors.New("missing trie node")
			}
		}
		return result, nil
	}
}

func (w *world) set(e ...simchain.Edit) {
	for i, n := range w.nodes {
		n.Set(e[i%len(e)])
	}
}

// The run is undone before its block is final, and then the window passes. Nothing that was seen before may stay, a state proof of a block that is
// gone above all.
func TestReorganisation(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	var id json.RawMessage
	w.s.Do(&id, "evm_snapshot")
	w.s.Send(cfdcEnd-100, w.s.Find(simchain.RunCfdc))
	if s := judge(t, x, l); s.Phase != store.Open {
		t.Fatalf("a run in a block that is not final: %+v", s)
	}
	w.s.Do(nil, "evm_revert", id)
	w.s.Mine(cfdcEnd-50, 0)
	D := w.s.Mine(cfdcEnd+10, 0)
	w.s.Finish()

	w.set(w.pruned())
	w.s.Do(&id, "evm_snapshot")
	w.s.Mine(w.s.Time()+5, 0)
	wantHold(t, judge(t, x, l), "state_pending") // the proof is of the newest block
	later(x, -7*time.Hour)
	wantHold(t, judge(t, x, l), "state_pending") // and that block is not final the second time either
	gone := x.Chains[base].taken[l.Key].Header
	w.s.Do(nil, "evm_revert", id)
	w.s.Mine(w.s.Time()+7, 0)
	w.s.Finish()
	wantHold(t, judge(t, x, l), "state_pending")
	if now := x.Chains[base].taken[l.Key].Header; now.Hash() == gone.Hash() {
		t.Fatal("the proof of a block that is gone was kept")
	}
	w.s.Finish()
	s := judge(t, x, l)
	built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, D)
	if h := headerOf(t, stateOf(t, x, s).Block); h.Hash() != w.s.BlockHash(h.Number.Uint64()) {
		t.Fatalf("the state is of a block %d that is gone", h.Number)
	}
}

// Two workers that begin on different days write the same core to the byte, and each its own state addition.
func TestTwoWorkers(t *testing.T) {
	t.Parallel()
	for name, i := range map[string]int{"did not run": cfdc, "epoch moved": old80b4} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			at := uint64(cfdcTime)
			if i == old80b4 {
				at = old80b4Time
				w.s.Until(simchain.ControlFirst, true)
			} else {
				w.without()
				w.s.Mine(cfdcEnd+1, 0)
			}
			w.s.Finish()
			l := w.leg(i, at)
			early, late := w.worker(nil), w.worker(nil)
			a := judge(t, early, l)
			if i == old80b4 {
				w.s.Until(simchain.Run27a6, true) // more CONTROLs, runs, proofs and headers
			} else {
				w.s.Mine(cfdcEnd+90_000, 0)
			}
			w.s.Finish()
			b := judge(t, late, l)
			built(t, early, a, rules.NotExecuted, b.Reason, b.Authorization, b.Block)
			built(t, late, b, rules.NotExecuted, a.Reason, a.Authorization, a.Block)
			whole := b
			if b.File = a.File; a != b { // the files differ in the state
				t.Fatalf("%+v\n%+v", a, b)
			}
			if headerOf(t, stateOf(t, early, a).Block).Number.Cmp(headerOf(t, stateOf(t, late, whole).Block).Number) >= 0 {
				t.Fatal("the two did not take their states at different blocks")
			}
		})
	}
}

// stopping is a store that ends the worker at its nth write, before the write or after it.
type stopping struct {
	store.Store
	left  int
	after bool
	stop  context.CancelFunc
}

func (s *stopping) write(do func() error) error {
	s.left--
	if s.left == 0 {
		if s.after {
			_ = do()
		}
		s.stop()
		return context.Canceled
	}
	if s.left < 0 {
		return context.Canceled
	}
	return do()
}

func (s *stopping) SetState(c context.Context, k store.Key, v store.State, p ...[]byte) error {
	return s.write(func() error { return s.Store.SetState(c, k, v, p...) })
}
func (s *stopping) PutFile(c context.Context, h string, raw []byte) error {
	return s.write(func() error { return s.Store.PutFile(c, h, raw) })
}
func (s *stopping) PutHop(c context.Context, id uint64, l string, a, b uint64, raw []byte) error {
	return s.write(func() error { return s.Store.PutHop(c, id, l, a, b, raw) })
}

// wrapped is the history with the header of cfdc0555 brought by another contract, and without the run.
func wrapped(t *testing.T) *world {
	w := start(t)
	w.s.Until(simchain.HeaderCfdc, false)
	tx, via := w.s.Find(simchain.HeaderCfdc), common.Address{0xaa}
	w.s.Code(via, simchain.Hider)
	w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
	w.s.Skip()
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	return w
}

// A worker that is stopped at any write, and one that goes on with its store, end with the same files. This leg needs every kind of file.
func TestStopAnywhere(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	l := w.leg(cfdc, cfdcTime)
	whole := w.worker(nil)
	want := judge(t, whole, l)
	c := built(t, whole, want, rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, w.s.Head()-2)
	if c.Authorization.Steps == nil {
		t.Fatal("no steps")
	}
	file := fileOf(t, whole, want)
	for _, kind := range []string{"control", "hop", "records", "state"} {
		if !bytes.Contains(file, []byte(`"kind":"`+kind+`"`)) {
			t.Fatalf("the leg has no %s file: the test shows too little", kind)
		}
	}
	first := w.worker(nil)
	for _, after := range []bool{false, true} {
		for n := 1; ; n++ {
			kept := store.NewMemory()
			c, stop := context.WithCancel(ctx)
			s := &stopping{Store: kept, left: n, after: after, stop: stop}
			first.Store, first.Chains[base].taken = s, nil
			if err := kept.AddLeg(ctx, l); err != nil {
				t.Fatal(err)
			}
			err := first.Pass(c)
			stop()
			if s.left > 0 {
				if n < 6 {
					t.Fatalf("only %d writes", n)
				}
				break
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("stopped at write %d: %v", n, err)
			}
			first.Store, first.Chains[base].taken = kept, nil
			if err := first.Pass(ctx); err != nil {
				t.Fatal(err)
			}
			got, err := kept.State(ctx, l.Key)
			if err != nil || got != want {
				t.Fatalf("stopped at write %d: %+v, %v", n, got, err)
			}
			if again, err := kept.File(ctx, got.File); err != nil || !bytes.Equal(again, file) {
				t.Fatalf("stopped at write %d: another file, %v", n, err)
			}
		}
	}
}

// Run goes through the store on its own and stops when told to.
func TestRun(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x := w.worker(nil)
	l := w.leg(cfdc, cfdcTime)
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	c, stop := context.WithCancel(ctx)
	var done time.Time
	x.Now = time.Now
	x.Log = func(format string, args ...any) {
		if s, _ := x.Store.State(ctx, l.Key); s.Phase == store.Built && done.IsZero() {
			done = time.Now()
			stop()
		}
	}
	if err := x.Run(c, 1); err != nil {
		t.Fatal(err)
	}
	for _, c := range x.rounds() { // each chain, and the legs of none, has said that it lives; the one that was at work, when its round was over
		if at, ok := x.beats.Load(c); !ok || c == x.Chains[l.ChainID] && at.(time.Time).Before(done) {
			t.Errorf("the round of %v left no time: %v", c, at)
		}
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
}

// secondProof makes the anchor of cfdc0555 write a second IntentProven for it, as it does for another statement of the same transaction. The history
// has none, so for one block the anchor's code is one that writes the log in its input.
func (w *world) secondProof() {
	anchor := *w.s.Find(simchain.ProveCfdc).To
	var code hexutil.Bytes
	w.s.Do(&code, "eth_getCode", anchor, "latest")
	w.s.Code(anchor, common.FromHex("606036036060600037604035602035600035606036036000a300"))
	w.s.Calls(w.s.Time()+1, simchain.Call{To: anchor, Data: slices.Concat(intentProven[:], common.FromHex(w.leg(cfdc, 0).TxHash), make([]byte, 96))})
	w.s.Code(anchor, code)
}

// Both operators tell the same lie. It may take time, and never becomes an answer.
func TestLies(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.ProveCfdc, true)
	proof := w.s.Find(simchain.ProveCfdc)
	w.secondProof()
	control := w.s.Until(simchain.ControlCff7, true)
	w.s.Until(simchain.Run27a6, true)
	w.s.Finish()
	l, gone := w.leg(cfdc, cfdcTime), w.leg(old80b4, old80b4Time)
	// swap changes the logs of one event: its topics and data are text here.
	swap := func(topic common.Hash, from, to string) simchain.Edit {
		return func(m string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" {
				return result, nil
			}
			var logs []json.RawMessage
			_ = json.Unmarshal(result, &logs)
			for i := range logs {
				if bytes.Contains(logs[i], []byte(topic.Hex())) {
					logs[i] = bytes.ReplaceAll(logs[i], []byte(from), []byte(to))
				}
			}
			return json.Marshal(logs)
		}
	}
	other := w.leg(run27, run27Time)
	drop := func(a common.Address, topic common.Hash) simchain.Edit {
		all := simchain.Dropping(func(b common.Address, topics []common.Hash) bool {
			return a == b && (topic == common.Hash{} || topics[0] == topic)
		})
		return func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" { // receipts without it have another root, so they are no answer at all
				return result, nil
			}
			return all(m, params, result)
		}
	}
	without := func(tx common.Hash) simchain.Edit {
		return func(m string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" {
				return result, nil
			}
			var logs []json.RawMessage
			_ = json.Unmarshal(result, &logs)
			return json.Marshal(slices.DeleteFunc(logs, func(l json.RawMessage) bool { return bytes.Contains(l, []byte(tx.Hex())) }))
		}
	}
	block := func(n uint64) string { return w.s.BlockHash(n).Hex() }
	// A leg of the epoch that this CONTROL ended. Without it the window would seem to have passed.
	const at = 1796886605
	left := legOf(t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), at-60, at+60, [32]byte{1}
	})
	anchor := common.HexToAddress(w.list[0].On(base)[0].Anchor)
	client := common.HexToAddress(w.list[0].On(base)[0].LightClient)
	honest := w.worker(nil)
	want, wantGone, wantLeft := judge(t, honest, l), judge(t, honest, gone), judge(t, honest, left)
	if wantLeft.Reason != rules.EpochMoved {
		t.Fatalf("%+v", wantLeft)
	}
	leaf27 := judge(t, honest, other).Leaf
	both := func(lies ...simchain.Edit) simchain.Edit {
		return func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
			for _, e := range lies {
				result, _ = e(m, params, result)
			}
			return result, nil
		}
	}
	for name, c := range map[string]struct {
		lie    simchain.Edit
		leg    store.Leg
		hold   string
		detail string
	}{
		"the receipt of another leg's run":       {both(swap(executed, l.TxHash, gone.TxHash), swap(executed, other.TxHash, l.TxHash)), l, "log_gap", ""},
		"the same, with the right leaf":          {both(swap(executed, l.TxHash, gone.TxHash), swap(executed, other.TxHash, l.TxHash), swap(executed, leaf27, want.Leaf)), l, "log_gap", ""},
		"another leaf":                           {swap(executed, want.Leaf, other.TxHash), l, "log_gap", ""},
		"the kernel does not exist":              {drop(w.s.Kernel, common.Hash{}), l, "log_gap", ""},
		"its creation is missing":                {drop(w.s.Kernel, kernelCreated), l, "log_gap", ""},
		"another kernel":                         {swap(kernelCreated, "6b65726e656c", "6b65726e656d"), l, "log_gap", ""},
		"no proof on the anchor":                 {drop(anchor, intentProven), l, "log_gap", ""},
		"no header in the light client":          {drop(client, common.Hash{}), l, "log_gap", ""},
		"a CONTROL is missing":                   {drop(w.s.Kernel, controlApplied), gone, "log_gap", ""},
		"a CONTROL leaves the verifiers it adds": {drop(w.s.Kernel, verifierAdded), gone, "log_gap", "have other changes of the verifiers"},
		"a run in another block":                 {swap(executed, block(w.blockOf(simchain.RunCfdc)), block(1)), l, "providers_disagree", ""},
		"a CONTROL in another block":             {swap(controlApplied, block(control), block(1)), left, "providers_disagree", ""},
		"only the second proof":                  {without(proof.Hash), l, "log_gap", "is not the first on its anchor"},
		"all logs of a CONTROL":                  {without(w.s.Find(simchain.ControlCff7).Hash), left, "log_gap", ""},
		"a CONTROL with another epoch":           {swap(controlApplied, "96d6bcec", "96d6bced"), gone, "log_gap", ""},
	} {
		t.Run(name, func(t *testing.T) {
			x := w.worker(nil)
			w.set(c.lie)
			for range 2 {
				s := judge(t, x, c.leg)
				if wantHold(t, s, c.hold); !strings.Contains(s.Detail, c.detail) {
					t.Fatal(s.Detail)
				}
			}
			w.set(nil)
			s, answer := judge(t, x, c.leg), want
			if c.leg.TxHash == gone.TxHash {
				answer = wantGone
			} else if c.leg.TxHash == left.TxHash {
				answer = wantLeft
			}
			if s != answer {
				t.Fatalf("after the lie\n%+v\nwant\n%+v", s, answer)
			}
		})
	}
	built(t, honest, want, rules.Executed, "", rules.ProvenOnChain, w.blockOf(simchain.RunCfdc))

	// The kernel is in an epoch that no log tells of, and has the verifiers it had.
	w.s.Do(nil, "anvil_setStorageAt", w.s.Kernel, slot(1), common.Hash{1})
	w.s.Finish()
	w.s.Finish()
	if s := judge(t, w.worker(nil), left); s.Hold != "log_gap" || !strings.Contains(s.Detail, "epoch_history") {
		t.Fatalf("%+v", s)
	}
}

// Outages: one node down, behind, pruned or slow to prove. The answer is late or the same.
func TestOutages(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	D := w.s.Mine(cfdcEnd+1, 0)
	w.secondProof()
	for range 4 {
		w.s.Finish()
	}
	l := w.leg(cfdc, cfdcTime)
	honest := w.worker(nil)
	want := judge(t, honest, l)
	built(t, honest, want, rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, D)
	if x := stateOf(t, honest, want); len(x.Later.Proofs) != 0 { // a fact that decides nothing is no part of the file
		t.Fatalf("%+v", x.Later)
	}
	behind := func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(params[0]) == `"finalized"` {
			var h json.RawMessage
			w.s.Do(&h, "eth_getBlockByNumber", hexutil.Uint64(D-1), false)
			return h, nil
		}
		return result, nil
	}
	for name, c := range map[string]struct {
		a, b simchain.Edit
		hold string // "" is the same answer, "error" no answer and nothing written
	}{
		"one node down":              {nil, down(""), "error"},
		"both down":                  {down(""), down(""), "error"},
		"one has no logs":            {nil, down("eth_getLogs"), "error"},
		"one is behind":              {nil, behind, "open"},
		"one has pruned all state":   {down("eth_getProof"), nil, ""},
		"both have pruned all state": {down("eth_getProof"), down("eth_getProof"), "state_pending"},
		"one has no bodies":          {down("eth_getBlockByHash"), nil, ""},
		"one has no receipts":        {nil, down("eth_getBlockReceipts"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			x := w.worker(nil)
			w.set(c.a, c.b)
			if err := x.Store.AddLeg(ctx, l); err != nil {
				t.Fatal(err)
			}
			s, err := x.Judge(ctx, l)
			kept, _ := x.Store.State(ctx, l.Key)
			switch {
			case c.hold == "error":
				if err == nil || kept != (store.State{}) {
					t.Fatalf("%v, %+v", err, kept)
				}
			case err != nil:
				t.Fatal(err)
			case c.hold == "open":
				if s != (store.State{}) {
					t.Fatalf("%+v", s)
				}
			case c.hold != "":
				wantHold(t, s, c.hold)
			case s != want:
				t.Fatalf("%+v", s)
			}
			w.set(nil)
			if s := judge(t, x, l); s != want {
				t.Fatalf("after the outage %+v", s)
			}
		})
	}
}

// The reasons and authorisations that the history itself does not have, with legs made for them.
func TestMadeLegs(t *testing.T) {
	t.Parallel()
	w := start(t)
	control := w.s.Until(simchain.ControlCff7, true)
	w.s.Until(simchain.LastLightDown, true)
	const at, end = 1796886605, 1796895200
	D := w.s.Mine(end+1, 0)
	w.s.Until(simchain.Run27a6, true)
	w.s.Finish()
	now := w.epochOf(run27)
	x := w.worker(nil)
	leg := func(i int, at uint64, edit func(*derivation.Leg)) store.Leg {
		return legOf(t, w.s.Intents[i], at, edit)
	}
	tx := func(i int) (h [32]byte) { copy(h[:], common.FromHex(w.leg(i, 0).TxHash)); return }
	window := func(after [32]byte) func(*derivation.Leg) {
		return func(g *derivation.Leg) { g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = now, at-60, end, after }
	}
	none := built(t, x, judge(t, x, leg(cfdc, at, window([32]byte{}))), rules.NotExecuted, rules.WindowPassed, rules.NotProvenOnChain, D)
	if none.Outcome.AfterRun != nil {
		t.Fatal("a run that nobody asked for")
	}
	built(t, x, judge(t, x, leg(cfdc, at, window([32]byte{1}))), rules.NotExecuted, rules.AfterTxUnused, rules.NotProvenOnChain, D)
	if c := built(t, x, judge(t, x, leg(cfdc, at, window(tx(cfdc)))), rules.NotExecuted, rules.WindowPassed, rules.NotProvenOnChain, D); c.Outcome.AfterRun == nil {
		t.Fatal("the run of afterTx is not shown")
	}
	// the run of afterTx comes after D: the reason stays what it was at D
	built(t, x, judge(t, x, leg(cfdc, at, window(tx(run27)))), rules.NotExecuted, rules.AfterTxUnused, rules.NotProvenOnChain, D)
	// an epoch that was over when the leg was written
	old := leg(cfdc, at, func(g *derivation.Leg) { window(tx(run27))(g); g.Epoch = w.epochOf(old80b4) })
	moved := judge(t, x, old)
	built(t, x, moved, rules.NotExecuted, rules.EpochMoved, rules.VerifierNotInRelease, control+1)
	// What decides nothing is not in the file, or it would be refused: here the run of afterTx after D, and anchors of verifiers that the epoch did
	// not have.
	st := stateOf(t, x, moved)
	k := map[common.Address][]common.Hash{w.s.Kernel: {usedSlot(1, old.TxHash)}}
	for i := uint64(1); i <= 9; i++ {
		k[w.s.Kernel] = append(k[w.s.Kernel], slot(i))
	}
	only, err := x.Chains[base].StateAt(ctx, headerOf(t, st.Block), k)
	if err != nil {
		t.Fatal(err)
	}
	if _, nodes, err := only.Read(k); err != nil || len(nodes) != len(st.Nodes) || st.Later.AfterRun != nil || len(st.Later.Proofs) != 0 {
		t.Fatalf("%d nodes, the kernel needs %d, %+v, %v", len(st.Nodes), len(nodes), st.Later, err)
	}
	// a CONTROL that did not run
	built(t, x, judge(t, x, leg(cff7, at, window([32]byte{}))), rules.NotExecuted, rules.WindowPassed, rules.NotProvenOnChain, D)

	wantHold(t, judge(t, x, leg(cfdc, at, func(g *derivation.Leg) { g.Epoch, g.NotBefore, g.NotAfter = now, at+2*86400, at+8*86400 })), "window_too_far")
	if s := judge(t, x, leg(cfdc, at, func(g *derivation.Leg) { g.Epoch, g.NotAfter = now, at+5*86400 })); s != (store.State{}) {
		t.Fatalf("%+v", s)
	}
	wantHold(t, judge(t, x, leg(cfdc, at, func(g *derivation.Leg) { g.Kernel = [20]byte{1}; g.Epoch = now })), "kernel_not_deployed")
	// a kernel whose address no build of the releases gives
	list := bytes.ReplaceAll(simchain.Releases, []byte(x.Releases[0].Kernels[0].Deployer), []byte("0x0000000000000000000000000000000000000001"))
	unknown := w.worker(nil)
	if unknown.Releases, err = release.Parse(list); err != nil {
		t.Fatal(err)
	}
	wantHold(t, judge(t, unknown, w.leg(cfdc, cfdcTime)), "kernel_code_unknown")
	wantHold(t, judge(t, x, leg(cfdc, at, func(g *derivation.Leg) { g.Kind = 2; g.Epoch = now })), "not_the_kernels_account")
}

// epochOf is the epoch that an intent of the history names.
func (w *world) epochOf(i int) [32]byte {
	in, err := accumulate.Open(w.s.Intents[i])
	if err != nil {
		w.t.Fatal(err)
	}
	return in.Legs[0].Epoch
}

// A wrapped step whose proofs nobody can find holds the leg and says which file is missing; the file ends the wait.
func TestHopMissing(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.set(down("debug_traceTransaction"))
	wantHold(t, judge(t, x, l), "step_hop_missing")
	w.set(nil)
	built(t, x, judge(t, x, l), rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, w.s.Head()-2)
}

func headerOf(t *testing.T, raw string) *types.Header {
	t.Helper()
	h := new(types.Header)
	if err := rlp.DecodeBytes(common.FromHex(raw), h); err != nil {
		t.Fatal(err)
	}
	return h
}

// flaky ends the worker at random writes, before or after them, and fails others. After each end it begins with an empty memory.
type flaky struct {
	store.Store
	r    *rand.Rand
	stop func()
	dead bool
	lock *sync.Mutex
}

func (s *flaky) write(do func() error) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.dead {
		return context.Canceled
	}
	switch s.r.IntN(7) {
	case 0, 1:
		if s.r.IntN(2) == 0 {
			_ = do()
		}
		s.dead = true
		s.stop()
		return context.Canceled
	case 2:
		return errors.New("the database is away")
	}
	return do()
}

func (s *flaky) SetState(c context.Context, k store.Key, v store.State, p ...[]byte) error {
	return s.write(func() error { return s.Store.SetState(c, k, v, p...) })
}
func (s *flaky) PutFile(c context.Context, h string, raw []byte) error {
	return s.write(func() error { return s.Store.PutFile(c, h, raw) })
}
func (s *flaky) PutHop(c context.Context, id uint64, l string, a, b uint64, raw []byte) error {
	return s.write(func() error { return s.Store.PutHop(c, id, l, a, b, raw) })
}
func (s *flaky) AddLogs(c context.Context, id uint64, a []common.Address, from, to lights.Cursor, l []types.Log) error {
	return s.write(func() error { return s.Store.AddLogs(c, id, a, from, to, l) })
}

// Two legs, with ends and database errors at random places: the same files, and the gateway hears everything once.
func TestRandomEnds(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	legs := []store.Leg{w.leg(cfdc, cfdcTime), w.leg(old80b4, old80b4Time)}
	plain := w.worker(nil)
	want := []store.State{judge(t, plain, legs[0]), judge(t, plain, legs[1])}
	x := w.worker(nil)
	x.Log = func(string, ...any) {}
	for seed := range uint64(8) {
		r, kept := rand.New(rand.NewPCG(seed, 5)), store.NewMemory()
		_, _ = kept.AddLeg(ctx, legs[0]), kept.AddLeg(ctx, legs[1])
		for n := 0; ; n++ {
			c, stop := context.WithCancel(ctx)
			x.Store, x.Chains[base].taken = &flaky{Store: kept, r: r, stop: stop, lock: new(sync.Mutex)}, nil
			_, _ = x.Pass(c), x.Pass(c)
			stop()
			if left, _ := kept.Legs(ctx); len(left) == 0 {
				break
			}
			if n > 400 {
				t.Fatal("it never ends")
			}
		}
		for i, l := range legs {
			s, _ := kept.State(ctx, l.Key)
			heard := phases(t, kept, l.Key)
			if s != want[i] || !strings.HasSuffix(heard, "observed evidence_built") || strings.Count(heard, "observed") != 1 {
				t.Errorf("seed %d: %+v %s", seed, s, heard)
			}
			if f, err := kept.File(ctx, s.File); err != nil || !bytes.Equal(f, fileOf(t, plain, want[i])) {
				t.Errorf("seed %d: another file, %v", seed, err)
			}
		}
	}
}

// Two legs in one transaction, the first for a kernel that is not there.
func TestTwoLegs(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	raw := w.s.Intents[cfdc]
	in, err := accumulate.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := in.Legs[0]
	g.Kernel = [20]byte{7}
	one, two := derivation.EncodeIndex(in.Legs), derivation.EncodeIndex([]derivation.Leg{g, in.Legs[0]})
	if in, err := accumulate.Open(withIndex(raw, one, two, false)); err != nil || in.Payloads != 1 || len(in.Legs) != 2 {
		t.Fatal("two legs and the payload of one: ", in.Payloads, err)
	}
	both := withIndex(raw, one, two, true)
	if in, err = accumulate.Open(both); err != nil || len(in.Legs) != 2 {
		t.Fatal(err)
	}
	x := w.worker(nil)
	record := recordOf(both, in.TxHash, cfdcTime)
	leg := func(of, index int) store.Leg {
		return store.Leg{Key: Key(in.Legs[of], in.TxHash), Index: index, Operators: 2, Record: record}
	}
	wantHold(t, judge(t, x, leg(0, 0)), "kernel_not_deployed")
	l := leg(1, 1)
	if c := built(t, x, judge(t, x, l), rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, w.s.Head()-2); c.Leg.LegIndex != 1 {
		t.Fatalf("%+v", c.Leg)
	}
	all, _ := x.Store.Pushes(ctx, l.Key)
	if !strings.Contains(string(all[0].Body), `"legIndex":1,"legCount":2,`) || !strings.Contains(string(all[0].Body), l.Kernel) {
		t.Fatalf("%s", all[0].Body)
	}
	if _, err := x.Judge(ctx, leg(1, 0)); err == nil {
		t.Error("the index of the other leg")
	}
}

// withIndex puts another leg index into a transaction, and the last payload once more when twice is set. The form: 1 header 2 body; body = type 2 entry …; entry = type (2 item)*.
func withIndex(raw, old, now []byte, twice bool) []byte {
	take := func(b []byte) (value, rest []byte) { // a field number, a length, and so many bytes
		n, k := binary.Uvarint(b[1:])
		end := 1 + k + int(n)
		return b[1+k : end], b[end:]
	}
	put := func(to []byte, value []byte) []byte {
		return append(binary.AppendUvarint(append(to, 2), uint64(len(value))), value...)
	}
	_, rest := take(raw)
	body, _ := take(rest)
	entry, tail := take(body[2:])
	e := bytes.Clone(entry[:2])
	for q := entry[2:]; len(q) > 0; {
		var item []byte
		if item, q = take(q); bytes.Equal(item, old) {
			item = now
		}
		if e = put(e, item); twice && len(q) == 0 {
			e = put(e, item)
		}
	}
	return put(bytes.Clone(raw[:len(raw)-len(rest)]), append(put(bytes.Clone(body[:2]), e), tail...))
}
