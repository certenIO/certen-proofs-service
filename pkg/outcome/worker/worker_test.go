package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const base = 84532

var ctx = context.Background()

// The legs of the history that a test uses, with the times that Accumulate and the light client give them.
const (
	cfdc, cfdcTime, cfdcEnd = 8, 1796859032, 1797031806
	cff7, cff7Time, cff7End = 9, 1796867014, 1797385389
	run27, run27Time        = 0, 1797032887
	old80b4, old80b4Time    = 5, 1796780676
)

type world struct {
	t     *testing.T
	s     *simchain.Sim
	nodes []*simchain.Provider
	list  release.List
}

func start(t *testing.T) *world {
	t.Helper()
	s := simchain.Start(t, base)
	list, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	return &world{t, s, []*simchain.Provider{s.Provider(1), s.Provider(2)}, list}
}

// worker is a new one with a store of its own, or with the one given.
func (w *world) worker(s store.Store) *Worker {
	w.t.Helper()
	c, err := chain.Dial(ctx, base, &chain.Pin{Hash: w.s.BlockHash(0)}, []chain.Provider{{Operator: "a", URL: w.nodes[0].URL}, {Operator: "b", URL: w.nodes[1].URL}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(c.Close)
	if s == nil {
		s = store.NewMemory()
	}
	return &Worker{Chains: map[uint64]*Chain{base: {Chain: c, From: 1}}, Releases: w.list, Store: s, Log: w.t.Logf, Now: func() time.Time { return after }}
}

// after is when the tests begin: later than all that happens in the history. Time goes on only when a test says so.
var after = time.Unix(1797300000, 0)

func later(x *Worker, d time.Duration) {
	at := x.now().Add(d)
	x.Now = func() time.Time { return at }
}

// onAccumulate lets the worker read the intents of the history there.
func (w *world) onAccumulate(x *Worker) {
	x.Payload = func(_ context.Context, hash [32]byte) ([]byte, error) {
		for _, raw := range w.s.Intents {
			if in, err := accumulate.Open(raw); err == nil && in.TxHash == hash {
				return raw, nil
			}
		}
		return nil, errors.New("not found")
	}
}

// leg is the first leg of an intent, after edit has changed it.
func legOf(t *testing.T, raw []byte, at uint64, edit func(*derivation.Leg)) store.Leg {
	t.Helper()
	in, err := accumulate.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		old := derivation.EncodeIndex(in.Legs)
		edit(&in.Legs[0])
		raw = bytes.Replace(raw, old, derivation.EncodeIndex(in.Legs), 1)
		if in, err = accumulate.Open(raw); err != nil {
			t.Fatal(err)
		}
	}
	sibling := bytes.Repeat([]byte{0xbb}, 32)
	anchor := sha256.Sum256(append(append([]byte{}, in.TxHash[:]...), sibling...))
	return store.Leg{Key: Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: raw, Block: 1, Time: at,
		Receipt: accumulate.Receipt{Anchor: hx(anchor[:]), Entries: []accumulate.Entry{{Hash: hx(sibling), Right: true}}}}}
}

func (w *world) leg(i int, at uint64) store.Leg { return legOf(w.t, w.s.Intents[i], at, nil) }

// judge takes the leg in and looks at it once, so long after the last time that logs may be read anew.
func judge(t *testing.T, w *Worker, l store.Leg) store.State {
	t.Helper()
	if err := w.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	later(w, 7*time.Hour)
	s, err := w.Judge(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := w.Store.State(ctx, l.Key)
	if err != nil || kept != s {
		t.Fatalf("the store has %+v, %v; the worker said %+v", kept, err, s)
	}
	return s
}

// fileOf is the zkev-file/1 of a finished leg.
func fileOf(t *testing.T, w *Worker, s store.State) []byte {
	t.Helper()
	raw, err := w.Store.File(ctx, s.File)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// built requires finished evidence, and gives the core. With OUTCOME_DUMP set, the whole file goes there for another verifier to read.
func built(t *testing.T, w *Worker, s store.State, status, reason, authorization string, block uint64) evidence.Core {
	t.Helper()
	if s.Phase != store.Built || s.Status != status || s.Reason != reason || s.Authorization != authorization || s.Block != block {
		t.Fatalf("%+v\nwant %s %s %s in block %d", s, status, reason, authorization, block)
	}
	raw := fileOf(t, w, s)
	if dir := os.Getenv("OUTCOME_DUMP"); dir != "" {
		name := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%s.json", name, s.Evidence[2:10])), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var f struct{ Core evidence.Core }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Core
}

func wantHold(t *testing.T, s store.State, name string) {
	t.Helper()
	if s.Phase != store.Held || s.Hold != name {
		t.Fatalf("%+v\nwant it held as %s", s, name)
	}
}

// Every leg of the history that ran, and one that could not run any more.
func TestHistory(t *testing.T) {
	w := start(t)
	proof := w.s.Until(simchain.ProveCfdc, true)
	run := w.s.Until(simchain.RunCfdc, true)
	control := w.s.Until(simchain.ControlCff7, true)
	last := w.s.Until(simchain.Run27a6, true)
	w.s.Finish()
	x := w.worker(nil)

	c := built(t, x, judge(t, x, w.leg(cfdc, cfdcTime)), rules.Executed, "", rules.ProvenOnChain, run)
	if c.Authorization.Event == nil || c.Authorization.Steps == nil || c.Authorization.AccumulateReceipt != nil || *c.Authorization.Anchor != w.list[0].On(base)[0].Anchor {
		t.Fatalf("%+v", c.Authorization)
	}
	if h, err := x.Chains[base].Header(ctx, proof); err != nil {
		t.Fatal(err)
	} else if raw, _ := evidence.Header(h); raw != c.Authorization.Event.Header {
		t.Fatal("the proof is of another block")
	}
	s := judge(t, x, w.leg(cfdc, cfdcTime))
	if s.Tx != w.s.Find(simchain.RunCfdc).Hash.Hex() || s.Effect != "no_effect_declared" {
		t.Fatalf("%+v", s)
	}
	built(t, x, judge(t, x, w.leg(cff7, cff7Time)), rules.Executed, "", rules.ProvenOnChain, control)
	built(t, x, judge(t, x, w.leg(run27, run27Time)), rules.Executed, "", rules.ProvenOnChain, last)

	// The kernel left the epoch of this one at the first CONTROL after T. Its verifier of then is in no release.
	s = judge(t, x, w.leg(old80b4, old80b4Time))
	c = built(t, x, s, rules.NotExecuted, rules.EpochMoved, rules.VerifierNotInRelease, w.blockOf(simchain.ControlFirst))
	if len(c.Outcome.Epochs) == 0 || c.Authorization.AccumulateReceipt == nil || c.Outcome.Created == nil {
		t.Fatalf("%+v", c.Outcome)
	}

	// A leg time that is not the one of the header in the light client: the two sources of T do not agree.
	wrong := w.leg(cfdc, cfdcTime+1)
	if err := x.Store.SetState(ctx, wrong.Key, store.State{}); err != nil {
		t.Fatal(err)
	}
	if s, err := x.Judge(ctx, wrong); err != nil {
		t.Fatal(err)
	} else {
		wantHold(t, s, "providers_disagree")
	}
}

func (w *world) blockOf(prefix string) uint64 {
	var r struct{ BlockNumber hexutil.Uint64 }
	w.s.Do(&r, "eth_getTransactionReceipt", w.s.Find(prefix).Hash)
	return uint64(r.BlockNumber)
}

// without replays the history up to the proof of cfdc0555 and leaves its EXECUTE out; after it the test sends what it wants.
func (w *world) without() {
	w.s.Until(simchain.RunCfdc, false)
	w.s.Skip()
}

// The deadline is the last second in which the leg can run. A run in it or one second before counts; one second later nobody can send it, and the
// block that shows that decides.
func TestDeadline(t *testing.T) {
	for name, at := range map[string]uint64{"one second before": cfdcEnd - 1, "in the last second": cfdcEnd} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			w.without()
			w.s.Mine(cfdcEnd-2, 0)
			run := w.s.Send(at, w.s.Find(simchain.RunCfdc))
			w.s.Mine(cfdcEnd+1, 0)
			w.s.Finish()
			x := w.worker(nil)
			l := w.leg(cfdc, cfdcTime)

			// One operator hides the run: they disagree. Both do: the state knows better.
			hide := simchain.Dropping(func(a common.Address, topics []common.Hash) bool { return a == w.s.Kernel && topics[0] == executed })
			w.nodes[0].Set(hide)
			wantHold(t, judge(t, x, l), "providers_disagree")
			w.nodes[1].Set(hide)
			for range 2 {
				wantHold(t, judge(t, x, l), "log_gap")
			}
			w.nodes[0].Set(nil)
			wantHold(t, judge(t, x, l), "providers_disagree")
			w.nodes[1].Set(nil)
			s := judge(t, x, l)
			built(t, x, s, rules.Executed, "", rules.ProvenOnChain, run)
			// The lie left nothing behind: a worker that never met it has the same bytes.
			if fresh := judge(t, w.worker(nil), l); fresh != s {
				t.Fatalf("%+v\n%+v", s, fresh)
			}
		})
	}
	t.Run("never", func(t *testing.T) {
		w := start(t)
		w.without()
		w.s.Mine(cfdcEnd, 0)
		w.s.Finish()
		x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		if s := judge(t, x, l); s.Phase != store.Open || s.Status != "" { // final is the last second
			t.Fatalf("%+v", s)
		}
		first := w.s.Head() - 1 // at cfdcEnd+1
		w.s.Finish()
		w.s.Finish()
		w.s.Finish()
		s := judge(t, x, l)
		c := built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, first)
		if c.Outcome.Parent == nil || c.Authorization.Event == nil || len(c.Outcome.Epochs) == 0 {
			t.Fatalf("%+v", c.Outcome)
		}
	})
}
