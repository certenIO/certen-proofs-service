package accwrite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	again "github.com/certen/proofs-service/pkg/outcome/reconcile"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// told is a leg that the worker's own parts work on: the news of the worker, the gate, the writer and the reconciler, over a chain that can replace its blocks. What the
// gateway would hear of it is real, byte for byte.
type told struct {
	*world
	leg   store.Leg
	chain map[uint64]string            // what makes the block at a number another one
	rests map[string]uint64            // the later block that a file rests on, by the file
	hash  map[string]string            // and its hash when the file was made
	gives func() (store.State, []byte) // what a judgement gives now
	x     *Writer
	r     *again.Reconciler
}

func (w *told) at(n uint64) *types.Header {
	return &types.Header{Number: new(big.Int).SetUint64(n), Difficulty: new(big.Int), Extra: []byte(w.chain[n])}
}

// D decides the leg, and W is the later block whose state stands beside the core.
const D, W = 1001, 1050

func tell(t *testing.T, corrections bool) *told { return tellIn(t, corrections, nil) }

// tellIn is tell with this store in the place of one in memory.
func tellIn(t *testing.T, corrections bool, in store.Store) *told {
	w := &told{world: newWorld(t), chain: map[uint64]string{}, rests: map[string]uint64{}, hash: map[string]string{}}
	if w.fix = corrections; in != nil {
		w.store = in
	}
	w.leg = w.world.leg(store.NewMemory(), base, 1, "") // only for the leg and its outcome
	if err := w.store.AddLeg(ctx, w.leg); err != nil {
		t.Fatal(err)
	}
	w.x = w.start()
	trouble := &worker.Worker{Store: w.store, Log: w.log, Now: w.time}
	verifier := honest{w.world, w.leg}
	w.r = &again.Reconciler{Store: w.store, Serves: map[uint64]bool{base: true}, Log: w.log, Replaced: trouble.Replaced, Trouble: trouble.Trouble,
		Header: func(_ context.Context, _, n uint64) (*types.Header, error) { return w.at(n), nil },
		News: func(l store.Leg, was store.State, now store.Change, number int) ([][]byte, error) {
			return worker.Correction(l, was, now, number, "")
		},
		Again: func(_ context.Context, _ store.Leg, keep []byte) (store.State, []byte, error) {
			if keep != nil {
				var f struct{ Core json.RawMessage }
				if err := json.Unmarshal(keep, &f); err != nil {
					return store.State{}, nil, err
				}
				is, file := w.file(w.now[evidence.Hash(f.Core)], f.Core)
				return is, file, nil
			}
			is, file := w.gives()
			return is, file, nil
		},
		Rests: func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
			out, err := trouble.Rests(ctx, verifier, file, l, s)
			name := evidence.Hash(file)
			return append(out, worker.Rests{Number: strconv.FormatUint(w.rests[name], 10), Hash: w.hash[name], Role: "the state"}), err
		}}
	return w
}

// file puts the state of W, as the chain has it now, beside a core.
func (w *told) file(is store.State, core []byte) (store.State, []byte) {
	file := []byte(fmt.Sprintf(`{"additions":[{"block":"%s","core":"%s","kind":"state"}],"core":%s,"format":"zkev-file/1","segments":[]}`, w.at(W).Hash().Hex(), evidence.Hash(core), core))
	is.Phase, is.Final, is.Evidence, is.Size, is.File = store.Built, true, evidence.Hash(core), len(core), evidence.Hash(file)
	w.rests[is.File], w.hash[is.File] = W, w.at(W).Hash().Hex()
	return is, file
}

// ran and not are the two outcomes, by block D as the chain has it now.
func (w *told) ran() (store.State, []byte) {
	is := w.outcome[w.leg.Key]
	is.Block, is.BlockHash = D, w.at(D).Hash().Hex()
	is, file := w.file(is, []byte(fmt.Sprintf(`{"ran":"%s"}`, is.BlockHash)))
	w.now[is.Evidence] = is
	return is, file
}

func (w *told) not() (store.State, []byte) {
	is, _ := w.ran()
	is.Status, is.Reason, is.Authorization, is.Effect, is.Tx = "not_executed", "window_passed", "not_proven_on_chain", "not_executed", ""
	is, file := w.file(is, []byte(fmt.Sprintf(`{"not":"%s"}`, is.BlockHash)))
	w.now[is.Evidence] = is
	return is, file
}

// note writes a state down as the worker does, with its news.
func (w *told) note(is store.State, file []byte) {
	w.t.Helper()
	news, err := worker.News(ctx, w.store, w.leg, is)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := errors.Join(w.store.PutFile(ctx, evidence.Hash(file), file), w.store.SetState(ctx, w.leg.Key, is, news...)); err != nil {
		w.t.Fatal(err)
	}
	if is.Evidence == "" {
		return
	}
	if err := w.store.SetFinality(ctx, store.Finality{Core: is.Evidence, Level: 1, Blocks: []store.Block{ // as the finality keeper does
		{Hash: is.BlockHash, Number: strconv.FormatUint(is.Block, 10)}, {Hash: w.hash[is.File], Number: strconv.FormatUint(w.rests[is.File], 10)}}}); err != nil {
		w.t.Fatal(err)
	}
}

// seen is the state before the evidence is built.
func (w *told) seen(is store.State, _ []byte) {
	is.Phase, is.Evidence, is.File, is.Size = store.Observed, "", "", 0
	w.note(is, []byte("nothing"))
}

// look is a pass of a reconciler that has just started, with the judgements that are due.
func (w *told) look() {
	w.t.Helper()
	r := *w.r
	due, err := r.Pass(ctx)
	for _, l := range due {
		err = errors.Join(err, r.Judge(ctx, l))
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *told) rule(is store.State, _ []byte) {
	w.t.Helper()
	if err := w.r.Rule(ctx, w.leg, is.Evidence, "eva", "a node lied", func(ctx context.Context, core string) (store.State, []byte, error) {
		is, file := w.gives()
		is.Phase = store.Verified
		return is, file, nil
	}); err != nil {
		w.t.Fatal(err)
	}
}

// ruledBack: the leg has run, by block D, and is written. The same block gives also that it has not, and a person rules which one holds. Then D is replaced, by which another
// outcome holds, and D comes back: the chain gives last there.
func (w *told) ruledBack(holds, last func() (store.State, []byte)) {
	w.t.Helper()
	w.note(w.ran())
	w.passes(w.x, 4)
	w.chain[W], w.gives = "b", w.not
	w.look()
	w.rule(holds())
	w.look()
	w.passes(w.x, 4)
	w.block("b", w.ran)
	w.block("", last)
}

// block puts another block in the place of D, by which the leg is judged so, and lets everybody work on it.
func (w *told) block(branch string, gives func() (store.State, []byte)) {
	w.t.Helper()
	w.chain[D], w.gives = branch, gives
	w.look()
	w.look()
	w.passes(w.x, 4)
}

// A person's word stands for as long as the chain has the block of which he has said it, also when that block was gone meanwhile, and whichever of the two judgements the
// chain gives then. Everybody says the same: the store, the account, the gateway's last message and the lifecycle.
func TestARulingOutlivesItsBlock(t *testing.T) {
	first, second := func(w *told) (store.State, []byte) { return w.ran() }, func(w *told) (store.State, []byte) { return w.not() }
	for _, c := range []struct {
		name        string
		holds, last func(*told) (store.State, []byte)
		away        []string // the blocks in the place of D, before it comes back
	}{
		{"the second, and it is given again", second, second, []string{"b"}},
		{"the second, and the first is given", second, first, []string{"b"}},
		{"the first, and it is given again", first, first, []string{"b"}},
		{"the first, and the second is given", first, second, []string{"b"}},
		{"the second, after two replacements in a row", second, second, []string{"b", "c"}},
		{"the first, after two replacements in a row", first, second, []string{"b", "c"}},
		{"the second, and it goes and comes back twice", second, second, []string{"b", "", "b"}},
	} {
		for _, where := range []string{"memory", "postgres"} {
			t.Run(c.name+", "+where, func(t *testing.T) {
				var in store.Store
				var admin *sql.DB
				if where == "postgres" {
					var open func() *store.Postgres
					if open, admin = database(t); open == nil {
						t.Log("CERTEN_TEST_DB is not set: the lifecycle is read in CI")
						return
					}
					in = open()
				}
				w := tellIn(t, true, in)
				ran, _ := w.ran()
				not, _ := w.not()
				holds, _ := c.holds(w)
				w.note(w.ran())
				w.passes(w.x, 4)
				w.chain[W], w.gives = "b", w.not
				w.look()
				w.rule(c.holds(w))
				w.look()
				w.passes(w.x, 4)
				want := []string{ran.Evidence}
				if holds.Evidence == not.Evidence {
					want = append(want, ran.Evidence+">"+not.Evidence)
				}
				at := holds.Evidence
				for _, branch := range append(c.away, "") {
					is := holds
					gives := func() (store.State, []byte) { return c.last(w) }
					if branch != "" {
						gives = w.ran
						w.chain[D] = branch
						is, _ = w.ran()
					}
					w.block(branch, gives)
					want, at = append(want, at+">"+is.Evidence), is.Evidence
				}
				w.says(w.leg, append(want, "= "+holds.Evidence)...)
				lines, err := w.store.Corrections(ctx)
				if err != nil {
					t.Fatal(err)
				}
				now := store.Stand(w.state(w.leg), store.ByLeg(lines)[w.leg.Key])
				if now.Now.Evidence != holds.Evidence || !now.Stands || now.Old {
					t.Fatalf("the store: %+v", now)
				}
				all, _ := w.store.Pushes(ctx, w.leg.Key)
				if last := string(all[len(all)-1].Body); !strings.Contains(last, `"evidenceSha256":"`+holds.Evidence[2:]+`","entryTx"`) || !strings.Contains(last, fmt.Sprintf(`"correction":%d,`, len(now.Changes))) {
					t.Fatalf("the gateway: %s", last)
				}
				if in == nil {
					return
				}
				legs, err := (&lifecycle.Reader{DB: admin}).Legs(ctx, w.leg.TxHash[2:])
				if err != nil || len(legs) != 1 || legs[0].CoreSHA256 != holds.Evidence || legs[0].Status != holds.Status || legs[0].WriteBackTx == "" || legs[0].Unsettled {
					t.Fatalf("the lifecycle: %+v %v", legs, err)
				}
			})
		}
	}
}

// said is one leg for the replay: every message, and what the gateway has to show in the end.
type said struct {
	Name     string            `json:"name"`
	Messages []json.RawMessage `json:"messages"`
	Outcome  string            `json:"outcome"`
	Reason   string            `json:"reason"`
	Core     string            `json:"core"`
	Phase    string            `json:"phase"`
	Number   int               `json:"correction"`
}

// These are the messages of every case in which an outcome is told, changes, or is decided by a person. With OUTCOME_MESSAGES they are written to that file, and
// tools/gateway-replay sends them to the gateway's own route.
func TestMessagesForTheGateway(t *testing.T) {
	var all []said
	for _, on := range []bool{false, true} {
		for _, c := range []struct {
			name string
			do   func(w *told)
			off  string // the phases, the outcome that holds, its phase and the number of corrections: with the switch for corrections off
			on   string // and with it on
		}{
			{"a ruling, the first holds", func(w *told) {
				w.note(w.ran())
				w.passes(w.x, 4)
				w.chain[W], w.gives = "b", w.not
				w.look()
				w.rule(w.ran())
				w.look()
				w.passes(w.x, 4)
			}, "seen observed evidence_built verified writing written: executed written 0", "seen observed evidence_built verified writing written: executed written 0"},
			{"a ruling, the second holds", func(w *told) {
				w.note(w.ran())
				w.passes(w.x, 4)
				w.chain[W], w.gives = "b", w.not
				w.look()
				w.rule(w.not())
				w.look()
				w.passes(w.x, 4)
			}, "seen observed evidence_built verified writing written corrected: not_executed verified 1", "seen observed evidence_built verified writing written corrected corrected: not_executed written 1"},
			{"a ruling, the second holds, and its block comes back", func(w *told) {
				w.ruledBack(w.not, w.not)
			}, "seen observed evidence_built verified writing written corrected corrected corrected: not_executed verified 3",
				"seen observed evidence_built verified writing written corrected corrected corrected corrected corrected corrected: not_executed written 3"},
			{"a ruling, the first holds, and its block comes back", func(w *told) {
				w.ruledBack(w.ran, w.not)
			}, "seen observed evidence_built verified writing written corrected corrected: executed verified 2",
				"seen observed evidence_built verified writing written corrected corrected corrected corrected: executed written 2"},
			{"A, B, A, B", func(w *told) {
				w.note(w.ran())
				w.passes(w.x, 4)
				for _, branch := range []string{"b", "", "b"} {
					w.chain[D], w.gives = branch, w.not
					w.look()
					w.look()
					w.passes(w.x, 4)
				}
			}, "seen observed evidence_built verified writing written corrected corrected corrected: not_executed verified 3",
				"seen observed evidence_built verified writing written corrected corrected corrected corrected corrected corrected: not_executed written 3"},
			{"told, and not finished", func(w *told) {
				w.note(w.ran())
				w.chain[D], w.gives = "b", w.not
				w.look()
				w.passes(w.x, 4)
			}, "seen observed evidence_built corrected verified writing written corrected: not_executed written 1",
				"seen observed evidence_built corrected verified writing written corrected: not_executed written 1"},
			{"another outcome after it was seen", func(w *told) {
				w.seen(w.ran())
				w.chain[D] = "b"
				w.seen(w.ran())
				w.note(w.not())
				w.passes(w.x, 4)
			}, "seen seen observed evidence_built verified writing written: not_executed written 0", "seen seen observed evidence_built verified writing written: not_executed written 0"},
		} {
			w, name, want := tell(t, on), c.name+", corrections off", c.off
			if on {
				name, want = c.name+", corrections on", c.on
			}
			c.do(w)
			lines, err := w.store.Corrections(ctx)
			if err != nil {
				t.Fatal(err)
			}
			is := store.Stand(w.state(w.leg), lines)
			phase := strings.Fields(want[strings.Index(want, ": ")+2:])[1]
			if got := fmt.Sprintf("%s: %s %s %d", w.phases(w.leg.Key), is.Now.Status, phase, len(is.Changes)); got != want {
				t.Errorf("%s:\n%s, want\n%s\n%s", name, got, want, strings.Join(w.heard, "\n"))
			}
			if !is.Stands || is.Old {
				t.Errorf("%s: %+v", name, is)
			}
			leg := said{Name: name, Outcome: is.Now.Status, Reason: is.Now.Reason, Core: is.Now.Evidence[2:], Phase: phase, Number: len(is.Changes)}
			list, _ := w.store.Pushes(ctx, w.leg.Key)
			for _, p := range list {
				leg.Messages = append(leg.Messages, p.Body)
			}
			all = append(all, leg)
		}
	}
	if to := os.Getenv("OUTCOME_MESSAGES"); to != "" {
		raw, err := json.MarshalIndent(all, "", " ")
		if err == nil {
			err = os.WriteFile(to, raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}
