package reconcile

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// later is a leg that is to be judged again because a block after the deciding one, on which its file rests too, was replaced.
func later(t *testing.T) (*world, *Reconciler, Leg) {
	w := begin(t)
	row, _ := w.store.Finality(ctx, w.own.Evidence)
	row.Blocks = append(row.Blocks, store.Block{Hash: w.hash(20), Number: "20"})
	if err := w.store.SetFinality(ctx, row); err != nil {
		t.Fatal(err)
	}
	w.branch[20] = "b"
	r := w.reconciler()
	return w, r, w.pass(r, 1)[0]
}

// gives lets the leg be judged so from now on.
func (w *world) gives(name string, edit func(*store.State)) store.State {
	is, raw := w.own, []byte("the file of "+name)
	is.Phase, is.EntryHash, is.EntryTx, is.File = store.Built, "", "", evidence.Hash(raw)
	edit(&is)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	return is
}

func (w *world) contradictions() (n int) {
	all, err := w.store.Alarms(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, a := range all {
		if worker.Contradicts(store.InTrouble{Subject: a.Subject, Kind: a.Kind}, w.leg.Key) && a.Kind == "contradiction:84532:9" && strings.Contains(a.Subject, w.own.BlockHash) {
			n++
		}
	}
	return n
}

func (w *world) called() (n int) {
	for _, x := range w.log {
		if strings.HasPrefix(x, "ALARM") && strings.Contains(x, ": contradiction:") {
			n++
		}
	}
	return n
}

func another(s *store.State) { s.Evidence = evidence.Hash([]byte("another core")) }

// A correction needs a replaced block. When the block that decided the outcome told before is still the one, and a new judgement says something else, one of the two
// is wrong: nothing is corrected, whatever the verifier says, both files are kept, and a person is called.
func TestNoCorrectionWithoutAReplacedBlock(t *testing.T) {
	for name, edit := range map[string]func(w *world, s *store.State){
		"another outcome": func(_ *world, s *store.State) {
			another(s)
			s.Status, s.Reason, s.Tx = "not_executed", "window_passed", ""
		},
		"another transaction": func(_ *world, s *store.State) { another(s); s.Tx = "0x77" },
		"only another core":   func(_ *world, s *store.State) { another(s) },
		"another block, and the old one is still there": func(w *world, s *store.State) {
			another(s)
			s.Status, s.Block, s.BlockHash = "not_executed", 11, w.hash(11)
		},
	} {
		for _, refuses := range []error{nil, worker.ErrOther} {
			w, r, due := later(t)
			w.rests = refuses
			is := w.gives(name, func(s *store.State) { edit(w, s) })
			if err := r.Judge(ctx, due); err != nil {
				t.Fatal(name, err)
			}
			w.lines("block_replaced 20")
			if len(w.news) != 0 || w.contradictions() != 1 || w.called() != 1 {
				t.Fatalf("%s: %q, %d alarms, %d calls", name, w.news, w.contradictions(), w.called())
			}
			for _, file := range []string{is.File, w.own.File} {
				if _, err := w.store.File(ctx, file); err != nil {
					t.Fatal(name, ": a file is not kept: ", err)
				}
			}
			if s, _ := w.store.State(ctx, w.leg.Key); s != w.own {
				t.Fatalf("%s: %+v", name, s)
			}
			// It is not judged again and again, also not after a restart.
			for range 20 {
				w.pass(r, 0)
			}
			w.pass(w.reconciler(), 0)
			if w.contradictions() != 1 || w.called() != 1 {
				t.Fatal(name, w.called())
			}
		}
	}
}

// A person only ends the alarm. Then the outcome told first stands: the leg gets a line that it holds, without the block that is gone, the same builds do not call him
// again, and when the deciding block is replaced for true, the leg is corrected.
func TestAPersonEndsAContradiction(t *testing.T) {
	w, r, due := later(t)
	is := w.gives("x", another)
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	w.pass(r, 0)
	about, _ := worker.Contradiction(w.leg.Key, w.own, is.Evidence)
	if err := w.store.CloseAlarm(ctx, about, "me", "a node lied", false); err != nil {
		t.Fatal(err)
	}
	r = w.reconciler()
	if err := r.Judge(ctx, w.pass(r, 1)[0]); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9")[1]; l.State.Evidence != w.own.Evidence || l.Ruled() || len(l.Blocks) != 1 || len(w.news) != 0 {
		t.Fatalf("%+v %q", l, w.news)
	}
	for range 20 {
		w.pass(r, 0)
	}
	if w.contradictions() != 0 || w.called() != 1 {
		t.Fatal("called again", w.called())
	}

	w.branch[9] = "b"
	due = w.pass(r, 1)[0]
	w.gives("the new branch", func(s *store.State) { another(s); s.Status, s.BlockHash = "not_executed", w.hash(9) })
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9", "block_replaced 9", "outcome 9"); l[3].State.Status != "not_executed" || len(w.news) != 1 || w.contradictions() != 0 {
		t.Fatalf("%+v %q", l[3], w.news)
	}
}

// say is a person's word which evidence holds.
func (w *world) say(r *Reconciler, evidence string) error { return w.against(r, evidence, "") }

func (w *world) against(r *Reconciler, evidence, rival string) error {
	return r.Rule(ctx, w.leg, evidence, rival, "eva", "a node lied", func(_ context.Context, core string) (store.State, []byte, error) {
		is, raw, err := w.again()
		if is.Evidence != core {
			return is, raw, store.ErrAbsent
		}
		is.Phase = store.Verified
		return is, raw, err
	})
}

// Two judgements contradict what was told. A ruling ends the one that it names, by its own evidence or by the one against which it holds, and the other one goes on calling. The
// same ruling a second time adds nothing.
func TestARulingEndsWhatItNames(t *testing.T) {
	for name, x := range map[string]struct {
		holds, against string // o is what was told first, and x and y contradict it
		open, lines    string
	}{
		"for the first, against nobody":      {"o", "", "x y", ""},
		"for the first, against one":         {"o", "x", "y", "o"},
		"for the first, against the other":   {"o", "y", "x", "o"},
		"for one of them":                    {"x", "", "y", "x"},
		"for one of them, against the other": {"x", "y", "", "x"},
		"against a stranger":                 {"o", "z", "x y", ""},
	} {
		w, r, due := later(t)
		core := map[string]string{"o": w.own.Evidence, "z": evidence.Hash([]byte("z"))}
		about := map[string]string{}
		for _, by := range []string{"y", "x"} {
			is := w.gives(by, func(s *store.State) { s.Evidence = evidence.Hash([]byte(by)) })
			if err := r.Judge(ctx, due); err != nil {
				t.Fatal(name, err)
			}
			core[by] = is.Evidence
			about[by], _ = worker.Contradiction(w.leg.Key, w.own, is.Evidence)
		}
		if w.contradictions() != 2 {
			t.Fatal(name, w.log)
		}
		for again := range 2 {
			err := w.against(r, core[x.holds], core[x.against])
			// The second time he is told that y still waits, when he did not name it.
			if refused := x.lines == "" || again == 1 && x.open != "" && x.against == ""; (err != nil) != refused {
				t.Fatalf("%s: %v", name, err)
			}
			if err != nil && x.against == "" && (again == 0 && !strings.Contains(err.Error(), core["x"]) || !strings.Contains(err.Error(), core["y"])) {
				t.Fatalf("%s: he is not told which there are: %v", name, err)
			}
			var open, holds []string
			for _, by := range []string{"x", "y"} {
				if list, _ := w.store.Troubles(ctx); slices.ContainsFunc(list, func(z store.InTrouble) bool { return z.Subject == about[by] }) {
					open = append(open, by)
				}
				if n := len(slices.DeleteFunc(slices.Clone(w.log), func(l string) bool { return !strings.HasPrefix(l, "ALARM ENDED "+about[by]+": by eva") })); (n == 1) == slices.Contains(open, by) {
					t.Fatalf("%s: the end of %s is said %d times: %q", name, by, n, w.log)
				}
			}
			list, _ := w.store.Corrections(ctx)
			for _, c := range list {
				for by := range core {
					if c.Ruled() && c.State.Evidence == core[by] {
						holds = append(holds, by)
					}
				}
			}
			if strings.Join(open, " ") != x.open || strings.Join(holds, " ") != x.lines {
				t.Fatalf("%s, time %d: open %q, ruled %q", name, again+1, open, holds)
			}
		}
	}
}

// He says that the first one holds: the alarm ends, nobody hears of a correction, and the same second evidence calls nobody again.
func TestThePersonSaysThatTheFirstHolds(t *testing.T) {
	w, r, due := later(t)
	is := w.gives("x", another)
	if err := w.say(r, w.own.Evidence); err == nil {
		t.Fatal("there is nothing to rule yet")
	}
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	if w.contradictions() != 1 {
		t.Fatal(w.log)
	}
	w.more = []uint64{21}
	if err := w.say(r, w.own.Evidence); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9")[1]; !l.Ruled() || l.Operator != "eva" || l.State.Evidence != w.own.Evidence || len(w.news) != 0 || w.contradictions() != 0 {
		t.Fatalf("%+v %q", l, w.news)
	}
	// The later block of its file is replaced, and the same second evidence comes again: nobody is called, and the first still holds.
	w.branch[21] = "b"
	r = w.reconciler()
	if err := r.Judge(ctx, w.pass(r, 1)[0]); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9", "block_replaced 21", "outcome 9")[3]; l.State.Evidence != w.own.Evidence || l.Ruled() || w.contradictions() != 0 || w.called() != 1 || len(w.news) != 0 {
		t.Fatalf("%+v, %d calls, %q", l, w.called(), w.news)
	}
	w.pass(r, 0)
	// Other evidence is another contradiction.
	w.branch[21] = "c"
	r = w.reconciler()
	w.gives("y", func(s *store.State) { s.Evidence = evidence.Hash([]byte("a third core")) })
	if err := r.Judge(ctx, w.pass(r, 1)[0]); err != nil {
		t.Fatal(err)
	}
	if w.contradictions() != 1 {
		t.Fatal("a third evidence calls nobody", is.Evidence)
	}
}

// due is a pass of which nobody knows how many legs it gives.
func (w *world) due(r *Reconciler) []Leg {
	w.t.Helper()
	w.now = w.now.Add(Every)
	list, err := r.Pass(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

// He says that the second one holds: a correction like any other, by which no block was replaced. A later replaced block is judged as usual.
func TestThePersonSaysThatTheSecondHolds(t *testing.T) {
	w, r, due := later(t)
	is := w.gives("x", func(s *store.State) { another(s); s.Status, s.Reason, s.Tx = "not_executed", "window_passed", "" })
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	w.rests = worker.ErrOther
	if err := w.say(r, is.Evidence); !errors.Is(err, worker.ErrOther) {
		t.Fatal("the separate verifier does not accept it: ", err)
	}
	w.rests = nil
	if err := w.say(r, evidence.Hash([]byte("something"))); err == nil {
		t.Fatal("evidence of which nobody has heard")
	}
	if w.lines("block_replaced 20"); w.contradictions() != 1 || len(w.news) != 0 {
		t.Fatal("something was done")
	}
	if err := w.say(r, is.Evidence); err != nil {
		t.Fatal(err)
	}
	l := w.lines("block_replaced 20", "outcome 9")
	want := fmt.Sprintf("1: executed by 9 to not_executed by 9, for 9 is %.6s and not %.6s", w.own.BlockHash, w.own.BlockHash)
	if !l[1].Ruled() || l[1].State.Evidence != is.Evidence || w.contradictions() != 0 || len(w.news) != 1 || w.news[0] != want {
		t.Fatalf("%+v %q", l[1], w.news)
	}
	r = w.reconciler()
	for range 5 {
		w.pass(r, 0)
	}
	// Block 20 is there again: the own outcome does not come back by that.
	w.branch[20] = ""
	w.pass(r, 0)
	w.lines("block_replaced 20", "outcome 9", "block_restored 20")
	if s := store.Stand(w.own, w.lines("block_replaced 20", "outcome 9", "block_restored 20")); s.Now.Evidence != is.Evidence || !s.Stands {
		t.Fatalf("%+v", s)
	}
	// The deciding block is replaced.
	w.branch[9] = "b"
	due = w.pass(r, 1)[0]
	third := w.gives("the new branch", func(s *store.State) { s.Evidence, s.BlockHash = evidence.Hash([]byte("a third core")), w.hash(9) })
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9", "block_restored 20", "block_replaced 9", "outcome 9"); l[4].State.Evidence != third.Evidence || l[4].Ruled() || len(w.news) != 2 || w.contradictions() != 0 {
		t.Fatalf("%+v %q", l[4], w.news)
	}
	w.pass(r, 0)
}

// Whoever has ruled for the second one can still rule for the first one, and that is told as well.
func TestAPersonChangesHisMind(t *testing.T) {
	w, r, due := later(t)
	is := w.gives("x", another)
	if err := errors.Join(r.Judge(ctx, due), w.say(r, is.Evidence), w.say(r, w.own.Evidence)); err != nil {
		t.Fatal(err)
	}
	l := w.lines("block_replaced 20", "outcome 9", "outcome 9")
	if s := store.Stand(w.own, l); s.Now.Evidence != w.own.Evidence || !s.Stands || len(s.Changes) != 2 || len(w.news) != 2 {
		t.Fatalf("%+v %q", s, w.news)
	}
	r = w.reconciler()
	for range 5 {
		w.pass(r, 0)
	}
	if w.contradictions() != 0 || w.called() != 1 {
		t.Fatal(w.log)
	}
}

// The chain goes from A to B, back to A and to B again, and the worker is started anew between. Each time the outcome of the chain holds in the end, told by its line.
func TestTheChainGoesBackAndForth(t *testing.T) {
	w := begin(t)
	a := w.own
	w.branch[9] = "b"
	b, raw := w.file("not_executed", 9)
	w.again = func() (store.State, []byte, error) {
		if w.branch[9] == "b" {
			return b, raw, nil
		}
		is := a
		is.Phase, is.EntryHash, is.EntryTx = store.Built, "", ""
		file, err := w.store.File(ctx, a.File)
		return is, file, err
	}
	for i, x := range []struct{ branch, holds string }{{"b", b.Evidence}, {"", a.Evidence}, {"b", b.Evidence}, {"", a.Evidence}, {"b", b.Evidence}} {
		w.branch[9] = x.branch
		for range 4 {
			r := w.reconciler()
			for _, due := range w.due(r) {
				if err := r.Judge(ctx, due); err != nil {
					t.Fatal(i, err)
				}
			}
		}
		list, _ := w.store.Corrections(ctx)
		if s := store.Stand(a, list); s.Now.Evidence != x.holds || !s.Stands || len(w.news) != i+1 || w.contradictions() != 0 {
			t.Fatalf("%d: %s holds, %v, %d told, %q", i, s.Now.Status, s.Stands, len(w.news), w.log)
		}
		w.pass(w.reconciler(), 0)
	}
}

// A leg that the writer or the gate holds has evidence, and nobody else looks at its blocks.
func TestAHeldLegIsLookedAt(t *testing.T) {
	for _, hold := range []string{store.NoCredits, store.Contradictory, store.SubmitUnknown, store.Unsure, "evidence_refused:state", "block_replaced"} {
		w := with(t, func(s *store.State) { s.Phase, s.Hold = store.Held, hold })
		r := w.reconciler()
		w.pass(r, 0)
		w.branch[9] = "b"
		w.pass(r, 1)
		w.lines("block_replaced 9")
	}
	w := with(t, func(s *store.State) { *s = store.State{Phase: store.Held, Hold: "log_gap"} }) // and one without evidence is read by the round
	if w.pass(w.reconciler(), 0); len(w.asked) != 0 {
		t.Fatal(w.asked)
	}
}

// A leg with evidence of level 3 is not looked at any more, but one that has lines and does not stand is, for it is to be judged.
func TestLevelThreeWithLines(t *testing.T) {
	w := begin(t)
	w.branch[9] = "b"
	w.pass(w.reconciler(), 1)
	row, _ := w.store.Finality(ctx, w.own.Evidence)
	row.Level, row.File, row.By = 3, w.own.File, "x"
	if err := w.store.SetFinality(ctx, row); err != nil {
		t.Fatal(err)
	}
	w.pass(w.reconciler(), 1)
}

// What cannot be read of a block that the leg's own evidence rests on is not taken for a replaced one, also when there are lines already.
func TestAnUnknownBlockIsNotDue(t *testing.T) {
	w := begin(t)
	w.branch[9] = "b"
	r := w.reconciler()
	w.pass(r, 1)
	w.away = errors.New("away")
	w.pass(w.reconciler(), 0)
	w.lines("block_replaced 9")

	// One block is replaced for sure, and another one cannot be read: nobody knows yet on what the leg rests, so it is not judged.
	w = begin(t)
	w.branch[9] = "b"
	r = w.reconciler()
	header := r.Header
	r.Header = func(ctx context.Context, chain, n uint64) (*types.Header, error) {
		if n == 5 {
			return nil, errors.New("away")
		}
		return header(ctx, chain, n)
	}
	w.pass(r, 0)
	w.lines("block_replaced 9")
	r.Header = header
	w.pass(r, 1)
}

// He has ruled for the second one, and a later block of it is replaced. The first evidence comes again from the same block: he has ruled against it, and nobody is called.
func TestTheFirstComesAgainAfterTheRuling(t *testing.T) {
	w, r, due := later(t)
	is := w.gives("x", another)
	w.more = []uint64{21}
	if err := errors.Join(r.Judge(ctx, due), w.say(r, is.Evidence)); err != nil {
		t.Fatal(err)
	}
	w.branch[21] = "b"
	r = w.reconciler()
	due = w.pass(r, 1)[0]
	w.gives("the first", func(*store.State) {})
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9", "block_replaced 21", "outcome 9"); l[3].State.Evidence != is.Evidence || w.contradictions() != 0 || w.called() != 1 || len(w.news) != 1 {
		t.Fatalf("%+v, %d calls, %q", l[3], w.called(), w.news)
	}
}

// While it was judged another one has written what holds: nothing is added and nothing told.
func TestALegThatWasSettledMeanwhile(t *testing.T) {
	w := begin(t)
	w.branch[9] = "b"
	r := w.reconciler()
	due := w.pass(r, 1)[0]
	is, raw := w.file("not_executed", 9)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	if err := errors.Join(r.Judge(ctx, due), r.Judge(ctx, due)); err != nil {
		t.Fatal(err)
	}
	if w.lines("block_replaced 9", "outcome 9"); len(w.news) != 1 {
		t.Fatal(w.news)
	}
}

// Whether the old block is gone must be read at that moment. When it cannot be, or the chain has moved on meanwhile, nothing is corrected and nobody is called.
func TestACorrectionWaitsForTheOldBlock(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	w.branch[9] = "b"
	due := w.pass(r, 1)[0]
	w.gives("the new branch", func(s *store.State) { another(s); s.Status, s.BlockHash = "not_executed", w.hash(9) })
	quiet := func(what string) {
		t.Helper()
		if err := r.Judge(ctx, due); err == nil {
			t.Fatal(what, ": it does not wait")
		}
		if w.lines("block_replaced 9"); w.contradictions() != 0 || len(w.news) != 0 {
			t.Fatal(what)
		}
	}
	w.away = errors.New("away")
	quiet("the block cannot be read")
	w.away = nil
	w.branch[9] = "c"
	quiet("the chain has moved on")
	w.branch[9] = "b"
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	w.lines("block_replaced 9", "outcome 9")
}

// Two judgements that name the same block contradict each other whatever the chain has there: nobody waits for a node to hear of it.
func TestTheSameBlockNeedsNoNode(t *testing.T) {
	w, r, due := later(t)
	w.gives("x", another)
	w.away = errors.New("away")
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	if w.lines("block_replaced 20"); w.contradictions() != 1 || len(w.news) != 0 {
		t.Fatal(w.log)
	}
}

// stale is a leg whose first file rests on block 20, which is gone, and that a new judgement contradicts by the block that decided it. The chain gives a new file for the
// first core when it is asked for that.
func stale(t *testing.T) (w *world, r *Reconciler, due Leg, second store.State, fresh string) {
	w, r, due = later(t)
	row, _ := w.store.Finality(ctx, w.own.Evidence)
	first, _ := w.store.File(ctx, w.own.File)
	w.files = map[string][]worker.Rests{w.own.File: {{Number: "9", Hash: w.hash(9), Role: "the deciding block"}, {Number: "20", Hash: row.Blocks[2].Hash, Role: "the state"}}}
	second = w.gives("x", another)
	raw := []byte("the first core with the state of now")
	fresh = evidence.Hash(raw)
	w.anew = func(keep []byte) (store.State, []byte, error) {
		if string(keep) != string(first) {
			t.Fatalf("another core is to stay: %s", keep)
		}
		is := w.own
		is.Phase, is.EntryHash, is.EntryTx, is.File = store.Built, "", "", fresh
		w.files[fresh] = []worker.Rests{{Number: "9", Hash: w.hash(9), Role: "the deciding block"}, {Number: "20", Hash: w.hash(20), Role: "the state"}}
		return is, raw, nil
	}
	return w, r, due, second, fresh
}

// holds is a leg with its first outcome and that file, on blocks that the chain has. Nobody has heard of a correction, and it is not judged again.
func (w *world) holds(file string) {
	w.t.Helper()
	list, _ := w.store.Corrections(ctx)
	s := store.Stand(w.own, list)
	if s.Now.Evidence != w.own.Evidence || s.Now.File != file || !s.Stands || s.Old || len(s.Blocks) != 2 || s.Blocks[1].Hash != w.hash(20) || len(s.Changes) != 0 || len(w.news) != 0 {
		w.t.Fatalf("%+v %q", s, w.news)
	}
	if got, err := w.store.Whole(ctx, w.own.Evidence); err != nil || got != file {
		w.t.Fatal("another file is served for the core: ", got, err)
	}
	r := w.reconciler()
	for range 20 {
		w.pass(r, 0)
	}
}

// The first outcome holds by a person's word, and its file rests on a later block that is gone. What stands beside the core is made again on the blocks of now. The core
// is the same, and so nothing is told.
func TestTheFileOfTheFirstOutcomeIsMadeAgain(t *testing.T) {
	w, r, due, _, fresh := stale(t)
	if err := errors.Join(r.Judge(ctx, due), w.say(r, w.own.Evidence)); err != nil {
		t.Fatal(err)
	}
	list := w.lines("block_replaced 20", "outcome 9")
	if s := store.Stand(w.own, list); !s.Stands || !s.Old || len(s.Blocks) != 1 || s.Now.File != w.own.File || !list[1].Blocks[1].Gone {
		t.Fatalf("%+v", s)
	}
	r = w.reconciler()
	if err := r.Judge(ctx, w.pass(r, 1)[0]); err != nil {
		t.Fatal(err)
	}
	if l := w.lines("block_replaced 20", "outcome 9", "outcome 9")[2]; l.Ruled() || w.contradictions() != 0 || w.called() != 1 {
		t.Fatalf("%+v, %d calls", l, w.called())
	}
	w.holds(fresh)

	// A person who only ends the alarm gets the same at once.
	w, r, due, is, fresh := stale(t)
	about, _ := worker.Contradiction(w.leg.Key, w.own, is.Evidence)
	if err := errors.Join(r.Judge(ctx, due), w.store.CloseAlarm(ctx, about, "me", "a node lied", false), r.Judge(ctx, due)); err != nil {
		t.Fatal(err)
	}
	w.lines("block_replaced 20", "outcome 9")
	w.holds(fresh)
}

// While the file cannot be made again, the outcome holds with the file that it has, and is tried again, but not in every pass.
func TestTheFileCannotBeMadeAgainYet(t *testing.T) {
	w, r, due, is, fresh := stale(t)
	good := w.anew
	for name, bad := range map[string]func([]byte) (store.State, []byte, error){
		"no answer":    func([]byte) (store.State, []byte, error) { return store.State{}, nil, errors.New("away") },
		"another core": func([]byte) (store.State, []byte, error) { x, raw, _ := w.again(); return x, raw, nil },
		"other bytes":  func(b []byte) (store.State, []byte, error) { x, _, _ := good(b); return x, []byte("x"), nil },
	} {
		w, r, due, is, fresh = stale(t)
		good, w.anew = w.anew, bad
		about, _ := worker.Contradiction(w.leg.Key, w.own, is.Evidence)
		if err := errors.Join(r.Judge(ctx, due), w.store.CloseAlarm(ctx, about, "me", "a node lied", false), r.Judge(ctx, due)); err != nil {
			t.Fatal(name, err)
		}
		list := w.lines("block_replaced 20", "outcome 9")
		if s := store.Stand(w.own, list); !s.Stands || !s.Old || s.Now.File != w.own.File {
			t.Fatalf("%s: %+v", name, s)
		}
		again := w.pass(r, 1)[0]
		if err := r.Judge(ctx, again); err == nil {
			t.Fatal(name, ": it says that all is well")
		}
		w.lines("block_replaced 20", "outcome 9")
		r.tried[w.leg.Key] = w.now
		w.pass(r, 0)
		w.now = w.now.Add(pause)
		again = w.pass(r, 1)[0]
		w.anew = good
		if err := r.Judge(ctx, again); err != nil {
			t.Fatal(name, err)
		}
		w.lines("block_replaced 20", "outcome 9", "outcome 9")
		w.holds(fresh)
	}
}

// The second outcome holds by a person's word, and it is its file that rests on a block that is gone meanwhile: a pass finds it, and the next judgement has a new file.
func TestTheFileOfTheSecondOutcomeIsMadeAgain(t *testing.T) {
	w, r, due, is, _ := stale(t)
	w.files[is.File] = []worker.Rests{{Number: "9", Hash: w.hash(9), Role: "the deciding block"}, {Number: "30", Hash: "0xdead", Role: "the state"}}
	if err := errors.Join(r.Judge(ctx, due), w.say(r, is.Evidence)); err != nil {
		t.Fatal(err)
	}
	r = w.reconciler()
	due = w.pass(r, 1)[0]
	now := w.gives("x, on the blocks of now", another)
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	s := store.Stand(w.own, w.lines("block_replaced 20", "outcome 9", "outcome 9"))
	if s.Now.File != now.File || s.Old || !s.Stands || len(s.Changes) != 1 || len(w.news) != 1 {
		t.Fatalf("%+v %q", s, w.news)
	}
	w.pass(r, 0)
}
