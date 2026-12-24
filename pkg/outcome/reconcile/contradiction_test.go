package reconcile

import (
	"errors"
	"strings"
	"testing"
	"time"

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
	about, kind := worker.Contradiction(w.leg.Key, 9)
	all, err := w.store.Alarms(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, a := range all {
		if a.Subject == about && a.Kind == kind && kind == "contradiction:84532:9" {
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

// A person ends the alarm. The same builds do not call him again, and when the deciding block is replaced for true, the leg is corrected.
func TestAPersonEndsAContradiction(t *testing.T) {
	w, r, due := later(t)
	w.gives("x", another)
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	about, _ := worker.Contradiction(w.leg.Key, 9)
	if err := w.store.CloseAlarm(ctx, about, "me", "a node lied", false); err != nil {
		t.Fatal(err)
	}
	r = w.reconciler()
	again := w.pass(r, 1)[0] // once a day it is looked at: the file must come to rest on the chain's blocks
	r.tried[again.Key] = w.now
	if err := r.Judge(ctx, again); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		w.pass(r, 0)
	}
	if w.contradictions() != 0 || w.called() != 1 {
		t.Fatal("called again", w.called())
	}
	w.lines("block_replaced 20")
	w.now = w.now.Add(24 * time.Hour)
	due = w.pass(r, 1)[0]
	w.gives("the same core", func(*store.State) {})
	if err := r.Judge(ctx, due); err != nil {
		t.Fatal(err)
	}
	w.lines("block_replaced 20", "outcome 9")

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
