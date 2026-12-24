package accwrite

import (
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// lost lets nothing that waits reach a block, and says whether what comes next does.
func (w *world) lost(keep bool) {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	w.l.waiting, w.l.keep = nil, keep
}

func (w *world) restored(l store.Leg, hash string) {
	w.t.Helper()
	if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Restored, Number: 77, Hash: hash}); err != nil {
		w.t.Fatal(err)
	}
}

// An entry is claimed and never reached a block, and then its outcome is known to be replaced. It is not sent any more, whether another outcome is known yet or not.
// At its end a new claim says what holds.
func TestAClaimKnownToBeWrongIsNotSent(t *testing.T) {
	for _, on := range []bool{false, true} {
		for _, known := range []bool{false, true} {
			w := newWorld(t)
			w.fix = on
			l := w.leg(w.store, base, 1, "")
			own := w.state(l)
			w.l.keep = true
			w.passes(w.start(), 2)
			w.lost(false)
			sent := w.l.submitted
			var is store.State
			if known {
				is = w.replaced(l, own.BlockHash, 9)
			} else if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: 77, Hash: own.BlockHash, Found: hexOf(9)}); err != nil {
				t.Fatal(err)
			}
			x := w.start()
			w.passes(x, 5)
			if sent == 0 || w.l.submitted != sent || w.chain(l) != "" {
				t.Fatalf("switch %v, known %v: %d sent after it was known to be wrong, and the account says %q", on, known, w.l.submitted-sent, w.chain(l))
			}
			if known {
				w.passes(x, 60)
				w.says(l, is.Evidence, "= "+is.Evidence)
			} else { // the block is there again, and the same bytes are good
				w.restored(l, own.BlockHash)
				w.passes(x, 3)
				w.says(l, own.Evidence, "= "+own.Evidence)
			}
		}
	}
}

// It was sent before anybody knew, and stands there in the end: that is written down as ever, and corrected.
func TestAClaimThatStandsThereAllTheSame(t *testing.T) {
	w := newWorld(t)
	w.fix = true
	l := w.leg(w.store, base, 1, "")
	own := w.state(l)
	w.l.keep = true
	x := w.start()
	w.passes(x, 1)
	w.l.mu.Lock()
	w.l.keep = false
	w.l.mu.Unlock()
	is := w.replaced(l, own.BlockHash, 9)
	w.l.block(0)
	w.passes(x, 5)
	w.says(l, own.Evidence, own.Evidence+">"+is.Evidence, "= "+is.Evidence)
}

// The same for a correction: the chain has the first block again before it reached a block.
func TestACorrectionKnownToBeWrongIsNotSent(t *testing.T) {
	w, l, first, _ := begun(t, true)
	w.l.keep = true
	w.passes(w.start(), 2)
	w.lost(false)
	sent := w.l.submitted
	w.restored(l, first.BlockHash)
	w.passes(w.start(), 60)
	if sent < 2 || w.l.submitted != sent {
		t.Fatalf("%d sent after the first outcome held again", w.l.submitted-sent)
	}
	w.says(l, first.Evidence, "= "+first.Evidence)
}

// ruling is a person's word that this outcome holds, as reconcile writes it down.
func (w *world) ruling(l store.Leg, was store.State, is store.State) {
	w.t.Helper()
	is.Phase, is.Hold, is.Detail, is.Retry, is.EntryHash, is.EntryTx, is.EntryPosition = store.Verified, "", "", 0, "", "", 0
	if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, Found: is.BlockHash, State: &is,
		Blocks: []store.Block{{Hash: is.BlockHash, Number: "1001"}}, Operator: "eva", Reason: "a node lied"}); err != nil {
		w.t.Fatal(err)
	}
}

// second is another outcome by the same block, with its file.
func (w *world) second(l store.Leg, was store.State) store.State {
	w.t.Helper()
	other := newWorld(w.t)
	other.outcome[l.Key] = was
	l2 := other.leg(other.store, base, 1, "")
	is := other.replaced(l2, was.BlockHash, 9)
	raw, err := other.store.File(ctx, is.File)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.store.PutFile(ctx, is.File, raw); err != nil {
		w.t.Fatal(err)
	}
	is.Block, is.BlockHash, is.Time = was.Block, was.BlockHash, was.Time
	w.now[is.Evidence] = is
	return is
}

// A person rules for the second outcome of a written leg: the account gets a correction like any other, by the same switch, and it says that no block was replaced.
func TestARulingOnTheAccount(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	w.passes(w.start(), 3)
	first := w.state(l)
	is := w.second(l, first)
	w.ruling(l, first, is)
	w.passes(w.start(), 30)
	w.says(l, first.Evidence, "= "+first.Evidence) // the switch is off
	w.fix = true
	x := w.start()
	w.passes(x, 5)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, "= "+is.Evidence)
	rows, _ := w.store.Fixes(ctx)
	if len(rows) != 1 || !strings.Contains(string(rows[0].Entry), `"replacedBlock":{"found":"`+first.BlockHash+`","hash":"`+first.BlockHash+`"`) {
		t.Fatalf("%s", rows[0].Entry)
	}
	// And he changes his mind, up to the limit of five.
	for i := range 5 {
		if i%2 == 0 {
			w.ruling(l, is, first)
		} else {
			w.ruling(l, first, is)
		}
		w.passes(x, 5)
	}
	if rows, _ := w.store.Fixes(ctx); len(rows) != 5 || w.alarms(usedUp) != 1 {
		t.Fatalf("%d corrections, %q", len(rows), w.heard)
	}
}

// A leg that is not finished yet: its first entry says what holds by the person's word.
func TestARulingBeforeTheFirstEntry(t *testing.T) {
	for _, second := range []bool{true, false} {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		own := w.state(l)
		is := w.second(l, own)
		holds := own
		if second {
			holds = is
		}
		w.ruling(l, own, holds)
		w.passes(w.start(), 5)
		w.says(l, holds.Evidence, "= "+holds.Evidence)
		if s := w.state(l); s.Evidence != own.Evidence || s.Phase != store.Written || w.l.submitted != 1 {
			t.Fatalf("%+v", s)
		}
	}
}

// Whatever holds a leg, when another outcome came to hold in its place that one is written.
func TestAHeldLegWithAnotherOutcome(t *testing.T) {
	for _, hold := range []string{store.NoCredits, "evidence_refused:state", "block_replaced"} {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		s := w.state(l)
		s.Phase, s.Hold, s.Retry = store.Held, hold, 1
		if err := w.store.SetState(ctx, l.Key, s); err != nil {
			t.Fatal(err)
		}
		is := w.replaced(l, s.BlockHash, 9)
		w.passes(w.start(), 40)
		if got := w.chain(l); got != is.Evidence[:8]+" = "+is.Evidence[:8] {
			t.Errorf("%s: the account says %q, %+v", hold, got, w.state(l))
		}
	}
}

// An outcome came in the place of the first, and its own block is gone as well: nothing is written of it.
func TestNoCorrectionThatDoesNotStand(t *testing.T) {
	w, l, first, is := begun(t, true)
	if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: is.Block, Hash: is.BlockHash, Found: hexOf(11)}); err != nil {
		t.Fatal(err)
	}
	w.passes(w.start(), 30)
	w.says(l, first.Evidence, "= "+first.Evidence)
	if rows, _ := w.store.Fixes(ctx); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}

// No node shows who wrote a correction that stands on the account. It does not count as ours, and nothing is written after it, until somebody shows it.
func TestACorrectionWhoseWriterIsNotShown(t *testing.T) {
	w, l, first, is := begun(t, true)
	w.passes(w.start(), 3)
	w.store = store.NewMemory() // which knows neither
	w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 3)
	w.replaced(l, first.BlockHash, 9)
	third := w.replaced(l, is.BlockHash, 11)
	for _, n := range w.nodes {
		n.set(hide)
	}
	sent := w.l.submitted
	x = w.start()
	w.passes(x, 5)
	if rows, _ := w.store.Fixes(ctx); w.l.submitted != sent || len(rows) != 0 {
		t.Fatalf("%d sent, %+v", w.l.submitted-sent, rows)
	}
	for _, n := range w.nodes {
		n.set(nil)
	}
	w.passes(w.start(), 45)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, is.Evidence+">"+third.Evidence, "= "+third.Evidence)
}
