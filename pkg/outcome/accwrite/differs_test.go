package accwrite

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const differs = "entry_differs"

// said is what the report says of an alarm: its level, and its subject.
func (w *world) said(kind string) (level, subject string) {
	w.t.Helper()
	raw, err := (&worker.Worker{Store: w.store, Now: w.time, Log: w.log}).Report(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	var r struct{ Alarms map[string][3]string }
	if err := json.Unmarshal(raw, &r); err != nil {
		w.t.Fatal(err)
	}
	for name, x := range r.Alarms {
		if about, ok := strings.CutSuffix(name, ": "+kind); ok {
			return x[0], about
		}
	}
	return "", ""
}

func wrong(m map[string]any) {
	core(m, "evidence")["sha256"], core(m, "evidence")["location"] = hexOf(9), "zkev/1/"+hexOf(9)[2:]
}

// Before our entry is written, another one of our own book is a contradictory_entry, and that is in the report.
func TestAnEntryThatDiffersBeforeOurs(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	w.l.plant(t, keyOf(3), pageURL, other(t, w, l, wrong))
	x := w.start()
	w.passes(x, 3)
	if err := w.store.SetState(ctx, l.Key, w.outcome[l.Key]); err != nil { // the chain was read again
		t.Fatal(err)
	}
	w.passes(x, 45)
	if level, about := w.said(store.Contradictory); level != "urgent" || about != worker.Subject(l.Key) {
		t.Error(level, about)
	}
	if level, _ := w.said(differs); level != "" {
		t.Error("two alarms for one thing")
	}
}

// Our entry stands, the leg is written, and later somebody with a key of our book writes another one.
func TestAnEntryThatDiffersAfterOurs(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 3)
	w.written(l)
	was := w.state(l)
	w.l.plant(t, keyOf(3), pageURL, other(t, w, l, func(map[string]any) {})) // our very bytes once more say nothing new
	w.passes(x, 45)
	if level, _ := w.said(differs); level != "" {
		t.Fatal("an alarm for the same bytes")
	}
	tx := w.l.plant(t, keyOf(3), pageURL, other(t, w, l, wrong))
	next := w.leg(w.store, base, 2, "")
	w.passes(x, 45)
	level, about := w.said(differs)
	if level != "urgent" || !strings.Contains(about, tx) || !strings.Contains(about, worker.Subject(l.Key)) || w.alarms(differs) != 1 {
		t.Fatalf("%q %q %v", level, about, w.heard)
	}
	if w.state(l) != was || w.state(next).Phase != store.Written || w.l.submitted != 2 {
		t.Error("it changes a leg, or holds another one up", w.state(l), w.state(next))
	}
	w.passes(w.start(), 45) // another program on the same store
	if w.alarms(differs) != 1 {
		t.Error("a restart calls again")
	}
	if err := w.store.CloseAlarm(ctx, about, "a", "seen", false); err != nil { // the entry is there for good, so only a person can end it
		t.Fatal(err)
	}
	w.passes(x, 45)
	w.l.block(25 * time.Hour)
	w.passes(w.start(), 45)
	if level, _ := w.said(differs); level != "" || w.alarms(differs) != 1 {
		t.Error("a person has looked, and is called again")
	}
}

// A correction of our own book that this worker knows nothing of. When the worker finds the same outcome, the alarm ends by itself.
func TestACorrectionThatDiffers(t *testing.T) {
	w, l, first, is := begun(t, true)
	w.passes(w.start(), 30)
	if level, _ := w.said(differs); level != "" {
		t.Fatal("an alarm for our own correction: ", w.heard)
	}
	rows, _ := w.store.Fixes(ctx)
	theirs := rows[0].Entry
	w = newWorld(t)
	w.fix = true
	l = w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 3)
	w.written(l)
	tx := w.l.plant(t, keyOf(3), pageURL, theirs)
	w.passes(x, 45)
	if level, about := w.said(differs); level != "urgent" || !strings.Contains(about, tx) {
		t.Fatalf("%q %q", level, about)
	}
	if got := w.replaced(l, first.BlockHash, 9); got.Evidence != is.Evidence {
		t.Fatal("the test means the same outcome")
	}
	w.passes(x, 45)
	if level, _ := w.said(differs); level != "" {
		t.Error("the worker holds the same now, and the alarm stays")
	}
}

// What a stranger writes, or what nobody can read, has its own alarm and not this one.
func TestAStrangersEntryDiffersFromNothing(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 3)
	w.l.plant(t, keyOf(8), "acc://x.acme/book/1", other(t, w, l, wrong))
	w.l.plant(t, keyOf(3), pageURL, other(t, w, l, func(m map[string]any) { m["more"] = 1 }))
	w.passes(x, 45)
	if level, _ := w.said(differs); level != "" || w.alarms(foreignEntry) != 1 || w.alarms(unreadable) != 1 {
		t.Error(level, w.heard)
	}
}
