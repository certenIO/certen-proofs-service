package accwrite

import (
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Our entry is on the account, and beside it another one of our own book that says something else. The leg is not called written until a person has ruled.
func TestAnotherEntryBesideOurs(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	bad := other(t, w, l, func(m map[string]any) {
		core(m, "evidence")["sha256"], core(m, "evidence")["location"] = hexOf(9), "zkev/1/"+hexOf(9)[2:]
	})
	x := w.start()
	w.pass(x) // sent, and in a block
	if s := w.state(l); s.Phase != store.Writing || w.l.submitted != 1 {
		t.Fatal(s, w.l.submitted)
	}
	tx := w.l.plant(t, keyOf(3), pageURL, bad)
	w.pass(x)
	s := w.state(l)
	if s.Phase != store.Held || s.Hold != store.Contradictory || !strings.Contains(s.Detail, tx) || s.EntryTx != "" || w.alarms(store.Contradictory) != 1 {
		t.Fatalf("%+v %v", s, w.heard)
	}
	w.passes(x, 5)
	if s := w.state(l); s.Hold != store.Contradictory || w.l.submitted != 1 {
		t.Fatal(s, w.l.submitted)
	}
	if err := w.store.Rule(ctx, store.Ruling{Key: l.Key, EntryTx: tx, Position: 2, Ruling: store.EntryWrong, Operator: "a", Reason: "b"}); err != nil {
		t.Fatal(err)
	}
	w.passes(x, 25)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx == tx || s.EntryPosition != 1 || w.l.submitted != 1 {
		t.Fatalf("%+v %v", s, w.heard)
	}
}
