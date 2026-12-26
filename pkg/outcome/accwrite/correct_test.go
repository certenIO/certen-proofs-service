package accwrite

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// replaced writes down that the chain has another block, and gives another outcome by it. from is the hash of the block that is gone.
func (w *world) replaced(l store.Leg, from string, n byte) store.State {
	w.t.Helper()
	is := w.outcome[l.Key]
	core := []byte(fmt.Sprintf(`{"leg":1,"now":%d}`, n))
	is.Phase, is.Status, is.Reason, is.Authorization, is.Effect, is.Tx = store.Verified, "not_executed", "window_passed", "not_proven_on_chain", "not_executed", ""
	is.Block, is.BlockHash, is.Evidence, is.Size = uint64(n), hexOf(n), evidence.Hash(core), len(core)
	file := []byte(fmt.Sprintf(`{"additions":[{"core":"%s","kind":"state"}],"core":%s,"format":"zkev-file/1","segments":[]}`, is.Evidence, core))
	is.File = evidence.Hash(file)
	w.now[is.Evidence] = is
	if err := errors.Join(w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: 77, Hash: from, Found: hexOf(n)}), w.store.PutFile(ctx, is.File, file),
		w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is, Blocks: []store.Block{{Hash: is.BlockHash, Number: fmt.Sprint(n)}}})); err != nil {
		w.t.Fatal(err)
	}
	return is
}

// chain is what the account says of a leg: the entry, then the corrections, each by its evidence.
func (w *world) chain(l store.Leg) string {
	w.t.Helper()
	var first *entry.Said
	var fixes []entry.Correction
	var out []string
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	for _, r := range w.l.records {
		raw, _ := json.Marshal(r)
		var m struct {
			Value struct {
				Message struct {
					Transaction struct {
						Body struct{ Entry struct{ Data []string } }
					}
				}
			}
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			w.t.Fatal(err)
		}
		for _, d := range m.Value.Message.Transaction.Body.Entry.Data {
			b, _ := hex.DecodeString(d)
			if s, err := entry.Read(b); err == nil && s.Key == l.Key {
				first = &s
				out = append(out, s.State.Evidence[:8])
			}
			if c, err := entry.ReadCorrection(b); err == nil && c.Key == l.Key {
				fixes = append(fixes, c)
				out = append(out, c.Was.Evidence[:8]+">"+c.State.Evidence[:8])
			}
		}
	}
	if first != nil && len(out) > 0 {
		out = append(out, "= "+entry.Newest(*first, fixes).State.Evidence[:8])
	}
	return strings.Join(out, " ")
}

func (w *world) says(l store.Leg, want ...string) {
	w.t.Helper()
	for i, x := range want {
		p := strings.Split(x, ">")
		for j := range p {
			p[j] = strings.TrimPrefix(p[j], "= ")[:8]
		}
		if want[i] = strings.Join(p, ">"); strings.HasPrefix(x, "= ") {
			want[i] = "= " + want[i]
		}
	}
	if got := w.chain(l); got != strings.Join(want, " ") {
		w.t.Fatalf("the account says %s, want %s\n%s", got, strings.Join(want, " "), strings.Join(w.heard, "\n"))
	}
}

// begun is a world with a written leg whose outcome is another one now.
func begun(t *testing.T, on bool) (*world, store.Leg, store.State, store.State) {
	w := newWorld(t)
	w.fix = on
	l := w.leg(w.store, base, 1, "")
	w.passes(w.start(), 3)
	w.written(l)
	first := w.state(l)
	return w, l, first, w.replaced(l, first.BlockHash, 9)
}

// The outcome of a written leg is another one now: one correction, that names the first entry, after it. The leg and its entry stay.
func TestACorrectionOnTheAccount(t *testing.T) {
	w, l, first, is := begun(t, true)
	x := w.start()
	w.passes(x, 30)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, "= "+is.Evidence)
	if w.l.submitted != 2 || w.state(l) != first {
		t.Fatalf("%d sent; %+v", w.l.submitted, w.state(l))
	}
	rows, _ := w.store.Fixes(ctx)
	if len(rows) != 1 || rows[0].State != store.Landed || rows[0].Evidence != is.Evidence || rows[0].Position != 2 {
		t.Fatalf("%+v", rows)
	}
	c, err := entry.ReadCorrection(rows[0].Entry)
	if err != nil || c.Corrects != first.EntryHash || c.Number != 77 || c.Gone != first.BlockHash || c.Found != hexOf(9) || c.Hash != rows[0].EntryHash {
		t.Fatalf("%+v %v", c, err)
	}
	if !strings.HasSuffix(w.phases(l.Key), " written corrected") {
		t.Fatal(w.phases(l.Key))
	}
	all, _ := w.store.Pushes(ctx, l.Key)
	if last := string(all[len(all)-1].Body); !strings.Contains(last, `"entryTx":"`+rows[0].Tx[2:]+`"`) || !strings.Contains(last, `"correction":1`) {
		t.Fatal(last)
	}

	// A third outcome corrects the correction, and names it.
	third := w.replaced(l, is.BlockHash, 11)
	w.passes(x, 5)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, is.Evidence+">"+third.Evidence, "= "+third.Evidence)
	// The chain has the very first block again.
	if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Restored, Number: 77, Hash: first.BlockHash}); err != nil {
		t.Fatal(err)
	}
	w.passes(x, 5)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, is.Evidence+">"+third.Evidence, third.Evidence+">"+first.Evidence, "= "+first.Evidence)
	// The second outcome comes back, though it was told before: what is corrected is the last entry, and each one once. The gateway hears of the last time.
	w.replaced(l, first.BlockHash, 9)
	w.passes(x, 5)
	chain := []string{first.Evidence, first.Evidence + ">" + is.Evidence, is.Evidence + ">" + third.Evidence, third.Evidence + ">" + first.Evidence, first.Evidence + ">" + is.Evidence}
	w.says(l, append(slices.Clone(chain), "= "+is.Evidence)...)
	all, _ = w.store.Pushes(ctx, l.Key)
	if last := string(all[len(all)-1].Body); !strings.Contains(last, `"correction":4`) || !strings.Contains(last, `"entryTx"`) {
		t.Fatal(last)
	}
	// A fifth one still, and no sixth: a person is called.
	w.replaced(l, is.BlockHash, 11)
	w.passes(x, 5)
	chain = append(chain, is.Evidence+">"+third.Evidence)
	w.says(l, append(slices.Clone(chain), "= "+third.Evidence)...)
	if w.l.submitted != 6 || w.alarms(usedUp) != 0 {
		t.Fatal(w.l.submitted, w.heard)
	}
	w.replaced(l, third.BlockHash, 9)
	w.passes(x, 60)
	if w.l.submitted != 6 || w.alarms(usedUp) != 1 {
		t.Fatal(w.l.submitted, w.heard)
	}
	// What the account says holds again, and that trouble is over. The alarm of the correction itself only a person ends.
	if _, err := w.store.Trouble(ctx, worker.Outcome(l.Key), worker.Corrected, w.time(), 0); err != nil {
		t.Fatal(err)
	}
	w.replaced(l, is.BlockHash, 11)
	w.passes(x, 30)
	if all, _ := w.store.Troubles(ctx); w.l.submitted != 6 || slices.ContainsFunc(all, func(x store.InTrouble) bool { return x.Kind == usedUp }) ||
		!slices.ContainsFunc(all, func(x store.InTrouble) bool { return x.Kind == worker.Corrected }) {
		t.Fatal(w.l.submitted, all)
	}
	if w.alarms(store.Contradictory)+w.alarms(foreignEntry)+w.alarms(unreadable)+w.alarms(entryGone) != 0 {
		t.Fatal(w.heard)
	}
	// Another worker with the first leg alone reads the account, and is not confused by corrections.
	w.store = store.NewMemory()
	w.leg(w.store, base, 1, "")
	w.passes(w.start(), 3)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx != first.EntryTx || w.l.submitted != 6 {
		t.Fatalf("%+v", s)
	}
}

// Nothing of it goes to the account while the owner has not allowed it, or the chain is closed.
func TestNoCorrectionWithoutTheSwitch(t *testing.T) {
	w, l, first, is := begun(t, false)
	w.passes(w.start(), 30)
	w.says(l, first.Evidence, "= "+first.Evidence)
	w.fix, w.chains = true, []uint64{1}
	w.passes(w.start(), 30)
	w.says(l, first.Evidence, "= "+first.Evidence)
	if rows, _ := w.store.Fixes(ctx); len(rows) != 0 {
		t.Fatal(rows)
	}
	w.chains = []uint64{base}
	w.passes(w.start(), 3)
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, "= "+is.Evidence)
}

// It is claimed like any entry: stopped before or after it was sent, with a store that lost it, with one that never reached a block.
func TestACorrectionThatIsStopped(t *testing.T) {
	w, l, first, is := begun(t, true)
	want := []string{first.Evidence, first.Evidence + ">" + is.Evidence, "= " + is.Evidence}
	w.l.keep = true // nothing reaches a block
	x := w.start()
	w.passes(x, 5)
	if rows, _ := w.store.Fixes(ctx); len(rows) != 1 || rows[0].State != store.Claimed {
		t.Fatal(rows)
	}
	w.l.mu.Lock()
	w.l.waiting, w.l.keep = nil, false
	w.l.mu.Unlock()
	sent := w.l.submitted
	w.fix = false // the owner takes it back: what was claimed is not sent any more
	if w.passes(w.start(), 3); w.l.submitted != sent {
		t.Fatal("sent with the switch off")
	}
	w.fix = true
	x = w.start() // the same bytes are sent again
	w.passes(x, 3)
	w.says(l, append([]string{}, want...)...)

	w, l, first, is = begun(t, true)
	want = []string{first.Evidence, first.Evidence + ">" + is.Evidence, "= " + is.Evidence}
	w.l.keep = true
	x = w.start()
	w.passes(x, 26) // past its end: it can never be executed, and there is a new claim
	w.l.mu.Lock()
	w.l.waiting, w.l.keep = nil, false
	w.l.mu.Unlock()
	w.passes(x, 40)
	w.says(l, append([]string{}, want...)...)
	rows, _ := w.store.Fixes(ctx)
	if len(rows) < 2 || rows[0].State != store.NotSent || rows[len(rows)-1].State != store.Landed {
		t.Fatalf("%+v", rows)
	}
	// This store never heard of the correction that stands there.
	old := w.store
	w.store = store.NewMemory()
	w.leg(w.store, base, 1, "")
	w.replaced(l, first.BlockHash, 9)
	sent = w.l.submitted
	w.passes(w.start(), 30)
	if rows, _ := w.store.Fixes(ctx); len(rows) != 1 || rows[0].State != store.Landed || rows[0].Envelope != nil || w.l.submitted != sent {
		t.Fatalf("%+v, %d sent", rows, w.l.submitted-sent)
	}
	w.store = old
	w.l.records = w.l.records[:2] // and it is gone from the account
	w.passes(w.start(), 2)
	if w.alarms(entryGone) != 1 {
		t.Fatal(w.heard)
	}
}

// Two workers with stores of their own correct the same entry at once, each by what it knows. Both corrections stand on the account: the one that stands first counts,
// and the chain goes on from it alone.
func TestTwoCorrectionsOfOneEntry(t *testing.T) {
	w, l, first, nine := begun(t, true)
	one := w.store
	a := w.start()
	two := store.NewMemory()
	w.store = two
	w.leg(two, base, 1, "")
	b := w.start()
	w.passes(b, 3)
	eleven := w.replaced(l, first.BlockHash, 11)
	w.l.keep = true // both have claimed before either stands there
	w.passes(a, 1)
	w.passes(b, 1)
	w.l.mu.Lock()
	w.l.keep = false
	w.l.mu.Unlock()
	w.store = one
	w.replaced(l, nine.BlockHash, 11) // now both know the same
	for range 40 {
		w.pass(a)
		w.pass(b)
	}
	fork := []string{first.Evidence, first.Evidence + ">" + nine.Evidence, first.Evidence + ">" + eleven.Evidence, nine.Evidence + ">" + eleven.Evidence, "= " + eleven.Evidence}
	w.says(l, fork...)
	for name, s := range map[string]store.Store{"the first": one, "the second": two} {
		rows, _ := s.Fixes(ctx)
		end := store.ChainEnd(first.EntryHash, rows)
		if end == nil || end.Position != 4 || end.Evidence != eleven.Evidence {
			t.Errorf("%s does not know the end of the chain: %d rows", name, len(rows))
			continue
		}
		pushes, _ := s.Pushes(ctx, l.Key) // and its gateway hears of that entry last, and never of the one that does not count
		if last := string(pushes[len(pushes)-1].Body); !strings.Contains(last, `"entryTx":"`+end.Tx[2:]+`"`) {
			t.Errorf("%s: %s", name, last)
		}
		for _, r := range rows {
			if r.Position == 3 && slices.ContainsFunc(pushes, func(p store.Push) bool { return strings.Contains(string(p.Body), r.Tx[2:]) }) {
				t.Errorf("%s tells of the entry that does not count", name)
			}
		}
	}
}

// A claim that another worker has overtaken is not sent again: it would only cost.
func TestAnOvertakenCorrectionIsNotSent(t *testing.T) {
	w, l, first, _ := begun(t, true)
	one := w.store
	w.store = store.NewMemory()
	w.leg(w.store, base, 1, "")
	b := w.start()
	w.passes(b, 3)
	w.replaced(l, first.BlockHash, 11)
	w.l.keep = true
	w.passes(b, 1)
	w.l.mu.Lock()
	w.l.waiting, w.l.keep = nil, false // it never reached a block
	w.l.mu.Unlock()
	two := w.store
	w.store = one
	w.passes(w.start(), 3)
	w.store = two
	sent := w.l.submitted
	w.passes(b, 3)
	if rows, _ := two.Fixes(ctx); w.l.submitted != sent || len(rows) != 1 || rows[0].State != store.Claimed {
		t.Fatalf("%d sent, %d rows", w.l.submitted-sent, len(rows))
	}
}

// What a stranger writes is no correction, and one that nobody can read counts for nothing.
func TestACorrectionBySomebodyElse(t *testing.T) {
	w, l, first, is := begun(t, true)
	w.passes(w.start(), 3)
	rows, _ := w.store.Fixes(ctx)
	theirs := rows[0].Entry
	w, l, first, is = begun(t, true)
	w.l.plant(t, keyOf(8), "acc://x.acme/book/1", theirs)
	w.l.plant(t, keyOf(3), pageURL, []byte(strings.Replace(string(theirs), `"module"`, `"more":1,"module"`, 1)))
	w.passes(w.start(), 5)
	if w.alarms(foreignEntry) != 1 || w.alarms(unreadable) != 1 || w.l.submitted != 2 || w.alarms(store.Contradictory) != 0 {
		t.Fatal(w.l.submitted, w.heard)
	}
	if rows, _ := w.store.Fixes(ctx); len(rows) != 1 || rows[0].Position != 4 {
		t.Fatalf("%+v", rows)
	}
	w.says(l, first.Evidence, first.Evidence+">"+is.Evidence, first.Evidence+">"+is.Evidence, "= "+is.Evidence)
}

// What the separate verifier does not confirm is not written, and neither is what only one operator has given, nor what cannot be paid.
func TestNoCorrectionWithoutTheGate(t *testing.T) {
	for name, spoil := range map[string]func(w *world, l store.Leg){
		"the verifier refuses": func(w *world, l store.Leg) {
			w.verify = func([]byte, store.Key) error { return errDead }
		},
		"it says another outcome": func(w *world, l store.Leg) {
			for k, s := range w.now {
				s.Block++
				w.now[k] = s
			}
		},
		"no credits": func(w *world, l store.Leg) { w.l.credits = 5 },
		"one node is away": func(w *world, l store.Leg) {
			w.nodes[1].set(func(kind string, _, _ map[string]any) error {
				if kind == "chain" {
					return errDead
				}
				return nil
			})
		},
	} {
		w, l, first, _ := begun(t, true)
		x := w.start()
		spoil(w, l)
		w.passes(x, 30)
		if w.l.submitted != 1 || w.state(l) != first {
			t.Errorf("%s: %d sent, %+v", name, w.l.submitted, w.state(l))
		}
		if name == "no credits" && w.alarms(store.NoCredits) != 1 {
			t.Error(name, w.heard)
		}
	}
}

// The chain replaces the block of a leg that has no entry yet. What is known to be wrong is not written: the first entry says what holds, also without the switch.
func TestTheFirstEntrySaysWhatHolds(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	own := w.state(l)
	if err := w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: 77, Hash: own.BlockHash, Found: hexOf(9)}); err != nil {
		t.Fatal(err)
	}
	x := w.start()
	w.passes(x, 5)
	if w.l.submitted != 0 {
		t.Fatal("an entry that is known to be wrong")
	}
	is := w.replaced(l, own.BlockHash, 9)
	w.passes(x, 5)
	w.says(l, is.Evidence, "= "+is.Evidence)
	s := w.state(l)
	if s.Phase != store.Written || s.Evidence != own.Evidence || s.EntryTx == "" || w.l.submitted != 1 {
		t.Fatalf("%+v", s)
	}
	if rows, _ := w.store.Fixes(ctx); len(rows) != 1 || rows[0].Tx != s.EntryTx || rows[0].Evidence != is.Evidence || !strings.HasSuffix(w.phases(l.Key), " written corrected") {
		t.Fatalf("the store does not know that the entry says it: %+v, %s", rows, w.phases(l.Key))
	}
	w.fix = true
	w.l.block(time.Minute)
	w.passes(w.start(), 30)
	w.says(l, is.Evidence, "= "+is.Evidence)
}
