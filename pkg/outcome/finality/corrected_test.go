package finality

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The outcome that holds now rises to level 2 and 3 as any other, and the first one is left alone: its block is not on the chain.
func TestACorrectedOutcomeRises(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	w.pass(k)
	first, core := w.is, []byte(`{"a":2}`)
	w.own = []byte(`{"additions":[{"event":null,"format":"zkev-add/1","kind":"control"},{"format":"zkev-add/1","from":"1","kind":"hop","steps":[],"to":"2"}],"core":` + string(core) + `,"format":"zkev-file/1","segments":[]}`)
	w.is = store.State{Phase: store.Verified, Status: "not_executed", Reason: "window_passed", Block: 11, BlockHash: header(11).Hash().Hex(), Evidence: evidence.Hash(core), File: evidence.Hash(w.own)}
	w.blocks = []uint64{11, 12}
	now := store.Correction{Key: w.leg.Key, About: store.Outcome, Number: 11, Hash: w.is.BlockHash, State: &w.is}
	for _, n := range w.blocks {
		now.Blocks = append(now.Blocks, store.Block{Hash: header(n).Hash().Hex(), Number: header(n).Number.String(), Role: "a block"})
	}
	for _, c := range []store.Correction{{Key: w.leg.Key, About: store.Replaced, Number: 9, Hash: header(9).Hash().Hex(), Found: evidence.Hash([]byte("other"))}, now} {
		if err := w.store.PutFile(ctx, w.is.File, w.own); err != nil {
			t.Fatal(err)
		}
		if err := w.store.Correct(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	w.row = &first // the leg's own row stays
	clear(w.made)
	w.open[2] = true
	w.now = w.now.Add(longest)
	w.pass(k)
	w.has(2)
	if ok, err := Level3(w.store)(ctx, w.leg, first); ok || err != nil {
		t.Fatal(ok, err)
	}
	w.open[3] = true
	w.now = w.now.Add(longest)
	w.pass(k)
	w.has(3)
	if ok, err := Level3(w.store)(ctx, w.leg, first); !ok || err != nil {
		t.Fatal("the leg has evidence of level 3, and a person would be called for it: ", err)
	}
	if row, err := w.store.Finality(ctx, first.Evidence); err != nil || row.Level != 1 || w.made["9/2"] != 0 {
		t.Fatalf("the first outcome was worked on: %+v %v %v", row, err, w.made)
	}
	k = w.keeper("one") // and after a start nothing is made again
	clear(w.made)
	w.pass(k)
	if w.has(3); len(w.made) != 0 {
		t.Fatal(w.made)
	}
}

// The same outcome in a new file, for a block after the deciding one was replaced: the file with proofs that was kept rests on that block, and does not count any more.
func TestANewFileOfTheSameOutcome(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	k := w.keeper("one")
	w.pass(k)
	old := w.has(2)
	first := w.is
	w.row = &first
	w.own = []byte(strings.Replace(string(w.own), `"from":"1"`, `"from":"3"`, 1))
	w.is.File, w.is.BlockHash, w.blocks = evidence.Hash(w.own), header(9).Hash().Hex(), []uint64{9, 6}
	c := store.Correction{Key: w.leg.Key, About: store.Outcome, Number: 9, Hash: w.is.BlockHash, State: &w.is, Blocks: []store.Block{
		{Hash: header(9).Hash().Hex(), Number: "9", Role: "a block"}, {Hash: header(6).Hash().Hex(), Number: "6", Role: "a block"}}}
	if err := errors.Join(w.store.PutFile(ctx, w.is.File, w.own), w.store.Correct(ctx, store.Correction{Key: w.leg.Key, About: store.Replaced, Number: 5, Hash: header(5).Hash().Hex(), Found: c.Hash}),
		w.store.Correct(ctx, c)); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Minute)
	w.pass(k)
	if now := w.has(2); now.File == old.File || now.Blocks[1].Number != "6" {
		t.Fatalf("%+v", now)
	}
}

// While the chain has replaced a block of the outcome, and nobody knows yet what holds, no proof is made for it. And the first outcome's level is not that of the
// one for which a person has ruled.
func TestNoLevelForWhatDoesNotStand(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	at := header(9).Hash().Hex()
	w.is.BlockHash = at
	if err := errors.Join(w.store.SetState(ctx, w.leg.Key, w.is), w.store.Correct(ctx, store.Correction{Key: w.leg.Key, About: store.Replaced, Number: 9, Hash: at, Found: "0xff"})); err != nil {
		t.Fatal(err)
	}
	w.pass(w.keeper("one"))
	if len(w.made) != 0 || w.asked != 0 {
		t.Fatalf("%v, the verifier %d times", w.made, w.asked)
	}
	if err := w.store.Correct(ctx, store.Correction{Key: w.leg.Key, About: store.Restored, Number: 9, Hash: at}); err != nil {
		t.Fatal(err)
	}
	w.pass(w.keeper("one"))
	w.has(3)
	second := w.is
	second.Evidence, second.Status = "0x02", "not_executed"
	if err := w.store.Correct(ctx, store.Correction{Key: w.leg.Key, About: store.Outcome, Number: 9, Hash: at, Found: at, State: &second, Operator: "eva", Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := Level3(w.store)(ctx, w.leg, w.is); ok || err != nil {
		t.Fatal("what holds now has no evidence of level 3", err)
	}
}

// A person has decided for the outcome, and its file rests on a block that is gone: no proof is made for it. The file that is made again rises to level 3, and then nobody
// is called for the leg any more.
func TestTheFileThatWasMadeAgainRises(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	first := w.is
	first.BlockHash = header(9).Hash().Hex()
	w.is = first
	w.row = &first
	line := store.Correction{Key: w.leg.Key, About: store.Outcome, Number: 9, Hash: first.BlockHash, State: &w.is,
		Blocks: []store.Block{{Hash: first.BlockHash, Number: "9", Role: "a block"}, {Hash: header(5).Hash().Hex(), Number: "5", Role: "a block", Gone: true}}}
	if err := errors.Join(w.store.SetState(ctx, w.leg.Key, first), w.store.Correct(ctx, line)); err != nil {
		t.Fatal(err)
	}
	k := w.keeper("one")
	w.pass(k)
	if len(w.made) != 0 || w.asked != 0 {
		t.Fatalf("%v, the verifier %d times", w.made, w.asked)
	}
	w.own = []byte(strings.Replace(string(w.own), `"from":"1"`, `"from":"3"`, 1))
	w.is.File, w.blocks = evidence.Hash(w.own), []uint64{9, 6}
	line.Blocks = []store.Block{line.Blocks[0], {Hash: header(6).Hash().Hex(), Number: "6", Role: "a block"}}
	if err := errors.Join(w.store.PutFile(ctx, w.is.File, w.own), w.store.Correct(ctx, line)); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Minute)
	w.pass(k)
	w.has(3)
	if ok, err := Level3(w.store)(ctx, w.leg, first); !ok || err != nil {
		t.Fatal(ok, err)
	}
}
