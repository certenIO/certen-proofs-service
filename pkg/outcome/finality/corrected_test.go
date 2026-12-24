package finality

import (
	"testing"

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
