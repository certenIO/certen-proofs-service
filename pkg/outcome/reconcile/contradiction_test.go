package reconcile

import (
	"errors"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// A finished leg is judged again, because a later block was replaced, and the same deciding block gives another core: one of the two builds is wrong. It is said at
// once, also when the separate verifier takes neither. Another deciding block, or the same core, is none.
func TestAnotherCoreForTheSameBlock(t *testing.T) {
	begun := func() (*world, *Reconciler, Leg) {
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
	has := func(w *world) (n int) {
		all, err := w.store.Alarms(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			if a.Kind == "contradiction:84532:9" && a.Subject == "the evidence of "+worker.Subject(w.leg.Key) {
				n++
			}
		}
		return n
	}
	for name, x := range map[string]struct {
		edit  func(w *world, s *store.State)
		rests error
		want  int
	}{
		"another core":                    {func(_ *world, s *store.State) { s.Evidence = evidence.Hash([]byte("other")) }, nil, 1},
		"another core that is not taken":  {func(_ *world, s *store.State) { s.Evidence = evidence.Hash([]byte("other")) }, errors.New("no"), 1},
		"the same core":                   {func(*world, *store.State) {}, nil, 0},
		"another block, and another core": {func(w *world, s *store.State) { s.Evidence, s.BlockHash = evidence.Hash([]byte("other")), w.hash(20) }, nil, 0},
	} {
		w, r, due := begun()
		is, raw := w.own, []byte("another file")
		is.Phase, is.EntryHash, is.EntryTx, is.File = store.Built, "", "", evidence.Hash(raw)
		x.edit(w, &is)
		w.rests = x.rests
		w.again = func() (store.State, []byte, error) { return is, raw, nil }
		if err := r.Judge(ctx, due); (err == nil) != (x.rests == nil) {
			t.Fatal(name, err)
		}
		if n := has(w); n != x.want {
			t.Errorf("%s: %d alarms, not %d", name, n, x.want)
		}
	}
}
