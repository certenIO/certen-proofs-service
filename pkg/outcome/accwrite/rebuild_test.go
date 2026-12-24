package accwrite

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rebuild"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// reader is the separate verifier for the files of all legs. asked counts.
type reader struct {
	w     *world
	legs  []store.Leg
	asked *int
}

func (r reader) Verify(ctx context.Context, file []byte) ([]byte, error) {
	*r.asked++
	var f struct{ Core json.RawMessage }
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	for _, l := range r.legs {
		if r.w.outcome[l.Key].Evidence == evidence.Hash(f.Core) {
			return honest{r.w, l}.Verify(ctx, file)
		}
	}
	return []byte(`{"verdict":"refused","reason":"core_unknown"}`), nil
}

// The rows of legs are lost, and come back as they were from what is kept beside them. When something of that is missing, no row changes.
func TestRowsAreRebuilt(t *testing.T) {
	w := newWorld(t)
	w.fix = true
	done, corrected := w.leg(w.store, base, 1, ""), w.leg(w.store, base, 2, "")
	x := w.start()
	w.passes(x, 5)
	w.replaced(corrected, w.state(corrected).BlockHash, 9)
	w.passes(x, 5)
	late := w.leg(w.store, base, 3, "") // its first entry says what holds in the place of its own outcome
	w.replaced(late, w.state(late).BlockHash, 11)
	w.passes(x, 5)
	ready := w.leg(w.store, 1, 4, "") // nobody writes on this chain
	legs := []store.Leg{done, corrected, late, ready}
	before := map[store.Key]store.State{}
	for _, l := range legs {
		is := w.state(l)
		is.Final = true // as the worker leaves it with the evidence
		before[l.Key] = is
	}
	if err := w.store.PutStates(ctx, before); err != nil {
		t.Fatal(err)
	}
	asked := 0
	v := reader{w, legs, &asked}
	run := func() (rebuild.Result, error) { return rebuild.Rebuild(ctx, w.store, v) }
	if got, err := run(); err != nil || got != (rebuild.Result{Finished: 4}) {
		t.Fatalf("nothing was lost: %+v %v", got, err)
	}

	lose := func() map[store.Key]store.State {
		t.Helper()
		lost := map[store.Key]store.State{}
		for _, l := range legs[:3] {
			lost[l.Key] = store.State{Phase: store.Verified, Status: "not_executed", Reason: "epoch_moved", File: before[done.Key].File, Evidence: before[l.Key].Evidence, Size: 1}
		}
		if err := w.store.PutStates(ctx, lost); err != nil {
			t.Fatal(err)
		}
		return lost
	}
	lose()
	if got, err := run(); err != nil || got != (rebuild.Result{Finished: 4, Changed: 3}) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, l := range legs {
		if is := w.state(l); is != before[l.Key] {
			t.Errorf("not the row that was lost:\n%+v\n%+v", is, before[l.Key])
		}
	}
	if w.chain(corrected) == "" || w.l.submitted != 4 {
		t.Fatal(w.l.submitted)
	}

	// What is kept does not suffice: it says what is missing, and leaves even the rows that it could make.
	for name, x := range map[string]struct {
		spoil func(s *spoiled)
		want  string
	}{
		"no file":                               {func(s *spoiled) { s.without = before[corrected.Key].File }, "there is no file with the evidence " + before[corrected.Key].Evidence},
		"the verifier refuses":                  {func(s *spoiled) { s.refuses = before[done.Key].Evidence }, "its evidence file " + before[done.Key].File},
		"no write-back":                         {func(s *spoiled) { s.noClaims, s.row = true, before[done.Key] }, "there is no write-back of it"},
		"no correction that explains the entry": {func(s *spoiled) { s.noLines = true }, "give two outcomes"},
	} {
		lost := lose()
		s := &spoiled{Store: w.store, r: v, key: done.Key}
		x.spoil(s)
		got, err := rebuild.Rebuild(ctx, s, s)
		var missing rebuild.Missing
		if !errors.As(err, &missing) || !strings.Contains(err.Error(), x.want) || got != (rebuild.Result{}) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		for k, was := range lost {
			if is, _ := w.store.State(ctx, k); is != was {
				t.Errorf("%s: a row has changed: %+v", name, is)
			}
		}
	}
}

// spoiled is the store with something missing, and the verifier that refuses one file.
type spoiled struct {
	store.Store
	r                 reader
	without, refuses  string
	noClaims, noLines bool
	key               store.Key
	row               store.State
}

func (s *spoiled) EachFile(ctx context.Context, do func(string, []byte) error) error {
	return s.Store.EachFile(ctx, func(hash string, raw []byte) error {
		if hash == s.without {
			return nil
		}
		return do(hash, raw)
	})
}

func (s *spoiled) WriteBacks(ctx context.Context, state string) ([]store.WriteBack, error) {
	if s.noClaims {
		return nil, nil
	}
	return s.Store.WriteBacks(ctx, state)
}

func (s *spoiled) Corrections(ctx context.Context) ([]store.Correction, error) {
	if s.noLines {
		return nil, nil
	}
	return s.Store.Corrections(ctx)
}

func (s *spoiled) State(ctx context.Context, k store.Key) (store.State, error) {
	if s.row.Phase != "" && k == s.key {
		return s.row, nil
	}
	return s.Store.State(ctx, k)
}

func (s *spoiled) Verify(ctx context.Context, file []byte) ([]byte, error) {
	if s.refuses != "" && strings.Contains(string(file), s.refuses) {
		return []byte(`{"verdict":"refused","reason":"state"}`), nil
	}
	return s.r.Verify(ctx, file)
}

// Two builds for one block gave two outcomes. The rows that are made anew say what the worker's say: the outcome told first, however many files are kept; and a leg
// that is held for the contradiction is not finished by its first message.
func TestAContradictedLegIsRebuilt(t *testing.T) {
	w := newWorld(t)
	written, held := w.leg(w.store, base, 1, ""), w.leg(w.store, 1, 2, "")
	w.passes(w.start(), 5)
	w.written(written)
	keep := func(l store.Leg) {
		t.Helper()
		core := `{"another":"` + l.TxHash + `"}`
		file := []byte(`{"additions":[],"core":` + core + `,"format":"zkev-file/1","segments":[]}`)
		if err := errors.Join(w.store.PutFile(ctx, evidence.Hash(file), file), w.store.PutFile(ctx, evidence.Hash([]byte(core)), []byte(core))); err != nil {
			t.Fatal(err)
		}
	}
	keep(written)
	keep(held)
	first := w.state(held)
	stopped := first
	stopped.Phase, stopped.Hold, stopped.Evidence, stopped.File, stopped.Size, stopped.Final = store.Held, "contradiction", "", "", 0, false
	for _, s := range []store.State{first, stopped} {
		news, err := worker.News(ctx, w.store, held, s)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.store.SetState(ctx, held.Key, s, news...); err != nil {
			t.Fatal(err)
		}
	}
	was := w.state(written)
	was.Final = true
	lost := was
	lost.Tx, lost.Block = hexOf(77), 1
	if err := w.store.PutStates(ctx, map[store.Key]store.State{written.Key: lost}); err != nil {
		t.Fatal(err)
	}
	asked := 0
	got, err := rebuild.Rebuild(ctx, w.store, reader{w, []store.Leg{written, held}, &asked})
	if err != nil || got != (rebuild.Result{Finished: 1, Changed: 1, Open: 1}) {
		t.Errorf("%+v %v", got, err)
	}
	if is := w.state(written); is != was {
		t.Errorf("not what was told first:\n%+v\n%+v", is, was)
	}
	if is := w.state(held); is != stopped {
		t.Errorf("the contradiction is gone:\n%+v\n%+v", is, stopped)
	}
}
