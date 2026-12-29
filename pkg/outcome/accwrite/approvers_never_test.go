package accwrite

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rebuild"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const approval = `{"format":"zkev-add/1","kind":"authority"}`

func names(file []byte) bool { return bytes.Contains(file, []byte(`"kind":"authority"`)) }

// approved puts an approver into the file of a leg, and gives the file without him.
func (w *world) approved(l store.Leg) (bare []byte) {
	w.t.Helper()
	s := w.state(l)
	bare, err := w.store.File(ctx, s.File)
	if err != nil {
		w.t.Fatal(err)
	}
	with := bytes.Replace(bare, []byte(`],"core"`), []byte(`,`+approval+`],"core"`), 1)
	s.File = evidence.Hash(with)
	if err := errors.Join(w.store.PutFile(ctx, s.File, with), w.store.SetState(ctx, l.Key, s)); err != nil {
		w.t.Fatal(err)
	}
	w.outcome[l.Key] = s
	return bare
}

// silent is a verifier that hangs over approvers until its time is over.
func silent(file []byte, _ store.Key) error {
	if names(file) {
		return fmt.Errorf("no answer in 5m0s: %w", context.DeadlineExceeded)
	}
	return nil
}

// A corrected outcome is written also when the verifier gives no answer about its approvers.
func TestACorrectionIsWrittenWithoutAnAnswerAboutItsApprovers(t *testing.T) {
	w := newWorld(t)
	w.fix = true
	l := w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 5)
	w.written(l)
	core := `{"leg":1,"now":9}`
	is := w.outcome[l.Key]
	is.Phase, is.Status, is.Reason, is.Authorization, is.Effect, is.Tx = store.Verified, "not_executed", "window_passed", "not_proven_on_chain", "not_executed", ""
	is.Block, is.BlockHash, is.Evidence, is.Size = 9, hexOf(9), evidence.Hash([]byte(core)), len(core)
	file := []byte(`{"additions":[{"core":"` + is.Evidence + `","kind":"state"},` + approval + `],"core":` + core + `,"format":"zkev-file/1","segments":[]}`)
	is.File = evidence.Hash(file)
	w.now[is.Evidence], w.verify = is, silent
	if err := errors.Join(w.store.PutFile(ctx, is.File, file), w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: 77, Hash: w.state(l).BlockHash, Found: hexOf(9)}),
		w.store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: 9, Hash: is.BlockHash, State: &is, Blocks: []store.Block{{Hash: is.BlockHash, Number: "9"}}})); err != nil {
		t.Fatal(err)
	}
	w.passes(x, 5)
	if !strings.HasSuffix(w.chain(l), "= "+is.Evidence[:8]) || w.l.submitted != 2 {
		t.Fatalf("the account says %s\n%s", w.chain(l), strings.Join(w.heard, "\n"))
	}
}

// Rows that were lost come back also when the verifier does not take the approvers of the kept files. They name the file without them, which is in the store, and a second
// run finds nothing to change.
func TestRowsAreRebuiltWithoutTheirApprovers(t *testing.T) {
	for name, no := range map[string]error{"no answer": errors.New("it crashed"), "refused": nil} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			l := w.leg(w.store, base, 1, "")
			bare := w.approved(l)
			x := w.start()
			w.passes(x, 5)
			before := w.state(l)
			if with, _ := w.store.File(ctx, before.File); before.Phase != store.Written || !names(with) {
				t.Fatalf("%+v %s", before, with)
			}
			lost := store.State{Phase: store.Verified, Status: "not_executed", Reason: "epoch_moved", File: before.File, Evidence: before.Evidence, Size: 1}
			if err := w.store.PutStates(ctx, map[store.Key]store.State{l.Key: lost}); err != nil {
				t.Fatal(err)
			}
			v := verifying(func(file []byte) ([]byte, error) {
				if names(file) {
					return []byte(`{"verdict":"refused","reason":"authority_header"}`), no
				}
				return honest{w, l}.Verify(ctx, file)
			})
			if got, err := rebuild.Rebuild(ctx, w.store, v); err != nil || got != (rebuild.Result{Finished: 1, Changed: 1}) {
				t.Fatalf("the rebuild is held by the approvers: %+v %v", got, err)
			}
			want := before
			want.File, want.Final = evidence.Hash(bare), true
			if is := w.state(l); is != want {
				t.Errorf("\n%+v\n%+v", is, want)
			}
			if file, err := w.store.File(ctx, want.File); err != nil || !bytes.Equal(file, bare) {
				t.Errorf("the row names a file that is not kept: %s %v", file, err)
			}
			if got, err := rebuild.Rebuild(ctx, w.store, v); err != nil || got != (rebuild.Result{Finished: 1}) {
				t.Fatalf("a second time: %+v %v", got, err)
			}
		})
	}
}

type verifying func(file []byte) ([]byte, error)

func (f verifying) Verify(_ context.Context, file []byte) ([]byte, error) { return f(file) }

// The evidence behind another entry counts for a ruling also when the verifier does not take its approvers: they neither stop the ruling nor make a right entry wrong.
func TestARulingOnAnEntryDoesNotHangOnItsApprovers(t *testing.T) {
	for name, no := range map[string]error{"no answer": errors.New("it crashed"), "refused": nil} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			l := w.leg(w.store, base, 1, "")
			theirs := []byte(`{"additions":[` + approval + `],"core":{"their":1},"format":"zkev-file/1","segments":[]}`)
			core1 := evidence.Hash([]byte(`{"their":1}`))
			tx := w.l.plant(t, keyOf(3), pageURL, other(t, w, l, func(m map[string]any) {
				core(m, "evidence")["sha256"], core(m, "evidence")["location"] = core1, "zkev/1/"+core1[2:]
			}))
			x := w.start()
			w.passes(x, 2)
			_ = w.store.SetState(ctx, l.Key, w.outcome[l.Key])
			w.passes(x, 25)
			v := verifying(func(file []byte) ([]byte, error) {
				if names(file) {
					return []byte(`{"verdict":"refused","reason":"authority_header"}`), no
				}
				return honest{w, l}.Verify(ctx, file)
			})
			say := func(word string) error {
				return x.Rule(ctx, store.Ruling{Key: l.Key, EntryTx: tx, Ruling: word, Operator: "o", Reason: "r"}, v, theirs)
			}
			well := v
			for what, bad := range map[string]verifying{"no answer": func([]byte) ([]byte, error) { return nil, errors.New("away") }, "no JSON": func([]byte) ([]byte, error) { return []byte("x"), nil }} {
				v = bad
				for _, word := range []string{store.EntryWrong, store.SameOutcome} {
					if err := say(word); err == nil {
						t.Fatalf("%s: the entry is called %s, and nobody has judged its evidence", what, word)
					}
				}
			}
			v = well
			if err := say(store.EntryWrong); err == nil || !strings.Contains(err.Error(), "not wrong") {
				t.Fatal("a right entry is called wrong for its approvers: ", err)
			}
			if err := say(store.SameOutcome); err != nil {
				t.Fatal("the ruling is held by the approvers: ", err)
			}
		})
	}
}

// A verifier that hangs over every file of one leg has two of its times for that leg, and then the others have their turn. The leg is not refused: it is asked about again.
func TestTheOtherLegsGoOnWhenTheVerifierHangsOverOne(t *testing.T) {
	w := newWorld(t)
	hangs, one, two := w.leg(w.store, base, 1, ""), w.leg(w.store, base, 2, ""), w.leg(w.store, base, 3, "")
	for _, l := range []store.Leg{hangs, one, two} {
		w.approved(l)
	}
	const patience = 50 * time.Millisecond
	var mu sync.Mutex
	var asked []store.Key
	at := time.Unix(1_800_000_000, 0)
	well := false
	legs := []store.Leg{hangs, one, two}
	v := verifying(func(file []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		i := slices.IndexFunc(legs, func(l store.Leg) bool { return bytes.Contains(file, []byte(w.outcome[l.Key].Evidence)) })
		if asked = append(asked, legs[i].Key); i == 0 && !well {
			time.Sleep(patience)
			return nil, fmt.Errorf("no answer in %s: %w", patience, context.DeadlineExceeded)
		}
		return honest{w, legs[i]}.Verify(ctx, file)
	})
	gate := &worker.Worker{Store: w.store, Log: func(string, ...any) {}, Build: "test", Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return at }}
	running, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { defer close(ended); gate.Gates(running, v, time.Millisecond) }()
	defer func() { stop(); <-ended }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("not yet: ", what)
			}
		}
	}
	is := func(l store.Leg) store.State { s, _ := w.store.State(ctx, l.Key); return s }
	until("the others are verified", func() bool {
		return is(one).Phase == store.Verified && is(two).Phase == store.Verified && is(hangs).Hold != ""
	})
	mu.Lock()
	n := 0
	for _, k := range asked {
		if k == hangs.Key {
			n++
		}
	}
	well, at = true, at.Add(11*time.Minute)
	mu.Unlock()
	if s := is(hangs); n != 2 || s.Hold != "verifier_crashed" || s.Refused != "" {
		t.Fatalf("asked %d times: %+v", n, s)
	}
	until("it is asked about again", func() bool { return is(hangs).Phase == store.Verified })
}
