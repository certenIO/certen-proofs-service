package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// zkev is a file with a core and its hash, and the same file without who approved it. more makes two files of one core.
func zkev(core, more string) (name, with, bare string) {
	const file = `{"additions":[%s],"core":%s,"format":"zkev-file/1","segments":[%s]}`
	return evidence.Hash([]byte(core)), fmt.Sprintf(file, `{"format":"zkev-add/1","kind":"authority"}`, core, more), fmt.Sprintf(file, "", core, more)
}

// without is a separate verifier that says no about every file that names an approver.
func without(r *Reconciler, no error) {
	rests := r.Rests
	r.Rests = func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
		if strings.Contains(string(file), `"kind":"authority"`) {
			return nil, no
		}
		return rests(ctx, file, l, s)
	}
}

// keeps checks that a line names the file without approvers, and that this name gives those bytes.
func (w *world) keeps(c store.Correction, bare string) {
	w.t.Helper()
	if c.State == nil || c.State.File != evidence.Hash([]byte(bare)) {
		w.t.Fatalf("the line names another file than the one that the verifier took: %+v", c.State)
	}
	if got, err := w.store.Accepted(ctx, c.State.File); err != nil || string(got) != bare {
		w.t.Fatalf("%s is not what the line names: %v", got, err)
	}
}

var (
	refused = fmt.Errorf("%w: refused authority_header", worker.ErrOther)
	silent  = fmt.Errorf("no answer in 5m0s: %w", context.DeadlineExceeded)
)

// A verifier that crashes or hangs over the approvers stops no correction.
func TestNoAnswerAboutTheApproversDoesNotStopACorrection(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	without(r, silent)
	w.branch[9], w.branch[11] = "b", "b"
	due := w.pass(r, 1)
	is, _ := w.file("not_executed", 11)
	name, with, bare := zkev(`{"a":1}`, "")
	is.Evidence, is.File = name, evidence.Hash([]byte(with))
	w.again = func() (store.State, []byte, error) { return is, []byte(with), nil }
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	w.keeps(w.lines("block_replaced 9", "outcome 11")[1], bare)
}

// When the time of the judgement is over, nobody is asked a second time.
func TestAfterTheEndNobodyIsAskedAgain(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	running, stop := context.WithCancel(ctx)
	asked := 0
	r.Rests = func(context.Context, []byte, store.Leg, store.State) ([]worker.Rests, error) {
		asked++
		stop()
		return nil, errors.New("killed")
	}
	is, _ := w.file("executed", 9)
	_, with, _ := zkev(`{"a":1}`, "")
	if _, _, err := r.outcome(running, w.leg, is, []byte(with), false); err == nil || asked != 1 {
		t.Fatal(asked, err)
	}
}

// A person rules for the evidence of a second judgement whose approvers the verifier does not take: the line names the file without them, and that is kept.
func TestARulingKeepsTheFileThatItNames(t *testing.T) {
	for _, no := range []error{refused, silent} {
		w, r, due := later(t)
		without(r, no)
		name, with, bare := zkev(`{"b":2}`, "")
		is := w.own
		is.Phase, is.EntryHash, is.EntryTx, is.Evidence, is.File = store.Built, "", "", name, evidence.Hash([]byte(with))
		w.again = func() (store.State, []byte, error) { return is, []byte(with), nil }
		if err := errors.Join(r.Judge(ctx, due), w.say(r, name)); err != nil {
			t.Fatal(err)
		}
		lines := w.lines("block_replaced 20", "outcome 9")
		w.keeps(lines[1], bare)
		if lines[1].State.Evidence != name || !lines[1].Ruled() {
			t.Fatalf("%+v", lines[1])
		}
	}
}

// A person has decided for the first outcome, whose approvers the verifier does not take. The line names the file without them; also when the file rests on a block that
// is gone and is made again, and the new one names them too.
func TestTheOutcomeThatHoldsNamesTheFileThatWasTaken(t *testing.T) {
	for _, gone := range []bool{false, true} {
		for _, no := range []error{refused, silent} {
			w := begin(t)
			name, first, firstBare := zkev(`{"a":1}`, "")
			_, fresh, freshBare := zkev(`{"a":1}`, `"0x01"`)
			w.own.Evidence, w.own.File = name, evidence.Hash([]byte(first))
			other := w.hash(20)
			w.branch[20] = "b"
			if err := errors.Join(w.store.PutFile(ctx, w.own.File, []byte(first)), w.store.SetState(ctx, w.leg.Key, w.own),
				w.store.SetFinality(ctx, store.Finality{Core: name, Level: 1, Blocks: []store.Block{{Hash: w.hash(9), Number: "9"}, {Hash: other, Number: "20"}}})); err != nil {
				t.Fatal(err)
			}
			decides := worker.Rests{Number: "9", Hash: w.hash(9), Role: "the deciding block"}
			later := worker.Rests{Number: "20", Hash: w.hash(20), Role: "the state"}
			if w.files = map[string][]worker.Rests{evidence.Hash([]byte(freshBare)): {decides, later}}; gone {
				later.Hash = other
			}
			w.files[evidence.Hash([]byte(firstBare))] = []worker.Rests{decides, later}
			second := w.gives("x", another)
			away := errors.New("away")
			w.anew = func(keep []byte) (store.State, []byte, error) {
				if string(keep) != firstBare {
					t.Errorf("made again from %s, which is not the file that was taken", keep)
				}
				is := w.own
				is.Phase, is.EntryHash, is.EntryTx, is.File = store.Built, "", "", evidence.Hash([]byte(fresh))
				return is, []byte(fresh), away
			}
			r := w.reconciler()
			without(r, no)
			due := w.pass(r, 1)[0]
			about, _ := worker.Contradiction(w.leg.Key, w.own, second.Evidence)
			if err := errors.Join(r.Judge(ctx, due), w.store.CloseAlarm(ctx, about, "me", "a node lied", false), r.Judge(ctx, due)); err != nil {
				t.Fatal(err)
			}
			if gone {
				w.keeps(w.lines("block_replaced 20", "outcome 9")[1], firstBare) // while it cannot be made again
				r, away = w.reconciler(), nil
				without(r, no)
				if err := r.Judge(ctx, w.pass(r, 1)[0]); err != nil {
					t.Fatal(err)
				}
				w.keeps(w.lines("block_replaced 20", "outcome 9", "outcome 9")[2], freshBare)
				continue
			}
			w.keeps(w.lines("block_replaced 20", "outcome 9")[1], firstBare)
		}
	}
}

// New evidence that rests on a block that the chain has replaced again makes no line by itself. A person may decide for it, and then the line says that the block is gone.
func TestAnOutcomeOnAReplacedBlockNeedsAPerson(t *testing.T) {
	w := begin(t)
	is, raw := w.file("executed", 9)
	w.files = map[string][]worker.Rests{is.File: {{Number: "9", Hash: w.hash(9), Role: "the deciding block"}, {Number: "20", Hash: w.hash(20), Role: "the state"}}}
	r := w.reconciler()
	if c, _, err := r.outcome(ctx, w.leg, is, raw, false); err != nil || len(c.Blocks) != 2 || c.Blocks[0].Gone || c.Blocks[1].Gone {
		t.Fatalf("%+v %v", c, err)
	}
	w.branch[20] = "b"
	if c, _, err := r.outcome(ctx, w.leg, is, raw, false); err == nil {
		t.Fatalf("it holds, on a block that is gone: %+v", c)
	}
	if c, _, err := r.outcome(ctx, w.leg, is, raw, true); err != nil || len(c.Blocks) != 2 || c.Blocks[0].Gone || !c.Blocks[1].Gone {
		t.Fatalf("%+v %v", c, err)
	}
}
