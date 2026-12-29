package finality

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const approval = `{"format":"zkev-add/1","kind":"authority"},`

// named is a world whose leg's own file names who approved it.
func named(t *testing.T) *world {
	w := begin(t)
	w.own = bytes.Replace(w.own, []byte(`"additions":[`), []byte(`"additions":[`+approval), 1)
	w.is.File = evidence.Hash(w.own)
	for _, err := range []error{w.store.PutFile(ctx, w.is.File, w.own), w.store.SetState(ctx, w.leg.Key, w.is)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	w.open[2], w.open[3] = true, true
	return w
}

// strict is a separate verifier that takes no file that names an approver.
func (w *world) strict(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
	if strings.Contains(string(file), `"kind":"authority"`) {
		return nil, fmt.Errorf("%w: refused authority_header", worker.ErrOther)
	}
	return w.rests(ctx, file, l, s)
}

func (w *world) served() []byte {
	w.t.Helper()
	hash, err := w.store.Whole(ctx, w.is.Evidence)
	if err != nil {
		w.t.Fatal(err)
	}
	file, err := w.store.File(ctx, hash)
	if err != nil {
		w.t.Fatal(err)
	}
	return file
}

// Who approved never keeps a file from its finality: what the verifier takes only without it goes without.
func TestARefusalOfTheApproversDoesNotStopFinality(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	k.Rests = w.strict
	for range 3 {
		w.pass(k)
	}
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != 3 {
		t.Fatalf("%+v %v", row, err)
	}
	if file := w.served(); bytes.Contains(file, []byte(`"kind":"authority"`)) {
		t.Fatalf("the served file is one that the verifier refuses: %s", file)
	}
}

// A kept file of an earlier build, whose approvers this one's verifier refuses, is made again without them.
func TestAKeptFileWhoseApproversAreRefusedNowIsMadeAgain(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	for range 3 {
		w.pass(k)
	}
	if !bytes.Contains(w.served(), []byte(`"kind":"authority"`)) {
		t.Fatal("the file of the first build names no approver")
	}
	k = w.keeper("two")
	k.Rests = w.strict
	for range 4 {
		w.pass(k)
	}
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != 3 || row.By != "two" {
		t.Fatalf("%+v %v", row, err)
	}
	if file := w.served(); bytes.Contains(file, []byte(`"kind":"authority"`)) {
		t.Fatalf("still served with approvers: %s", file)
	}
}
