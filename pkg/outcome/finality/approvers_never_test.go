package finality

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// dies is a separate verifier that gives no answer for as long as a file names an approver.
func (w *world) dies(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
	if strings.Contains(string(file), `"kind":"authority"`) {
		return nil, fmt.Errorf("the verifier gave no answer in 5m0s: %w", context.DeadlineExceeded)
	}
	return w.rests(ctx, file, l, s)
}

// A verifier that crashes or hangs over the approvers keeps no file from its finality.
func TestNoAnswerAboutTheApproversDoesNotStopFinality(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	k.Rests = w.dies
	for range 3 {
		w.pass(k)
	}
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != 3 {
		t.Fatalf("finality is held by the approvers: %+v %v", row, err)
	}
	if file := w.served(); bytes.Contains(file, []byte(`"kind":"authority"`)) || evidence.Hash(file) != row.File {
		t.Fatalf("served as %s: %s", row.File, file)
	}
}

// A kept file about whose approvers this build's verifier gives no answer goes on without them, and does not lose its level for a moment. It was not refused, so whoever
// kept its hash still gets it.
func TestAKeptFileWithNoAnswerAboutItsApproversKeepsItsLevel(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	for range 3 {
		w.pass(k)
	}
	was, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || was.Level != 3 {
		t.Fatal(was, err)
	}
	k = w.keeper("two")
	k.Rests = w.dies
	w.pass(k)
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != 3 || row.By != "two" || row.File == was.File {
		t.Fatalf("%+v %v", row, err)
	}
	if file := w.served(); bytes.Contains(file, []byte(`"kind":"authority"`)) || evidence.Hash(file) != row.File {
		t.Fatalf("served as %s: %s", row.File, file)
	}
	if _, err := w.store.Accepted(ctx, was.File); err != nil {
		t.Fatal("the file of before is gone, and nobody has refused it: ", err)
	}
}

// When there is no answer without the approvers either, the file stays what it was, and is asked about again.
func TestAVerifierThatIsAwayTakesNothingFromAKeptFile(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	for range 3 {
		w.pass(k)
	}
	was, _ := w.store.Finality(ctx, w.is.Evidence)
	k = w.keeper("two")
	k.Rests = func(context.Context, []byte, store.Leg, store.State) ([]worker.Rests, error) {
		return nil, errors.New("away")
	}
	for range 3 {
		w.pass(k)
	}
	if row, err := w.store.Finality(ctx, w.is.Evidence); err != nil || row.Level != 3 || row.File != was.File || row.By != "one" {
		t.Fatalf("%+v %v", row, err)
	}
	k.Rests = w.rests
	w.now = w.now.Add(longest)
	w.pass(k)
	if row, err := w.store.Finality(ctx, w.is.Evidence); err != nil || row.Level != 3 || row.File != was.File || row.By != "two" {
		t.Fatalf("%+v %v", row, err)
	}
}

// Approvers beside which the proofs of finality have no room go, and the proofs stay: all of them.
func TestApproversThatAreTooLargeDoNotStopFinality(t *testing.T) {
	w := begin(t)
	big := `{"format":"zkev-add/1","kind":"authority","x":"` + strings.Repeat("a", most) + `"},`
	w.own = bytes.Replace(w.own, []byte(`"additions":[`), []byte(`"additions":[`+big), 1)
	w.is.File = evidence.Hash(w.own)
	if err := errors.Join(w.store.PutFile(ctx, w.is.File, w.own), w.store.SetState(ctx, w.leg.Key, w.is)); err != nil {
		t.Fatal(err)
	}
	w.open[2], w.open[3] = true, true
	k := w.keeper("one")
	for range 6 {
		w.pass(k)
	}
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != 3 {
		t.Fatalf("finality is held by the size of the approvers: %+v %v", row, err)
	}
	file := w.served()
	_, others, final, err := open(file, w.is.Evidence)
	if err != nil || len(others) != 2 || len(final) != 4 || evidence.Hash(file) != row.File {
		t.Fatalf("%d other additions, %d proofs: %v", len(others), len(final), err)
	}
}

// A kept file whose approvers are refused is given to nobody any more, and the one in its place has the same level at once.
func TestAKeptFileWhoseApproversAreRefusedIsGivenToNobody(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	for range 3 {
		w.pass(k)
	}
	was, _ := w.store.Finality(ctx, w.is.Evidence)
	k = w.keeper("two")
	k.Rests = w.strict
	w.pass(k)
	if row, err := w.store.Finality(ctx, w.is.Evidence); err != nil || was.Level != 3 || row.Level != 3 || row.File == was.File {
		t.Fatalf("%+v %v", row, err)
	}
	if _, err := w.store.Accepted(ctx, was.File); !errors.Is(err, store.ErrAbsent) {
		t.Fatal("the refused file is still given: ", err)
	}
}
