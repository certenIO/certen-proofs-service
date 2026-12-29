package reconcile

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// A corrected outcome whose file names approvers that the verifier refuses counts by the file without them.
func TestARefusalOfTheApproversDoesNotStopACorrection(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	rests := r.Rests
	r.Rests = func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
		if strings.Contains(string(file), `"kind":"authority"`) {
			return nil, fmt.Errorf("%w: refused authority_header", worker.ErrOther)
		}
		return rests(ctx, file, l, s)
	}
	w.branch[9], w.branch[11] = "b", "b"
	due := w.pass(r, 1)
	is, _ := w.file("not_executed", 11)
	raw := []byte(`{"additions":[{"format":"zkev-add/1","kind":"authority"}],"core":{"a":1},"format":"zkev-file/1","segments":[]}`)
	bare := []byte(`{"additions":[],"core":{"a":1},"format":"zkev-file/1","segments":[]}`)
	is.Evidence, is.File = evidence.Hash([]byte(`{"a":1}`)), evidence.Hash(raw)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	x := w.lines("block_replaced 9", "outcome 11")[1]
	if x.State == nil || x.State.File != evidence.Hash(bare) {
		t.Fatalf("%+v", x.State)
	}
	if got, err := w.store.Accepted(ctx, x.State.File); err != nil || string(got) != string(bare) {
		t.Fatal(string(got), err)
	}
}
