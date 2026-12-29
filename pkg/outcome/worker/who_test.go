package worker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Who approved is read once, under the header after the payment's block, kept, and put under the name of the core. A node that fails is asked
// a few times and no more.
func TestApproversAreReadAtTheFirstSightAndKept(t *testing.T) {
	s := store.NewMemory()
	now := time.Unix(1_800_000_000, 0)
	asked := 0
	fail := false
	w := &Worker{Store: s, Now: func() time.Time { return now }, Capture: func(_ context.Context, want authority.Want, heads []authority.Head) ([]byte, error) {
		asked++
		if fail {
			return nil, errors.New("the node keeps no such state")
		}
		if len(heads) != 1 || heads[0].Height != want.Block+1 || heads[0].Hash != ([32]byte{}) {
			t.Errorf("asked under %+v for block %d", heads, want.Block)
		}
		return []byte(`{"accounts":[],"core":"` + want.Core + `"}`), nil
	}}
	leg := legOf(t, anIntent(), cfdcTime, nil)
	leg.Record.Block = 7
	for range 3 {
		w.takeApprovers(context.Background(), leg)
		w.captured.Wait()
		now = now.Add(captureMost)
	}
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	core := "0x" + strings.Repeat("ab", 32)
	p := &pass{w: w, leg: leg}
	if got := string(p.whoApproved(context.Background(), core)); got != `{"accounts":[],"core":"`+core+`"}` {
		t.Fatalf("the file takes %q", got)
	}
	other := leg
	other.TxHash, fail, asked = "0x"+strings.Repeat("cd", 32), true, 0
	for range captureTries + 20 {
		w.takeApprovers(context.Background(), other)
		w.captured.Wait()
		now = now.Add(captureMost)
	}
	if asked != captureTries || (&pass{w: w, leg: other}).whoApproved(context.Background(), core) != nil {
		t.Fatalf("a node that fails was asked %d times", asked)
	}
}
