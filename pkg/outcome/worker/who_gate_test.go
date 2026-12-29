package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// When the file without the approvers gets no answer, or an unverifiable one, that is what the leg is held for: it is asked about again, not
// held for the approvers until another build.
func TestARefusalOfTheApproversNeverDecides(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	for name, x := range map[string]struct {
		bare func() ([]byte, error)
		hold string
	}{
		"no answer":    {func() ([]byte, error) { return nil, errors.New("timeout") }, crashed},
		"unverifiable": {func() ([]byte, error) { return []byte(`{"verdict":"unverifiable","reason":"segment_missing"}`), nil }, "evidence_unverifiable:segment_missing"},
	} {
		x1, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		x1.Capture = func(_ context.Context, want authority.Want, _ []authority.Head) ([]byte, error) {
			return []byte(`{"accounts":[],"core":"` + want.Core + `","format":"zkev-add/1","header":{"appHash":"0x00","aunts":[],"height":"1","steps":[]},"kind":"authority","roots":[]}`), nil
		}
		add(t, x1, l)
		x1.takeApprovers(context.Background(), l)
		x1.captured.Wait()
		judge(t, x1, l)
		_, _ = x1.Gate(context.Background(), verifier(func(file []byte) ([]byte, error) {
			if bytes.Contains(file, []byte(`"kind":"authority"`)) {
				return []byte(`{"verdict":"refused","reason":"authority_header"}`), nil
			}
			return x.bare()
		}), l)
		if s, _ := x1.Store.State(context.Background(), l.Key); s.Hold != x.hold {
			t.Errorf("%s: held for %q", name, s.Hold)
		}
	}
}

// Who approved never holds a payment: a file that the verifier takes only without it goes without it.
func TestAVerifierThatRefusesTheApproversDoesNotHoldTheLeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Capture = func(_ context.Context, want authority.Want, _ []authority.Head) ([]byte, error) {
		return []byte(`{"accounts":[],"core":"` + want.Core + `","format":"zkev-add/1","header":{"appHash":"0x00","aunts":[],"height":"1","steps":[]},"kind":"authority","roots":[]}`), nil
	}
	add(t, x, l)
	x.takeApprovers(context.Background(), l)
	x.captured.Wait()
	st := judge(t, x, l)
	before, _ := x.Store.State(context.Background(), l.Key)
	with, err := x.Store.File(context.Background(), before.File)
	if err != nil || !bytes.Contains(with, []byte(`"kind":"authority"`)) {
		t.Fatalf("the file names no approver: %v", err)
	}
	bare, ok := unapproved(with)
	if !ok || bytes.Contains(bare, []byte(`"kind":"authority"`)) {
		t.Fatal("the file without approvers")
	}
	// the verifier of the other test, which takes the file without them only
	good := func(file []byte) ([]byte, error) {
		if bytes.Contains(file, []byte(`"kind":"authority"`)) {
			return []byte(`{"verdict":"refused","reason":"authority_header"}`), nil
		}
		var f struct{ Core json.RawMessage }
		if err := json.Unmarshal(file, &f); err != nil {
			t.Fatal(err)
		}
		return json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
			"actionKey": map[string]any{"chainId": "84532", "kernel": l.Kernel, "kind": 1, "legIndex": l.Index, "txHash": l.TxHash},
			"outcome": map[string]any{"status": st.Status, "reason": nil, "leaf": st.Leaf, "authorization": st.Authorization, "transaction": st.Tx,
				"block": map[string]any{"hash": st.BlockHash, "number": fmt.Sprint(st.Block), "timestamp": fmt.Sprint(st.Time)}},
			"effects": map[string]any{"declaration": nil, "verdict": st.Effect, "which": []int{}, "why": nil}})
	}
	if v, err := x.Gate(context.Background(), verifier(good), l); err != nil || v == nil {
		t.Fatal("the leg is held for its approvers: ", err)
	}
	s, _ := x.Store.State(context.Background(), l.Key)
	if file, err := x.Store.File(context.Background(), s.File); err != nil || s.Phase != store.Verified || !bytes.Equal(file, bare) {
		t.Fatalf("%+v %v", s, err)
	}
}
