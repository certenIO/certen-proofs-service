package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// asked is a store that says of which transactions the kept approvers were read.
type asked struct {
	*store.Memory
	of *[]string
}

func (s asked) Approval(ctx context.Context, tx string) ([]byte, error) {
	*s.of = append(*s.of, tx)
	return s.Memory.Approval(ctx, tx)
}

// A leg that is judged again takes along who approved it: that was kept when the nodes still had the state, and says nothing about the outcome.
func TestALegIsJudgedAgainWithItsKeptApprovers(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5))
	list := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"releaseList": list, "chains": []any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "pin": chain.Pin{Hash: d.s.BlockHash(0)},
		"providers": []chain.Provider{{Operator: "a", URL: d.nodes[0].URL}, {Operator: "b", URL: d.nodes[1].URL}}}}})
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	d.must(simchain.Releases, "")
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	var of []string
	s := asked{store.NewMemory(), &of}
	w, err := open(ctx, c, s, 0, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(s.AddLeg(ctx, l), s.PutApproval(ctx, l.TxHash, []byte(`{"kind":"authority"}`))); err != nil {
		t.Fatal(err)
	}
	r := reconciler(c, w, nil, s, t.Logf, 10*time.Millisecond)
	if _, _, err := r.Again(ctx, l, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(of, l.TxHash) {
		t.Fatalf("the kept approvers were not read: %v", of)
	}
}
