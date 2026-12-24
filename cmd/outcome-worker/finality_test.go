package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	final "github.com/certen/proofs-service/pkg/outcome/finality"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A finished leg is taken up by the finality part of the running program, and somebody watches each chain by its measured bound.
func TestRunBringsFinality(t *testing.T) {
	dir := t.TempDir()
	list, self := filepath.Join(dir, "list.json"), filepath.Join(dir, "verifier")
	for name, raw := range map[string][]byte{list: simchain.Releases, self: []byte("no program")} {
		if err := os.WriteFile(name, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := Config{ReleaseList: list, Verifier: self, Accumulate: []accumulate.Node{{Operator: "a", API: "http://127.0.0.1:1/v3"}, {Operator: "b", API: "http://127.0.0.2:1/v3"}}}
	chainAway(t, &c)
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	for _, hours := range []*uint32{nil, new(uint32)} {
		c.Chains[0].FinalityHours = hours
		w, err := open(ctx, c, store.NewMemory(), 0, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		if got := w.Chains[84532].FinalityWithin; hours == nil && got != final.Bounds[84532] || hours != nil && got != 0 {
			t.Errorf("hours %v: %s", hours, got)
		}
	}
	c.Chains[0].FinalityHours = nil

	s := store.NewMemory()
	l := built(t, s)
	is, _ := s.State(ctx, l.Key)
	is.Phase = store.Verified
	raw, err := s.File(ctx, is.File)
	if err != nil {
		t.Fatal(err)
	}
	is.EntryTx, is.EntryHash, is.Phase = "0x01", "0x02", store.Written // nothing else works on it
	if err := s.SetState(ctx, l.Key, is); err != nil {
		t.Fatal(err)
	}
	c.Finality = &final.Config{L1Archive: []string{"http://127.0.0.1:1"}, L1RPC: []string{"http://127.0.0.1:1"}}
	var out lockedBuffer
	done := make(chan error)
	running, end := context.WithCancel(ctx)
	go func() { done <- run(running, c, s, &out, 10*time.Millisecond) }()
	for ctx.Err() == nil && !strings.Contains(out.String(), "finality of leg") { // this verifier cannot run, and that is said
		time.Sleep(10 * time.Millisecond)
	}
	end()
	if err := <-done; err != nil && running.Err() == nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal(out.String())
	}
	if again, _ := s.File(context.Background(), is.File); string(again) != string(raw) {
		t.Fatal("the leg's file has changed")
	}
	// without an archive node it does not start
	c.Finality = &final.Config{}
	if err := run(ctx, c, s, &out, 10*time.Millisecond); err == nil || !strings.Contains(err.Error(), "l1Archive") {
		t.Fatal(err)
	}
}
