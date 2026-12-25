package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A written leg names another transaction than the chain gives, for the very block that is on the chain. The running program's own parts judge it again, for a later
// block was replaced, the verifier confirms the new file, and still nothing is corrected.
func TestAWrittenLegIsNotCorrectedByTheSameBlock(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5))
	now := judged(t, d.must(simchain.Releases, ""), l)
	if now.Phase != store.Built {
		t.Fatalf("%+v", now)
	}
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
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	s := store.NewMemory()
	w, err := open(ctx, c, s, 0, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	old := []byte("the evidence of before")
	was := now
	was.Phase, was.Tx, was.EntryHash, was.EntryTx = store.Written, common.Hash{7}.Hex(), "0x01", "0x02"
	was.Evidence, was.File = evidence.Hash([]byte("the core of before")), evidence.Hash(old)
	if err := errors.Join(s.AddLeg(ctx, l), s.PutFile(ctx, was.File, old), s.SetState(ctx, l.Key, was),
		s.SetFinality(ctx, store.Finality{Core: was.Evidence, Level: 1, Blocks: []store.Block{{Hash: common.Hash{8}.Hex(), Number: "1"}}})); err != nil {
		t.Fatal(err)
	}
	r := reconciler(c, w, withBlocks{echo{l, func() store.State { return now }}}, s, t.Logf, 10*time.Millisecond)
	due, err := r.Pass(ctx)
	if err != nil || len(due) != 1 {
		t.Fatal(due, err)
	}
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	if lines, err := s.Corrections(ctx); err != nil || len(lines) != 1 || lines[0].About != store.Replaced {
		t.Fatalf("%+v %v", lines, err)
	}
	if is, _ := s.State(ctx, l.Key); is != was {
		t.Fatalf("the leg has changed: %+v", is)
	}
	if said, _ := s.Pushes(ctx, l.Key); len(said) != 0 {
		t.Fatalf("%+v", said)
	}
	if _, err := s.File(ctx, now.File); err != nil {
		t.Fatal("the second file is not kept: ", err)
	}
	report, err := w.Report(ctx)
	if err != nil || !strings.Contains(string(report), `: contradiction":["urgent"`) || strings.Contains(string(report), "corrected_outcome") {
		t.Fatal(string(report), err)
	}
	if due, err := r.Pass(ctx); err != nil || len(due) != 0 {
		t.Fatal("it is judged again and again: ", due, err)
	}

	// A person says by the command which one holds. The gateway hears that it is corrected and that no block was replaced, and the running worker goes on by it.
	v := withBlocks{echo{l, func() store.State { return now }}}
	if err := decide(ctx, c, s, v, l.Key, evidence.Hash([]byte("something else")), "", "eva", "the first node lied", t.Logf); err == nil {
		t.Fatal("evidence of which nobody has heard")
	}
	if err := decide(ctx, c, s, v, l.Key, now.Evidence, "", "", "", t.Logf); err == nil {
		t.Fatal("nobody says so")
	}
	if err := decide(ctx, c, s, v, l.Key, now.Evidence, "", "eva", "the first node lied", t.Logf); err != nil {
		t.Fatal(err)
	}
	if err := decide(ctx, c, s, v, l.Key, now.Evidence, was.Evidence, "eva", "the first node lied", t.Logf); err == nil {
		t.Fatal("a ruling against evidence that contradicts nothing")
	}
	if err := decide(ctx, c, s, v, l.Key, now.Evidence, "", "eva", "the first node lied", t.Logf); err != nil { // once more, and nothing is added
		t.Fatal(err)
	}
	lines, _ := s.Corrections(ctx)
	said, _ := s.Pushes(ctx, l.Key)
	if len(lines) != 2 || !lines[1].Ruled() || lines[1].Operator != "eva" || lines[1].State.Evidence != now.Evidence || len(said) != 1 {
		t.Fatalf("%+v %+v", lines, said)
	}
	var m struct {
		Phase, EvidenceSha256 string
		Version               int
		Was                   struct{ EvidenceSha256 string }
		ReplacedBlock         struct {
			Number          uint64
			Hash, FoundHash string
		}
	}
	if err := json.Unmarshal(said[0].Body, &m); err != nil || m.Phase != "corrected" || m.Version != 2 || "0x"+m.EvidenceSha256 != now.Evidence || "0x"+m.Was.EvidenceSha256 != was.Evidence ||
		m.ReplacedBlock.Number != was.Block || m.ReplacedBlock.Hash != was.BlockHash || m.ReplacedBlock.FoundHash != was.BlockHash {
		t.Fatalf("%s %v", said[0].Body, err)
	}
	if report, err = w.Report(ctx); err != nil || strings.Contains(string(report), `: contradiction"`) || !strings.Contains(string(report), "corrected_outcome") {
		t.Fatal(string(report), err)
	}
	if due, err := r.Pass(ctx); err != nil || len(due) != 0 {
		t.Fatal(due, err)
	}
}
