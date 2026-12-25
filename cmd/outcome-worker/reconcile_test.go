package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// withBlocks is echo with the blocks that the evidence rests on.
type withBlocks struct{ echo }

func (v withBlocks) Verify(ctx context.Context, file []byte) ([]byte, error) {
	line, err := v.echo.Verify(ctx, file)
	if err != nil {
		return nil, err
	}
	var x map[string]any
	if err := json.Unmarshal(line, &x); err != nil {
		return nil, err
	}
	s := v.is()
	x["blocks"] = []any{map[string]any{"role": "the deciding block", "number": fmt.Sprint(s.Block), "hash": s.BlockHash, "basis": "caller", "level": 1}}
	return json.Marshal(x)
}

// A leg was written by a block that the chain does not have any more. The running program's own parts read the chain again, judge the leg without anything that
// was kept, and add what the chain says now.
func TestAWrittenLegIsJudgedAgain(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5))
	now := judged(t, d.must(simchain.Releases, ""), l) // what the chain says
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
	was.Phase, was.BlockHash, was.EntryHash, was.EntryTx = store.Written, common.Hash{7}.Hex(), "0x01", "0x02"
	was.Evidence, was.File = evidence.Hash([]byte("the core of before")), evidence.Hash(old)
	if err := errors.Join(s.AddLeg(ctx, l), s.PutFile(ctx, was.File, old), s.SetState(ctx, l.Key, was)); err != nil {
		t.Fatal(err)
	}
	r := reconciler(c, w, withBlocks{echo{l, func() store.State { return now }}}, s, t.Logf, 10*time.Millisecond)
	due, err := r.Pass(ctx)
	if err != nil || len(due) != 1 {
		t.Fatal(due, err)
	}
	if alarms, _ := s.Alarms(ctx); len(alarms) != 1 || !strings.HasPrefix(alarms[0].Kind, "block_replaced:84532") {
		t.Fatalf("%+v", alarms)
	}
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	lines, err := s.Corrections(ctx)
	if err != nil || len(lines) != 2 || lines[1].State == nil || lines[1].State.File != now.File || lines[1].Hash != now.BlockHash || lines[0].Found != now.BlockHash {
		t.Fatalf("%+v %v", lines, err)
	}
	if is, _ := s.State(ctx, l.Key); is != was {
		t.Fatalf("the leg has changed: %+v", is)
	}
	if _, err := s.Accepted(ctx, now.File); err != nil {
		t.Fatal(err)
	}
	// With a file whose core is to stay the same parts make what stands beside it again, and they do not ask on and on when the chain gives another outcome.
	file, err := s.File(ctx, now.File)
	if err != nil {
		t.Fatal(err)
	}
	if is, raw, err := r.Again(ctx, l, file); err != nil || is.Evidence != now.Evidence || string(raw) != string(file) {
		t.Fatalf("%+v %v", is, err)
	}
	if _, _, err := r.Again(ctx, l, []byte(strings.Replace(string(file), `"status":"executed"`, `"status":"not_executed"`, 1))); !errors.Is(err, worker.ErrCore) {
		t.Fatal(err)
	}
}
