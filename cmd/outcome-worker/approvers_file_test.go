package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// The file that a new judgement gives names the approvers that were kept, under its own core.
func TestTheNewFileNamesTheKeptApprovers(t *testing.T) {
	s := simchain.Start(t, 84532)
	s.Until(simchain.RunCfdc, true)
	s.Finish()
	list := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"releaseList": list, "chains": []any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "pin": chain.Pin{Hash: s.BlockHash(0)},
		"providers": []chain.Provider{{Operator: "a", URL: s.Provider(1).URL}, {Operator: "b", URL: s.Provider(2).URL}}}}})
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	intent := s.Intents[8] // which RunCfdc ran
	in, err := accumulate.Open(intent)
	if err != nil {
		t.Fatal(err)
	}
	anchor := sha256.Sum256(append(in.TxHash[:len(in.TxHash):len(in.TxHash)], make([]byte, 32)...))
	l := store.Leg{Key: worker.Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: intent, Block: 1, Time: 1796859032,
		Receipt: accumulate.Receipt{Anchor: evidence.Hex(anchor[:]), Entries: []accumulate.Entry{{Hash: evidence.Hex(make([]byte, 32)), Right: true}}}}}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	kept := store.NewMemory()
	w, err := open(ctx, c, kept, 0, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	nobody := "0x" + strings.Repeat("0", 64)
	row := `{"accounts":[],"core":"` + nobody + `","format":"zkev-add/1","kind":"authority","roots":[]}` // as the capture keeps it, before the core has a name
	if err := errors.Join(kept.AddLeg(ctx, l), kept.PutApproval(ctx, l.TxHash, []byte(row))); err != nil {
		t.Fatal(err)
	}
	is, file, err := reconciler(c, w, nil, kept, t.Logf, 10*time.Millisecond).Again(ctx, l, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(row, nobody, is.Evidence, 1); bytes.Count(file, []byte(want)) != 1 || evidence.Hash(file) != is.File {
		t.Fatalf("the new file does not name them, under its own core %s: %.400s", is.Evidence, file)
	}
}

// twice is a verifier that crashes the first two times that it sees an approver, and then never again. After one crash the approvers stay: it is asked a second time.
type twice struct {
	worker.Verifier
	crashed *int
	last    *[]byte // about which it was asked
}

func (v twice) Verify(ctx context.Context, file []byte) ([]byte, error) {
	if *v.last = bytes.Clone(file); bytes.Contains(file, []byte(`"kind":"authority"`)) && *v.crashed < 2 {
		*v.crashed++
		return nil, errors.New("it ended with 134")
	}
	return v.Verifier.Verify(ctx, file)
}

// A person's ruling goes on when the verifier crashes over the approvers of the kept file, and from then on there is one file: its bytes and its name belong together, also
// when the verifier would take the other one a moment later.
func TestARulingNamesTheBytesThatWereTaken(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5))
	made := d.must(simchain.Releases, "")
	now := judged(t, made, l)
	bare, err := made.Store.File(context.Background(), now.File)
	if err != nil {
		t.Fatal(err)
	}
	with := bytes.Replace(bare, []byte(`{"additions":[`), []byte(`{"additions":[{"format":"zkev-add/1","kind":"authority"}`), 1)
	if !bytes.Contains(bare, []byte(`"additions":[]`)) {
		t.Fatalf("%.100s", bare)
	}
	now.File = evidence.Hash(with)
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
	old, was := []byte("the evidence of before"), now
	was.Phase, was.Tx, was.EntryHash, was.EntryTx = store.Written, "0x"+strings.Repeat("07", 32), "0x01", "0x02"
	was.Evidence, was.File = evidence.Hash([]byte("the core of before")), evidence.Hash(old)
	about, kind := worker.Contradiction(l.Key, was, now.Evidence)
	if err := errors.Join(s.AddLeg(ctx, l), s.PutFile(ctx, was.File, old), s.PutFile(ctx, now.File, with), s.SetState(ctx, l.Key, was), w.Trouble(ctx, about, kind, "x")); err != nil {
		t.Fatal(err)
	}
	crashed, last := 0, []byte(nil)
	v := twice{withBlocks{echo{l, func() store.State { return now }}}, &crashed, &last}
	if err := decide(ctx, c, s, v, l.Key, now.Evidence, "", "eva", "the first node lied", t.Logf); err != nil || crashed != 2 {
		t.Fatal("the ruling is held by the approvers: ", err)
	}
	if !bytes.Equal(last, bare) {
		t.Fatalf("the line rests on an answer about other bytes: %.100s", last)
	}
	lines, _ := s.Corrections(ctx)
	if len(lines) != 1 || lines[0].State == nil || lines[0].State.File != evidence.Hash(bare) {
		t.Fatalf("%+v", lines)
	}
	if file, err := s.Accepted(ctx, lines[0].State.File); err != nil || !bytes.Equal(file, bare) {
		t.Fatalf("the name gives other bytes: %.200s %v", file, err)
	}
}
