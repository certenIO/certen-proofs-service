package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The writer's part of the config, before anything is dialled. Without it the config is what it was.
func TestWriterInTheConfig(t *testing.T) {
	dir := t.TempDir()
	writer := map[string]any{"account": "acc://a.acme/x", "page": "acc://a.acme/book/1", "keyFile": "k", "chains": []int{84532}}
	for name, x := range map[string]struct {
		command []string
		edit    func(c map[string]any)
		want    string
	}{
		"no verifier":                     {[]string{"run"}, func(c map[string]any) { c["writer"] = writer }, "separate verifier"},
		"a name nobody knows":             {[]string{"run"}, func(c map[string]any) { c["writer"], c["verifier"] = map[string]any{"acount": "x"}, "v" }, "config"},
		"a ruling, and no writer":         {[]string{"rule"}, func(map[string]any) {}, "no writer"},
		"which evidence, and no verifier": {[]string{"rule", "--ruling", "evidence_holds", "--holds", "0xab"}, func(map[string]any) {}, "wants --holds and no entry, and the separate verifier"},
		"which evidence, and none named":  {[]string{"rule", "--ruling", "evidence_holds"}, func(c map[string]any) { c["verifier"] = "v" }, "wants --holds"},
		"evidence for an entry's ruling":  {[]string{"rule", "--ruling", "entry_wrong", "--holds", "0xab"}, func(c map[string]any) { c["verifier"] = "v" }, "wants --holds"},
		"which evidence, no database":     {[]string{"rule", "--ruling", "evidence_holds", "--holds", "0xab"}, func(c map[string]any) { c["verifier"] = "v" }, "OUTCOME_DATABASE_URL cannot be read"},
		"rule without a database":         {[]string{"rule"}, func(c map[string]any) { c["writer"], c["verifier"] = writer, "v" }, "OUTCOME_DATABASE_URL cannot be read"},
		"rebuild without its flag":        {[]string{"rebuild"}, func(c map[string]any) { c["verifier"] = "v" }, "--from-genesis"},
		"rebuild, and no verifier":        {[]string{"rebuild", "--from-genesis"}, func(map[string]any) {}, "separate verifier"},
		"rebuild, and no database":        {[]string{"rebuild", "--from-genesis"}, func(c map[string]any) { c["verifier"] = "v" }, "OUTCOME_DATABASE_URL cannot be read"},
	} {
		c := map[string]any{"releaseList": "l", "accumulate": []any{}, "chains": []any{}}
		x.edit(c)
		raw, _ := json.Marshal(c)
		f := filepath.Join(dir, "c.json")
		if err := os.WriteFile(f, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OUTCOME_DATABASE_URL", "postgres://%zz")
		err := command(context.Background(), append(x.command, "--config", f), &bytes.Buffer{}, 0)
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The command makes a lost row anew by the verifier's own program, and says so; without the file it says what is missing.
func TestRebuild(t *testing.T) {
	ctx, dir, s := context.Background(), t.TempDir(), store.NewMemory()
	list := filepath.Join(dir, "list.json")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	c := Config{ReleaseList: list, Verifier: self}
	l := built(t, s)
	was, _ := s.State(ctx, l.Key)
	was.Final, was.Phase = true, store.Verified
	lost := was
	lost.Status, lost.Tx, lost.Block = "not_executed", "", 1
	if err := s.PutStates(ctx, map[store.Key]store.State{l.Key: lost}); err != nil {
		t.Fatal(err)
	}
	var said string
	if err := rows(ctx, c, s, func(f string, a ...any) { said = fmt.Sprintf(f, a...) }); err != nil || !strings.HasPrefix(said, "1 finished legs, 1 of their rows") {
		t.Fatal(said, err)
	}
	if is, _ := s.State(ctx, l.Key); is != was {
		t.Errorf("%+v\n%+v", is, was)
	}
	lost.Evidence = "0x" + strings.Repeat("7", 64)
	if err := s.PutStates(ctx, map[store.Key]store.State{l.Key: lost}); err != nil {
		t.Fatal(err)
	}
	if err := rows(ctx, c, s, t.Logf); err == nil || !strings.Contains(err.Error(), "there is no file with the evidence "+lost.Evidence) {
		t.Error(err)
	}
}
