package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		"no verifier":             {[]string{"run"}, func(c map[string]any) { c["writer"] = writer }, "separate verifier"},
		"a name nobody knows":     {[]string{"run"}, func(c map[string]any) { c["writer"], c["verifier"] = map[string]any{"acount": "x"}, "v" }, "config"},
		"a ruling, and no writer": {[]string{"rule"}, func(map[string]any) {}, "no writer"},
		"rule without a database": {[]string{"rule"}, func(c map[string]any) { c["writer"], c["verifier"] = writer, "v" }, "invalid URL"},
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
