package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// node answers as Kermit did about the intent cfdc0555.
func node(t *testing.T) string {
	raw, err := os.ReadFile("../../pkg/outcome/accumulate/testdata/kermit.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Message json.RawMessage
		Entry   json.RawMessage
		Commits map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := all[0].Commits[r.URL.Query().Get("height")]
		if r.Method == http.MethodPost {
			var q struct {
				Params struct{ Query map[string]any }
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			result := all[0].Message
			if q.Params.Query["queryType"] == "chain" {
				result = all[0].Entry
			}
			answer, _ = json.Marshal(map[string]json.RawMessage{"result": result})
		}
		_, _ = w.Write(answer)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The command does one leg from the Accumulate nodes to the files.
func TestLeg(t *testing.T) {
	s := simchain.Start(t, 84532)
	s.Until(simchain.Run27a6, true)
	s.Finish()
	dir := t.TempDir()
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	url := node(t)
	operator := func(name string) map[string]any {
		return map[string]any{"operator": name, "api": url + "/v3", "comet": []string{url}}
	}
	config := func(edit func(map[string]any)) string {
		c := map[string]any{"releaseList": list, "accumulate": []any{operator("a"), operator("b")}, "chains": []any{map[string]any{"chainId": 84532, "from": 1,
			"pin":       map[string]any{"number": 1, "hash": s.BlockHash(1)},
			"providers": []any{map[string]any{"operator": "x", "url": s.Provider(1).URL}, map[string]any{"operator": "y", "url": s.Provider(2).URL}}}}}
		if edit != nil {
			edit(c)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(dir, fmt.Sprint(time.Now().UnixNano(), ".json"))
		if err := os.WriteFile(f, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	const tx = "CFDC0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	leg := func(config string, more ...string) (string, error) {
		var out bytes.Buffer
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		err := command(ctx, append([]string{"leg", "--config", config, "--chain", "84532", "--kernel", s.Kernel.Hex(), "--tx", tx}, more...), &out, time.Millisecond)
		return out.String(), err
	}

	files := filepath.Join(dir, "files")
	said, err := leg(config(nil), "--kind", "1", "--out", files)
	if err != nil || !strings.Contains(said, "executed: 2 files in") || strings.Contains(said, "one operator's") {
		t.Fatalf("%s\n%v", said, err)
	}
	found, _ := filepath.Glob(filepath.Join(files, "0x*.json"))
	if len(found) != 1 {
		t.Fatal(found)
	}
	raw, err := os.ReadFile(found[0])
	if err != nil || evidence.Hash(raw)+".json" != filepath.Base(found[0]) || !strings.Contains(said, evidence.Hash(raw)) {
		t.Fatalf("%v: the core's name is not its hash", err)
	}

	said, err = leg(config(func(c map[string]any) { c["accumulate"] = []any{operator("a")} }), "--out", files)
	if err != nil || !strings.Contains(said, "NOTE: one operator's") {
		t.Fatalf("%s\n%v", said, err)
	}
	for name, x := range map[string]struct {
		edit func(map[string]any)
		more []string
		want string
	}{
		"another kind":   {nil, []string{"--kind", "2"}, "no leg"},
		"another kernel": {nil, []string{"--kernel", "0x" + strings.Repeat("11", 20)}, "no leg"},
		"a chain less":   {func(c map[string]any) { c["chains"] = []any{} }, nil, "no such chain"},
		"one provider": {func(c map[string]any) {
			p := c["chains"].([]any)[0].(map[string]any)
			p["providers"] = p["providers"].([]any)[:1]
		}, nil, "operators"},
		"a word too many": {func(c map[string]any) { c["secret"] = 1 }, nil, "unknown field"},
		"another pin": {func(c map[string]any) {
			c["chains"].([]any)[0].(map[string]any)["pin"] = map[string]any{"number": 2, "hash": s.BlockHash(1)}
		}, nil, "pinned"},
		"no list of releases": {func(c map[string]any) { c["releaseList"] = "none" }, nil, "none"},
	} {
		if said, err := leg(config(x.edit), x.more...); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v\n%s", name, err, said)
		}
	}
	one := config(func(c map[string]any) { c["accumulate"] = []any{operator("a")} })
	if err := command(context.Background(), []string{"add", "--config", one, "--chain", "84532", "--kernel", s.Kernel.Hex(), "--tx", tx}, &bytes.Buffer{}, 1); err == nil ||
		!strings.Contains(err.Error(), "only one operator") {
		t.Errorf("a leg whose time one operator gave: %v", err)
	}
	if err := command(context.Background(), []string{"run", "--config", config(nil)}, &bytes.Buffer{}, 1); err == nil {
		t.Error("run without a database")
	}
}
