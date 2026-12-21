package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheConfigIsReadByItsExactNames(t *testing.T) {
	for doc, want := range map[string]string{
		`{"ReleaseList":"l"}`:                               "ReleaseList",
		`{"accumulateOperators":2,"accumulateoperators":1}`: "accumulateoperators",
		`{"accumulateOperators":2,"accumulateOperators":1}`: "twice",
		`{"accumulate":[{"operator":"a","Operator":"b"}]}`:  "Operator",
		`{"releaseList":"l"}{}`:                             "follows",
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		err := command(context.Background(), []string{"run", "--config", p}, &bytes.Buffer{}, 1)
		if err == nil || !strings.HasPrefix(err.Error(), "the config: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}
