package served

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// Two nodes of one operator that say the same are one witness, also where a second operator answered and says something else.
func TestTwoNodesOfOneOperatorAreOne(t *testing.T) {
	c := cases(t)
	first, second := unhex(t, *c.Entries[c.Versions[0].Entry].Data), unhex(t, *c.Entries[c.Versions[1].Entry].Data)
	at := c.Versions[0].Begins + 100
	ours, theirs := newChain(t, c.Account), newChain(t, c.Account)
	ours.write(t, first, at)
	theirs.write(t, second, at)
	late := func(_, answer map[string]any) {
		if x, ok := answer["receipt"].(map[string]any); ok {
			x["localBlockTime"] = time.Unix(int64(at)+51, 0).UTC()
		}
	}
	for name, last := range map[string]accumulate.Node{"another entry": theirs.node(t, "b", nil), "another time": ours.node(t, "b", late)} {
		r := New(Config{Account: c.Account, File: filepath.Join(t.TempDir(), "served.json")}, []accumulate.Node{ours.node(t, "a", nil), ours.node(t, "a", nil), last}, 2, t.Logf)
		r.Look(context.Background())
		if l, v, err := r.List(); len(l) != 0 || len(v) != 0 || err == nil {
			t.Errorf("%s: %s, %v, %v", name, numbers(l), v, err)
		}
	}
	r := New(Config{Account: c.Account, File: filepath.Join(t.TempDir(), "served.json")}, []accumulate.Node{ours.node(t, "a", nil), ours.node(t, "a", nil), ours.node(t, "b", nil)}, 2, t.Logf)
	r.Look(context.Background())
	if l, _, err := r.List(); len(l) != 1 || err != nil {
		t.Fatal(numbers(l), err)
	}
}
