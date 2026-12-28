package authority

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// Capture over a node that answers as Kermit did: the index is the node's word, the header is held against the light client's.
func TestCaptureFromKermit(t *testing.T) {
	k := newKermit(t)
	x := twoOfTwo
	c := commitAt(t, x.commit)
	f := x.facts(t, k, c)
	node := Node{Name: "kermit", Query: func(ctx context.Context, scope string, q map[string]any) (json.RawMessage, error) {
		if q["queryType"] == "chain" && q["name"] == "main" && q["entry"] == x.tx {
			return json.RawMessage(fmt.Sprintf(`{"entry":%q,"index":%d}`, x.tx, x.index)), nil
		}
		return k.source(ctx, scope, q)
	}, Commit: func(context.Context, uint64) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("testdata/commit-%d.json", x.commit))
	}}
	want := Want{Core: f.Core, Account: x.account, Tx: f.Tx, Raw: f.Raw, Block: x.height - 1, ChainID: x.chain}
	raw, err := Capture(context.Background(), []Node{node}, want, []Head{{Height: c.Height, Hash: c.Hash, Steps: []rules.Step{}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(raw, f); err != nil {
		t.Fatal(err)
	}
	wrong := c.Hash
	wrong[0] ^= 1
	if _, err := Capture(context.Background(), []Node{node}, want, []Head{{Height: c.Height, Hash: wrong}}); err == nil || !strings.Contains(err.Error(), "not the light client's") {
		t.Fatalf("another header was taken: %v", err)
	}
}
