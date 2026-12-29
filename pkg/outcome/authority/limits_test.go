package authority

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// A signature delegated a thousand times is refused at once, as bytes and as JSON.
func TestDelegationsAreLimited(t *testing.T) {
	raw := []byte{1, 2}
	for range 1000 {
		raw = append(binary.AppendUvarint([]byte{1, 11, 2}, uint64(len(raw))), raw...)
	}
	// the same with the type number written in two bytes, a hundred thousand deep
	long := []byte{1, 2}
	for range 100_000 {
		long = append([]byte{1, 0x8b, 0, 2, 0xff, 0xff, 0x7f}, long...)
	}
	if !tooDeep(long) {
		t.Fatal("a longer writing of the type number gets past the limit")
	}
	text := `{"type":"ed25519"}`
	for range 1000 {
		text = `{"type":"delegated","signature":` + text + `}`
	}
	began := time.Now()
	if _, err := decodeUnion("signature", raw); err == nil {
		t.Fatal("the bytes were taken")
	}
	if _, err := fromJSON("signature", json.RawMessage(text)); err == nil || !strings.Contains(err.Error(), "delegated more than") {
		t.Fatalf("the JSON: %v", err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("it took %s", took)
	}
}

// One node alone does not say what a header is, where there are two.
func TestTwoNodesAgreeOnAHeader(t *testing.T) {
	good, err := os.ReadFile(fmt.Sprintf("testdata/commit-%d.json", twoOfTwo.commit))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ReadCommit(good)
	if err != nil {
		t.Fatal(err)
	}
	at := strings.Index(string(good), `"proposer_address":"`) + len(`"proposer_address":"`)
	bad := []byte(string(good))
	bad[at] = map[bool]byte{true: 'B', false: 'A'}[bad[at] == 'A']
	node := func(name string, raw []byte) Node {
		return Node{Name: name, Commit: func(context.Context, uint64) ([]byte, error) { return raw, nil }}
	}
	for _, x := range []struct {
		nodes []Node
		ok    bool
	}{
		{[]Node{node("a", good)}, true},
		{[]Node{node("a", good), node("b", good)}, true},
		{[]Node{node("liar", bad), node("a", good), node("b", good)}, true},
		{[]Node{node("liar", bad), node("a", good)}, false},
	} {
		hash, err := agreed(context.Background(), x.nodes, c.Height)
		if (err == nil) != x.ok || x.ok && hash != c.Hash {
			t.Errorf("%d nodes, the first %s: %v", len(x.nodes), x.nodes[0].Name, err)
		}
	}
}
