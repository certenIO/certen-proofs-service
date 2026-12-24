package finality

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
)

const (
	baseGame = "0xBD53275Ae41202c3EcA97CBb1bDB7c8db5b4ea19"
)

// recorded are the answers of a node of Ethereum Sepolia on 2026-12-24, by "method params".
func recorded(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	f, err := os.Open("testdata/live-contracts-20261224.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if err := json.NewDecoder(z).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// l1 answers with what was recorded, and with an error to all else.
func l1(t *testing.T, answers map[string]json.RawMessage) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Params == nil {
			q.Params = json.RawMessage("[]")
		}
		out := map[string]any{"jsonrpc": "2.0", "id": q.ID}
		if a, ok := answers[q.Method+" "+string(q.Params)]; ok {
			out["result"] = a
		} else {
			out["error"] = map[string]any{"code": -1, "message": "not recorded: " + q.Method + " " + string(q.Params)}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// pinsWithout writes the pins of this program without one implementation of Base.
func pinsWithout(t *testing.T, impl string) string {
	t.Helper()
	var all map[string]any
	if err := json.Unmarshal(pins, &all); err != nil {
		t.Fatal(err)
	}
	rows := all["base_sepolia"].(map[string]any)["impl_pins"].(map[string]any)
	n := len(rows)
	for k, r := range rows {
		if a, _ := r.(map[string]any)["impl"].(string); strings.EqualFold(a, impl) {
			delete(rows, k)
		}
	}
	if len(rows) != n-1 {
		t.Fatalf("%s is not pinned", impl)
	}
	raw, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func unpinned(t *testing.T, chain uint64, c Config) ([]string, error) {
	t.Helper()
	l, err := NewLive(c)
	if err != nil {
		t.Fatal(err)
	}
	return l.Unpinned(context.Background(), chain)
}

// With the pins as they were until 2026-12-24 the live game of Base was in none, and nobody heard of it.
func TestLiveContractsArePinned(t *testing.T) {
	real := l1(t, recorded(t))
	for _, id := range []uint64{lift.ChainBaseSepolia, lift.ChainArbitrumSepolia} {
		if out, err := unpinned(t, id, Config{L1RPC: []string{real}}); err != nil || len(out) > 0 {
			t.Errorf("chain %d: %v %v", id, out, err)
		}
	}
	old := pinsWithout(t, baseGame)
	out, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{real}, Pins: old})
	if err != nil || len(out) != 1 || !strings.Contains(out[0], "game_impl of type 621, "+baseGame) ||
		!strings.Contains(out[0], "0x5b70dcfd6e9093ad1ad7fb642ca7304b7e6c0d6e35ca27626c2a7ac01cc307a2") {
		t.Fatalf("%v %v", out, err)
	}
	// one node that shows it is enough, whatever the others say or do not say
	if two, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{"http://127.0.0.1:1", real, real}, Pins: old}); err != nil || !slices.Equal(two, out) {
		t.Errorf("%v %v", two, err)
	}
	// that no node answers is not "all is pinned"
	if out, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{"http://127.0.0.1:1"}}); err == nil {
		t.Errorf("without an answer: %v", out)
	}
	if out, err := unpinned(t, lift.ChainAdiri, Config{L1RPC: []string{real}}); err == nil {
		t.Errorf("a chain without such contracts: %v", out)
	}
}

// Each contract that is read counts: another code at any one address is found, and so is a node of another chain.
func TestEachLiveContractCounts(t *testing.T) {
	const other = `"0x6001600255"`
	answers := recorded(t)
	n := 0
	for k := range answers {
		if !strings.HasPrefix(k, "eth_getCode ") {
			continue
		}
		n++
		changed := map[string]json.RawMessage{}
		for a, b := range answers {
			changed[a] = b
		}
		changed[k] = json.RawMessage(other)
		url := l1(t, changed)
		base, err1 := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{url}})
		arbitrum, err2 := unpinned(t, lift.ChainArbitrumSepolia, Config{L1RPC: []string{url}})
		if err1 != nil || err2 != nil || len(base)+len(arbitrum) == 0 {
			t.Errorf("%s: %v %v %v %v", k, base, err1, arbitrum, err2)
		}
		changed[k] = json.RawMessage(`"0x"`)
		if _, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{url}}); err == nil {
			if _, err := unpinned(t, lift.ChainArbitrumSepolia, Config{L1RPC: []string{url}}); err == nil {
				t.Errorf("%s: no code there, and no error", k)
			}
		}
	}
	if n != 15 { // Base: 5 proxies, 5 implementations and the game; Arbitrum: 4
		t.Errorf("%d contracts were read", n)
	}
	// another game type becomes the respected one
	changed := map[string]json.RawMessage{}
	for k, v := range answers {
		if string(v) == `"0x`+strings.Repeat("0", 61)+`26d"` {
			v = json.RawMessage(`"0x` + strings.Repeat("0", 61) + `26e"`)
		}
		changed[strings.Replace(k, "26d", "26e", 1)] = v
	}
	if out, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{l1(t, changed)}}); err != nil || len(out) != 1 || !strings.Contains(out[0], "type 622") {
		t.Errorf("another type of game: %v %v", out, err)
	}
	answers["eth_chainId []"] = json.RawMessage(`"0x1"`)
	if out, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{l1(t, answers)}}); err == nil {
		t.Errorf("a node of another chain: %v", out)
	}
}

// TestLiveContractsNow asks the node that CERTEN_FINALITY_L1 names. It reads only.
func TestLiveContractsNow(t *testing.T) {
	url := os.Getenv("CERTEN_FINALITY_L1")
	if url == "" {
		t.Log("CERTEN_FINALITY_L1 is not set: nothing is asked of a real node")
		return
	}
	for _, id := range []uint64{lift.ChainBaseSepolia, lift.ChainArbitrumSepolia} {
		if out, err := unpinned(t, id, Config{L1RPC: []string{url}}); err != nil || len(out) > 0 {
			t.Errorf("chain %d: %v %v", id, out, err)
		}
	}
}
