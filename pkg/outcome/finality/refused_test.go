package finality

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
	"github.com/certen/proofs-service/lift/pkg/finality/runtime"
)

// chainOf are the blocks 0..n-1 as a node gives them.
func chainOf(t *testing.T, n int) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	h := &types.Header{Number: new(big.Int), Difficulty: new(big.Int), BaseFee: big.NewInt(1), Extra: []byte{}}
	for i := range n {
		h.Number = big.NewInt(int64(i))
		raw, _ := json.Marshal(h)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		for k, v := range m {
			if v == nil {
				delete(m, k)
			}
		}
		raw, _ = json.Marshal(m)
		out = append(out, raw)
		h.ParentHash = h.Hash()
	}
	return out
}

// batchNode answers a batch of at most `most` questions for headers, and a larger one with 429, as Tenderly's public node does with more than 20.
func batchNode(t *testing.T, chain []json.RawMessage, most int) (url string, refused *atomic.Int64) {
	t.Helper()
	refused = &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var qs []struct {
			ID     int   `json:"id"`
			Params []any `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&qs) != nil || len(qs) > most {
			refused.Add(1)
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		var out []map[string]any
		for _, q := range qs {
			n, err := strconv.ParseUint(strings.TrimPrefix(q.Params[0].(string), "0x"), 16, 32)
			if err != nil || n >= uint64(len(chain)) {
				http.Error(w, "another question", http.StatusBadRequest)
				return
			}
			out = append(out, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": chain[n]})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(s.Close)
	return s.URL, refused
}

// T-496: the first node of the live worker refuses each batch of 40 headers, and each chunk waited minutes for it before the next node was asked. The headers of Ethereum
// for the proofs of Sepolia and of Arbitrum must come in the time that the nodes need, whether such a node stands before a good one, refuses all, or is the only one.
func TestABatchThatANodeRefusesHoldsUpNoProof(t *testing.T) {
	const n = 400
	chain := chainOf(t, n)
	for name, most := range map[string][]int{"before a good one": {20, 100}, "the only one": {20}, "one that refuses all": {0, 100}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var urls []string
			for _, m := range most {
				u, _ := batchNode(t, chain, m)
				urls = append(urls, u)
			}
			client := runtime.NewTransport(runtime.Config{RateRPS: 200, RateBurst: 5, MaxBatch: 40, BackoffRetries: 5, BackoffMax: time.Minute}).Client(90 * time.Second)
			sep := &ethsepolia.Prover{Exec: &ethsepolia.RPCHeaders{Endpoints: urls, Client: client, BatchSize: 40}}
			arb := &arbbuild.Prover{L1: &arbbuild.LiveL1{Endpoints: urls, HTTP: client}}
			remember([]any{sep, arb}, time.Now)
			for of, ask := range map[string]func(context.Context, uint64, uint64) ([][]byte, error){"Sepolia": sep.Exec.HeadersByNumber, "Arbitrum": arb.L1.Headers} {
				ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
				start := time.Now()
				got := 0
				for from := uint64(0); from < n; from += 40 {
					hs, err := ask(ctx, from, from+39)
					if err != nil {
						t.Errorf("%s: %d of %d headers after %s: %v", of, got, n, time.Since(start).Round(time.Second), err)
						break
					}
					got += len(hs)
				}
				stop()
			}
		})
	}
}
