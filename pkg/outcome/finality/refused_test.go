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
	"github.com/ethereum/go-ethereum/crypto"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
	"github.com/certen/proofs-service/lift/pkg/finality/runtime"
)

// chainOf are the blocks 0..n-1 as a node gives them; those from `forked` on are of the chain `of`. hashes are theirs.
func chainOf(t *testing.T, n, forked int, of string) (blocks []json.RawMessage, hashes [][32]byte) {
	t.Helper()
	h := &types.Header{Number: new(big.Int), Difficulty: new(big.Int), BaseFee: big.NewInt(1), Extra: []byte{}}
	for i := range n {
		h.Number = big.NewInt(int64(i))
		if i == forked {
			h.Extra = []byte(of)
		}
		raw, _ := json.Marshal(h)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		for k, v := range m {
			if v == nil {
				delete(m, k)
			}
		}
		raw, _ = json.Marshal(m)
		blocks, hashes = append(blocks, raw), append(hashes, h.Hash())
		h.ParentHash = h.Hash()
	}
	return blocks, hashes
}

// numberNode answers batches of questions for headers by number, from the chain that `says` names for the first number and the size of a batch, or refuses one.
func numberNode(t *testing.T, says func(from uint64, size int, w http.ResponseWriter) []json.RawMessage) (url string, asked *atomic.Int64) {
	t.Helper()
	asked = &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		var qs []struct {
			ID     int   `json:"id"`
			Params []any `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&qs) != nil || len(qs) == 0 {
			http.Error(w, "another question", http.StatusTeapot)
			return
		}
		number := func(i int) uint64 {
			n, _ := strconv.ParseUint(strings.TrimPrefix(qs[i].Params[0].(string), "0x"), 16, 32)
			return n
		}
		chain := says(number(0), len(qs), w)
		if chain == nil {
			return
		}
		var out []map[string]any
		for i, q := range qs {
			out = append(out, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": chain[number(i)]})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(s.Close)
	return s.URL, asked
}

// batchNode answers a batch of at most `most` headers, and a larger one with this status: Tenderly's public node with 429 above 20, drpc's with 400 above 3.
func batchNode(t *testing.T, chain []json.RawMessage, most, status int) (string, *atomic.Int64) {
	return numberNode(t, func(_ uint64, size int, w http.ResponseWriter) []json.RawMessage {
		if size > most {
			http.Error(w, "too many", status)
			return nil
		}
		return chain
	})
}

type bothChains struct {
	sepolia ethsepolia.HeaderSource
	arb     arbbuild.L1
}

func over(client *http.Client, urls ...string) bothChains {
	sep := &ethsepolia.Prover{Exec: &ethsepolia.RPCHeaders{Endpoints: urls, Client: client, BatchSize: 40}}
	arb := &arbbuild.Prover{L1: &arbbuild.LiveL1{Endpoints: urls, HTTP: client}}
	remember([]any{sep, arb}, time.Now)
	return bothChains{sep.Exec, arb.L1}
}

type rangeOf func(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error)

// each are the two ways to the headers of Ethereum, as the provers take them: with the hash of the last one, if the source wants to know it.
func (b bothChains) each() map[string]rangeOf {
	way := func(src any, plain func(context.Context, uint64, uint64) ([][]byte, error)) rangeOf {
		return func(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
			if h, ok := src.(ethsepolia.HashedSource); ok {
				return h.HeadersUpTo(ctx, from, to, last)
			}
			return plain(ctx, from, to)
		}
	}
	return map[string]rangeOf{"Sepolia": way(b.sepolia, b.sepolia.HeadersByNumber), "Arbitrum": way(b.arb, b.arb.Headers)}
}

// T-496: the first node of the live worker refuses each batch of 40 headers, and each chunk waited minutes for it before the next node was asked. The headers of Ethereum
// for the proofs of Sepolia and of Arbitrum must come in the time that the nodes need, whether such a node stands before a good one, refuses all, or is the only one.
func TestABatchThatANodeRefusesHoldsUpNoProof(t *testing.T) {
	const n = 400
	chain, hashes := chainOf(t, n, n, "")
	type node struct{ most, status int }
	for name, nodes := range map[string][]node{
		"before a good one":     {{20, 429}, {100, 0}},
		"the only one":          {{20, 429}},
		"one that refuses all":  {{0, 429}, {100, 0}},
		"three, and no other":   {{3, 400}},
		"one, and no other":     {{1, 413}},
		"three, before the 429": {{3, 400}, {0, 429}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var urls []string
			for _, m := range nodes {
				u, _ := batchNode(t, chain, m.most, m.status)
				urls = append(urls, u)
			}
			client := runtime.NewTransport(runtime.Config{RateRPS: 200, RateBurst: 5, MaxBatch: 40, BackoffRetries: 5, BackoffMax: time.Minute}).Client(90 * time.Second)
			for of, ask := range over(client, urls...).each() {
				ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
				start := time.Now()
				got := 0
				for from := uint64(0); from < n; from += 40 {
					hs, err := ask(ctx, from, from+39, hashes[from+39])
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

// What a node takes in one request is found out once, and an error that has nothing to do with the size changes nothing.
func TestTheSizeOfABatchIsFoundOutOnce(t *testing.T) {
	chain, _ := chainOf(t, 100, 100, "")
	small, asked := batchNode(t, chain, 3, http.StatusBadRequest)
	q := newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{small}})
	for i, want := range []int64{1 + 14, 14} {
		asked.Store(0)
		if hs, err := q.HeadersByNumber(context.Background(), 0, 39); err != nil || len(hs) != 40 || asked.Load() != want {
			t.Fatalf("range %d: %d headers, %v, %d questions and not %d", i, len(hs), err, asked.Load(), want)
		}
	}
	q.nodes[0].from.Store(time.Now().Add(-again - time.Second).Unix())
	asked.Store(0)
	if _, err := q.HeadersByNumber(context.Background(), 0, 39); err != nil || asked.Load() != 1+14 {
		t.Fatalf("%v, %d questions: after a while a full batch is tried again", err, asked.Load())
	}
	down, asked := batchNode(t, chain, 0, http.StatusBadGateway)
	q = newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{down}})
	if _, err := q.HeadersByNumber(context.Background(), 0, 39); err == nil || asked.Load() != 1 || q.nodes[0].less.Load() != 0 {
		t.Fatalf("%v, %d questions, %d in one", err, asked.Load(), q.nodes[0].less.Load())
	}
	none, asked := batchNode(t, chain, 0, http.StatusBadRequest)
	q = newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{none}})
	if _, err := q.HeadersByNumber(context.Background(), 0, 39); err == nil || asked.Load() != 3 || q.nodes[0].less.Load() != 0 {
		t.Fatalf("%v, %d questions, %d in one", err, asked.Load(), q.nodes[0].less.Load())
	}
}

// Each node keeps the gap between two requests, and the longest wait, that the library was given.
func TestEachNodeKeepsItsPace(t *testing.T) {
	chain, _ := chainOf(t, 100, 100, "")
	good, _ := batchNode(t, chain, 100, 0)
	q := newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{good}, MinGap: 100 * time.Millisecond})
	start := time.Now()
	if _, err := q.HeadersByNumber(context.Background(), 0, 99); err != nil || time.Since(start) < 400*time.Millisecond {
		t.Fatalf("five requests in %s, %v", time.Since(start), err)
	}
	busy, asked := numberNode(t, func(_ uint64, _ int, w http.ResponseWriter) []json.RawMessage {
		w.Header().Set("Retry-After", "2")
		http.Error(w, "busy", http.StatusTooManyRequests)
		return nil
	})
	q = newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{busy}, MaxRetryAfter: time.Second})
	if _, err := q.HeadersByNumber(context.Background(), 0, 1); err == nil || asked.Load() != 1 {
		t.Fatalf("%v, asked %d times: a wait of 2 s is over the longest one", err, asked.Load())
	}
}

// A node may be right for one range and wrong for the next: the question goes to the next node at once, and the wrong one is asked last. When all are wrong it ends,
// and says which and why.
func TestANodeOnAnotherChainOfBlocksIsLeftAtOnce(t *testing.T) {
	const n, forked = 400, 200
	real, hashes := chainOf(t, n, n, "")
	other, _ := chainOf(t, n, forked, "another chain")
	stray, strayAsked := batchNode(t, other, 100, 0) // whole in itself, and right below block 200
	good, _ := batchNode(t, real, 100, 0)
	for of, ask := range over(http.DefaultClient, stray, good).each() {
		strayAsked.Store(0)
		for from := uint64(0); from < n; from += 40 {
			hs, err := ask(context.Background(), from, from+39, hashes[from+39])
			if err != nil {
				t.Fatalf("%s, headers from %d: %v", of, from, err)
			}
			if err := ethsepolia.CheckChain(hs, from, from+39, hashes[from+39]); err != nil {
				t.Fatalf("%s: %v", of, err)
			}
		}
		// Sepolia's chunk is two requests to one node; Arbitrum's view asks for twenty headers at a time
		if a := strayAsked.Load(); a < 10 || a > 12 {
			t.Errorf("%s: the node was asked %d times: ten for what it has right, and once more for the first that it has wrong", of, a)
		}
	}
	second, _ := batchNode(t, other, 100, 0)
	for of, ask := range over(http.DefaultClient, stray, second).each() {
		start := time.Now()
		hs, err := ask(context.Background(), 360, 399, hashes[399])
		if err == nil || hs != nil || time.Since(start) > 3*time.Second {
			t.Fatalf("%s: %d headers, %v after %s", of, len(hs), err, time.Since(start))
		}
		for _, u := range []string{stray, second} {
			if !strings.Contains(err.Error(), u) || !strings.Contains(err.Error(), "another chain of blocks") {
				t.Errorf("%s: %v does not say what was wrong with %s", of, err, u)
			}
		}
	}
}

// An answer that is held to nothing proven gives its node no place, and such a question goes to the nodes in the order of the settings: also when another node came
// first by its quickness.
func TestAnAnswerHeldToNothingChangesNoOrder(t *testing.T) {
	real, hashes := chainOf(t, 100, 100, "")
	other, _ := chainOf(t, 100, 60, "another chain")
	down := false
	good, _ := numberNode(t, func(_ uint64, _ int, w http.ResponseWriter) []json.RawMessage {
		if down {
			http.Error(w, "no", http.StatusBadGateway)
			return nil
		}
		return real
	})
	stray, _ := batchNode(t, other, 100, 0)
	arb := over(http.DefaultClient, good, stray).arb.(arbbuild.HashedL1)
	q := newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{good, stray}})
	for name, ask := range map[string]func(from, to uint64) ([][]byte, error){
		"no hash": func(from, to uint64) ([][]byte, error) { return q.HeadersByNumber(context.Background(), from, to) },
		"a hash from a log": func(from, to uint64) ([][]byte, error) {
			return arb.HeadersFrom(context.Background(), from, to, hashes[from])
		},
	} {
		down = true
		if _, err := ask(50, 50); err != nil {
			t.Fatal(name, err)
		}
		for _, l := range []arbbuild.HashedL1{arb, &quickestArb{spine: q}} { // the stray one comes first by a walk, below its fork
			if _, err := l.HeadersUpTo(context.Background(), 10, 20, hashes[20]); err != nil {
				t.Fatal(name, err)
			}
		}
		down = false
		hs, err := ask(59, 70)
		if err != nil || crypto.Keccak256Hash(hs[11]) != hashes[70] {
			t.Errorf("%s: %v: the node that came first by a walk is asked before the one of the settings", name, err)
		}
	}
}

// A node on another chain of blocks goes behind all others, also those that were not asked: when the good one fails, it is not the next.
func TestANodeOnAnotherChainOfBlocksIsAskedLast(t *testing.T) {
	real, hashes := chainOf(t, 100, 100, "")
	other, _ := chainOf(t, 100, 0, "another chain")
	stray, _ := batchNode(t, other, 100, 0)
	good, _ := batchNode(t, real, 100, 0)
	third, _ := batchNode(t, real, 100, 0)
	q := newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: []string{stray, good, third}})
	if _, err := q.HeadersUpTo(context.Background(), 60, 99, hashes[99]); err != nil {
		t.Fatal(err)
	}
	for i, u := range []string{good, third, stray} {
		if q.nodes[i].Endpoints[0] != u {
			t.Fatalf("place %d is not the one of %s", i, u)
		}
	}
}
