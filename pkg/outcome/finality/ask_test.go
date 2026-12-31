package finality

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
)

// ethNode gives one header to whoever asks for its hash. says changes what it does.
func ethNode(t *testing.T, h *types.Header, says func(w http.ResponseWriter, r *http.Request) bool) (url string, asked *atomic.Int64) {
	t.Helper()
	asked = &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		var q struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Method != "eth_getBlockByHash" || q.Params[0] != h.Hash().Hex() {
			http.Error(w, "another question", http.StatusBadRequest)
			return
		}
		if says != nil && says(w, r) {
			return
		}
		b, _ := json.Marshal(h)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%s}`, b)
	}))
	t.Cleanup(s.Close)
	return s.URL, asked
}

// A node that hangs, refuses or gives another block costs one wait and not one for each header, and what the good node gave is held to the hash.
func TestAHeaderIsAskedOfTheNodeThatAnswers(t *testing.T) {
	h := &types.Header{Number: big.NewInt(7), Difficulty: big.NewInt(0), BaseFee: big.NewInt(1), Extra: []byte{}}
	other := &types.Header{Number: big.NewInt(8), Difficulty: big.NewInt(0), BaseFee: big.NewInt(1), Extra: []byte{}}
	for name, bad := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"hangs": func(_ http.ResponseWriter, r *http.Request) bool { <-r.Context().Done(); return true },
		"refuses": func(w http.ResponseWriter, _ *http.Request) bool {
			http.Error(w, "no", http.StatusForbidden)
			return true
		},
		"gives another block": func(w http.ResponseWriter, _ *http.Request) bool {
			b, _ := json.Marshal(other)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%s}`, b)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sick, sickAsked := ethNode(t, h, bad)
			good, _ := ethNode(t, h, nil)
			b := &basefinal.Builder{L1: &basefinal.RPC{BlockURLs: []string{sick, good}}, L2: &basefinal.RPC{}}
			remember([]any{b}, time.Now)
			l1 := b.L1.(*baseL1)
			ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
			defer stop()
			before := int64(0)
			for i := range 20 {
				l1.forget() // the memory is not what is looked at here
				got, err := b.L1.L1HeaderByHash(ctx, h.Hash())
				if err != nil || got.Hash != h.Hash() || got.Number != 7 {
					t.Fatalf("header %d: %v, %v", i, got.Number, err)
				}
				if i == 0 {
					// the third request to a node that refuses leaves after 2 s, just when the good one is asked and answers: it belongs to this question
					time.Sleep(200 * time.Millisecond)
					before = sickAsked.Load()
				}
			}
			if n := sickAsked.Load() - before; n > 0 {
				t.Errorf("the sick node was asked %d times more after the other one had answered", n)
			}
		})
	}
	t.Run("nobody has it", func(t *testing.T) {
		t.Parallel()
		no := func(w http.ResponseWriter, _ *http.Request) bool {
			http.Error(w, "no", http.StatusForbidden)
			return true
		}
		one, _ := ethNode(t, h, no)
		two, asked := ethNode(t, h, no)
		q := newQuickest(&basefinal.RPC{BlockURLs: []string{one, two}})
		if _, err := q.L1HeaderByHash(context.Background(), h.Hash()); err == nil || asked.Load() == 0 {
			t.Errorf("%v, and the second one was asked %d times", err, asked.Load())
		}
	})
}
