package chain

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

// A node that takes at most ten addresses in one question still shows the newest run of every account, and the blocks asked for do not shrink for it.
func TestTheNewestBlocksOfMoreAccountsThanANodeTakes(t *testing.T) {
	tip, kind := &types.Header{Number: big.NewInt(5000), Difficulty: new(big.Int)}, common.Hash{7}
	var asked []int
	var mu sync.Mutex
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     json.RawMessage
			Method string
			Params []json.RawMessage
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		answer := func(v any) {
			raw, _ := json.Marshal(v)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"result":` + string(raw) + `}`))
		}
		w.Header().Set("Content-Type", "application/json")
		if q.Method != "eth_getLogs" {
			answer(tip)
			return
		}
		var f struct{ Address []common.Address }
		_ = json.Unmarshal(q.Params[0], &f)
		mu.Lock()
		asked = append(asked, len(f.Address))
		mu.Unlock()
		if len(f.Address) > 10 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32602,"message":"A maximum of 10 addresses is allowed. No limit on a dedicated node"},"id":1}`))
			return
		}
		logs := []types.Log{}
		for _, a := range f.Address {
			logs = append(logs, types.Log{Address: a, Topics: []common.Hash{kind}, Data: hexutil.Bytes{}, BlockNumber: 4990, Index: uint(a[19]), BlockHash: common.Hash{9}, TxHash: common.Hash{8}})
		}
		answer(logs)
	}))
	defer s.Close()
	c := dialed(t, []Provider{{Operator: "a", URL: s.URL}, {Operator: "b", URL: strings.Replace(s.URL, "127.0.0.1", "localhost", 1)}})
	var accounts []common.Address
	for i := range 23 {
		accounts = append(accounts, common.BigToAddress(big.NewInt(int64(i+1))))
	}
	got, err := c.Recent(context.Background(), 0, nil, accounts, kind)
	if err != nil || len(got.Logs) != 23 || got.Tip.Number.Uint64()-got.From+1 != back(84532) {
		t.Fatalf("%d logs from block %d, asked %v: %v", len(got.Logs), got.From, asked, err)
	}
	if len(asked) != 3 || asked[2] != 3 {
		t.Fatalf("asked for %v addresses", asked)
	}
	// and the rounds, which ask for a range
	logs, err := c.Logs(context.Background(), 4990, 4990, accounts, kind)
	if err != nil || len(logs) != 23 {
		t.Fatalf("%d logs of a range, asked %v: %v", len(logs), asked, err)
	}
}

func TestWhatALookTakes(t *testing.T) {
	for n, want := range map[int]int{0: 2, 1: 2, 10: 2, 11: 3, 20: 3, 21: 4, 81: 10} {
		if got := LookTakes(n); got != want {
			t.Errorf("%d accounts: %d requests, not %d", n, got, want)
		}
	}
}
