package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/feed"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// T-278: the nodes of a chain prove the state of the newest block and of no other, as those of Adiri and most of Base do. A customer has named a storage slot of his payment, and
// gets its value when the payment is final, from the whole program: the gateway's list, the look at the newest blocks, the evidence, the question of the gateway.
func TestANamedSlotIsProvenThoughNodesForgetAtOnce(t *testing.T) {
	s := simchain.Start(t, 84532)
	s.Until(simchain.RunCfdc, false)
	list := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	var head atomic.Uint64
	head.Store(s.Head())
	providers := []chain.Provider{}
	for i := range 2 {
		p := s.Provider(1 + i)
		p.Set(func(m string, q []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var n hexutil.Uint64
			if m == "eth_getProof" && (json.Unmarshal(q[2], &n) != nil || uint64(n) != head.Load()) {
				return nil, errors.New("distance to target block exceeds maximum proof window")
			}
			return r, nil
		})
		providers = append(providers, chain.Provider{Operator: fmt.Sprint("operator ", i), URL: p.URL})
	}
	one, two := node(t, "127.0.0.1"), node(t, "127.0.0.2")
	c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}, {Operator: "b", API: two + "/v3", Comet: []string{two}}}}
	raw, _ := json.Marshal([]any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "salts": map[string]any{s.Kernel.Hex(): common.Hash{7}},
		"pin": chain.Pin{Number: 1, Hash: s.BlockHash(1)}, "providers": providers}})
	if err := json.Unmarshal(raw, &c.Chains); err != nil {
		t.Fatal(err)
	}
	const tx = "cfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	key := store.Key{ChainID: 84532, Kernel: strings.ToLower(s.Kernel.Hex()), Kind: 1, TxHash: "0x" + tx}
	// The kernel's own mark that the leg has run: used[EXECUTE][tx].
	word := func(n byte) []byte { return common.Hash{31: n}.Bytes() }
	used := crypto.Keccak256Hash(crypto.Keccak256(word(1), common.HexToHash(tx).Bytes()), word(12)).Hex()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/internal/v1/kernel/payments" {
			fmt.Fprintf(w, `{"payments":[{"tx":"%s","slots":{"84532":[{"account":"%s","slot":"%s"}]}}]}`, tx, s.Kernel.Hex(), used)
		}
	}))
	defer gateway.Close()
	t.Setenv("OUTCOME_SERVICE_TOKEN_SECRET", "k")
	c.Evidence, c.Gateway, c.Payments = "127.0.0.1:0", gateway.URL, []feed.List{{Name: "a", Gateway: true}}

	m := store.NewMemory()
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	var out lockedBuffer
	done := make(chan error)
	go func() { done <- run(ctx, c, m, &out, 10*time.Millisecond) }()
	until := func(what string, is func() bool) {
		t.Helper()
		for !is() {
			select {
			case err := <-done:
				t.Fatalf("it ended: %v", err)
			case <-ctx.Done():
				t.Fatalf("%s: never\n%s", what, out.String())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	until("the payment is taken", func() bool { _, err := m.State(ctx, key); return err == nil })
	ask := func(path string) string {
		_, at, _ := strings.Cut(out.String(), "evidence is served on ")
		at, _, _ = strings.Cut(at, "\n")
		a, err := http.Get("http://" + at + path)
		if err != nil {
			return ""
		}
		defer a.Body.Close()
		said, _ := io.ReadAll(a.Body)
		return string(said)
	}
	// The probe of new blocks is green, for that is what this customer needs, and the one of final blocks is red.
	until("the probes", func() bool {
		said := ask("/metrics")
		return strings.Contains(said, `certen_outcome_new_state_proof_failures{chain_id="84532"} 0`) && strings.Contains(said, `certen_outcome_state_proof_failures{chain_id="84532"} 1`)
	})
	head.Store(s.Head() + 1)
	ran := s.Send(s.Find(simchain.RunCfdc).Time, s.Find(simchain.RunCfdc))
	for range 300 { // three seconds, in which the block is the newest one
		if time.Sleep(10 * time.Millisecond); strings.Contains(out.String(), "its storage slots are proven at block") {
			break
		}
	}
	if is, err := m.State(ctx, key); err != nil || is.Status != "" || is.Evidence != "" {
		t.Errorf("something is told of the leg before its block is final: %+v %v", is, err)
	}
	head.Add(2)
	s.Finish()
	until("the evidence", func() bool { is, _ := m.State(ctx, key); return is.Phase == store.Built })
	is, err := m.State(ctx, key)
	if err != nil || is.Block != ran {
		t.Fatalf("%+v %v", is, err)
	}
	is.Phase = store.Verified
	if err := m.SetState(ctx, key, is); err != nil {
		t.Fatal(err)
	}
	_, at, _ := strings.Cut(out.String(), "evidence is served on ")
	at, _, _ = strings.Cut(at, "\n")
	a, err := http.Get("http://" + at + "/v1/evidence/" + is.Evidence[2:] + "/slots?chain=84532&kernel=" + key.Kernel + "&tx=" + tx + "&slot=" + key.Kernel + ":" + used)
	if err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(a.Body)
	a.Body.Close()
	if a.StatusCode != http.StatusOK || !strings.Contains(string(said), common.Hash{31: 1}.Hex()) || !strings.Contains(string(said), is.BlockHash) {
		t.Errorf("the customer's storage slot: %d %s\n%s", a.StatusCode, said, out.String())
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
