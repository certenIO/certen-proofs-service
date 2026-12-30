package finality

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
)

// The recorded leg of Sepolia, over nodes that speak HTTP.

// fieldsOf are the names of a header's parts in their order; # marks a number.
var fieldsOf = strings.Fields("parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot logsBloom difficulty# number# gasLimit# gasUsed# timestamp# extraData mixHash nonce baseFeePerGas# withdrawalsRoot blobGasUsed# excessBlobGas# parentBeaconBlockRoot requestsHash blockAccessListHash slotNumber#")

// recordedLC gives the recorded light client objects.
type recordedLC struct {
	final []byte
	links map[uint64][]byte
}

func (r *recordedLC) Name() string                                        { return "recorded" }
func (r *recordedLC) FinalityUpdate(context.Context) ([]byte, error)      { return r.final, nil }
func (r *recordedLC) HeadSlot(context.Context) (uint64, error)            { return 1, nil }
func (r *recordedLC) Bootstrap(context.Context, [32]byte) ([]byte, error) { return r.links[1378], nil }
func (r *recordedLC) Updates(_ context.Context, start uint64, n int) (out [][]byte, _ error) {
	for i := range n {
		out = append(out, r.links[start+uint64(i)+1])
	}
	return out, nil
}

// recordedSepolia gives a leg 400 blocks below the recorded finalized head, and the headers from that head down.
func recordedSepolia(t *testing.T) (lift.BlockRef, *recordedLC, [][]byte) {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "lift", "pkg", "finality", "ethsepolia", "testdata", "finality_eth_sepolia2", "raw")
	file := func(p string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c, err := lift.DecodeContainer(file("gloas_latest/evidence.bin"), lift.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body, err := ethsepolia.DecodeBody(c.Body, lift.DefaultLimits(), 64, 16384)
	if err != nil {
		t.Fatal(err)
	}
	r := &recordedLC{body.LC.FinalUpdate.SSZ, map[uint64][]byte{}}
	links, err := os.ReadDir(filepath.Join(dir, "links"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range links {
		p, _ := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".ssz"), 10, 64)
		r.links[p] = file("links/" + e.Name())
	}
	f, err := lift.ReadHeader(body.Spine[400])
	if err != nil {
		t.Fatal(err)
	}
	return lift.BlockRef{Chain: lift.ChainSepolia, Number: f.Number, Hash: f.Hash, HeaderRLP: body.Spine[400]}, r, body.Spine[:500]
}

// strayedChain gives the same blocks of another chain, whole in itself.
func strayedChain(t *testing.T, spine [][]byte) [][]byte {
	t.Helper()
	out := make([][]byte, len(spine))
	var parent []byte
	for i := len(spine) - 1; i >= 0; i-- {
		var items [][]byte
		if err := rlp.DecodeBytes(spine[i], &items); err != nil {
			t.Fatal(err)
		}
		items[12] = []byte("another chain")
		if parent != nil {
			items[0] = parent
		}
		out[i], _ = rlp.EncodeToBytes(items)
		parent = crypto.Keccak256(out[i])
	}
	return out
}

// spineNode serves these headers by number and by hash. says is asked first, with the number of the question; when it answers itself it says true.
func spineNode(t *testing.T, spine [][]byte, says func(n int64, w http.ResponseWriter, r *http.Request) bool) (string, *atomic.Int64) {
	t.Helper()
	blocks := map[string]any{}
	for _, raw := range spine {
		var items [][]byte
		if err := rlp.DecodeBytes(raw, &items); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{"hash": crypto.Keccak256Hash(raw).Hex()}
		for i, x := range items {
			if name, number := strings.CutSuffix(fieldsOf[i], "#"); number {
				m[name] = "0x" + new(big.Int).SetBytes(x).Text(16)
			} else {
				m[name] = "0x" + hex.EncodeToString(x)
			}
		}
		blocks[m["number"].(string)], blocks[m["hash"].(string)] = m, m
	}
	asked := &atomic.Int64{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := asked.Add(1)
		var qs []struct {
			ID     int
			Params []any
		}
		_ = json.NewDecoder(r.Body).Decode(&qs)
		if says != nil && says(n, w, r) {
			return
		}
		var out []any
		for _, q := range qs {
			out = append(out, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": blocks[q.Params[0].(string)]})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(s.Close)
	return s.URL, asked
}

// fails answers the questions for which it says so with this status.
func fails(status int, when func(n int64) bool) func(int64, http.ResponseWriter, *http.Request) bool {
	return func(n int64, w http.ResponseWriter, _ *http.Request) bool {
		if when(n) {
			http.Error(w, "no", status)
		}
		return when(n)
	}
}

func sepoliaOver(t *testing.T, src *recordedLC, urls ...string) *ethsepolia.Prover {
	t.Helper()
	pins, err := lift.EmbeddedPins()
	if err != nil {
		t.Fatal(err)
	}
	p := &ethsepolia.Prover{Source: src, Exec: &ethsepolia.RPCHeaders{Endpoints: urls, Client: http.DefaultClient, BatchSize: 40}, Pins: pins, Verifier: ethsepolia.New(),
		ExtraLinks: src.links, Store: lift.NewMemCaptureStore()}
	remember([]any{p}, time.Now)
	return p
}

// One hiccup of the good node let a node on another chain of blocks to the front, where it stayed: no attempt of the leg came to a proof any more.
func TestAStrayNodeHoldsUpNoLegOfSepolia(t *testing.T) {
	leg, src, spine := recordedSepolia(t)
	stray, _ := spineNode(t, strayedChain(t, spine), nil)
	for name, urls := range map[string]func(good string) []string{
		"after the good one":  func(good string) []string { return []string{good, stray} },
		"before the good one": func(good string) []string { return []string{stray, good} },
	} {
		t.Run(name, func(t *testing.T) {
			good, asked := spineNode(t, spine, fails(http.StatusBadGateway, func(n int64) bool { return n == 4 }))
			p := sepoliaOver(t, src, urls(good)...)
			for i := 1; i <= 3; i++ {
				add, pend, err := p.BuildLeg(context.Background(), leg)
				if err != nil {
					t.Fatal(err)
				}
				if add != nil {
					return
				}
				t.Logf("attempt %d, the good node was asked %d times: %v", i, asked.Load(), pend.Judged)
			}
			t.Fatal("no proof in 3 attempts")
		})
	}
}

func TestAStrayNodeHoldsUpNoWalkOfArbitrum(t *testing.T) {
	_, _, spine := recordedSepolia(t)
	top, err := lift.ReadHeader(spine[0])
	if err != nil {
		t.Fatal(err)
	}
	stray, _ := spineNode(t, strayedChain(t, spine), nil)
	good, _ := spineNode(t, spine, fails(http.StatusForbidden, func(n int64) bool { return n == 1 }))
	p := &arbbuild.Prover{L1: &arbbuild.LiveL1{Endpoints: []string{good, stray}, HTTP: http.DefaultClient}}
	forget := remember([]any{p}, time.Now)
	ask := bothChains{&ethsepolia.RPCHeaders{}, p.L1}.each()["Arbitrum"]
	right := 0
	for range 5 {
		forget(p)
		if hs, err := ask(context.Background(), top.Number-50, top.Number, top.Hash); err == nil && len(hs) == 51 && bytes.Equal(hs[50], spine[0]) && bytes.Equal(hs[0], spine[50]) {
			right++
		}
	}
	if right < 4 { // the good node's own hiccup may cost one
		t.Fatalf("%d of 5 answers are of the right chain", right)
	}
}

// A node that asks to be left alone for a quarter of an hour is heard, whatever another one says before it; of two such waits the shorter one counts.
func TestTheWaitThatANodeAsksForIsKept(t *testing.T) {
	leg, src, spine := recordedSepolia(t)
	down := func() string {
		u, _ := spineNode(t, spine, fails(http.StatusBadGateway, func(n int64) bool { return n > 1 }))
		return u
	}
	busy := func(seconds string) string {
		u, _ := spineNode(t, spine, func(_ int64, w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", seconds)
			http.Error(w, "busy", http.StatusTooManyRequests)
			return true
		})
		return u
	}
	long, longer := busy("900"), busy("1500")
	for name, tc := range map[string]struct {
		urls     []string
		min, max time.Duration
	}{
		"after one that is down": {[]string{down(), long}, 14 * time.Minute, 16 * time.Minute},
		"two of them":            {[]string{down(), longer, long}, 14 * time.Minute, 16 * time.Minute},
	} {
		_, pend, err := sepoliaOver(t, src, tc.urls...).BuildLeg(context.Background(), leg)
		if err != nil || pend == nil {
			t.Fatalf("%s: %v %v", name, pend, err)
		}
		if in := time.Until(pend.ETA); in < tc.min || in > tc.max {
			t.Errorf("%s: the next attempt is in %s", name, in.Round(time.Second))
		}
		for _, u := range tc.urls {
			if !strings.Contains(pend.Error(), u) {
				t.Errorf("%s: nothing is said of %s in %v", name, u, pend)
			}
		}
	}
}

// Nodes that hang cost their patience once, and nothing of them stays behind.
func TestNothingStaysBehindAnAnswer(t *testing.T) {
	_, _, spine := recordedSepolia(t)
	top, _ := lift.ReadHeader(spine[0])
	var open atomic.Int64
	slow, _ := spineNode(t, spine, func(_ int64, _ http.ResponseWriter, r *http.Request) bool {
		open.Add(1)
		defer open.Add(-1)
		<-r.Context().Done()
		return true
	})
	good, _ := spineNode(t, spine, nil)
	client := &http.Client{Transport: &http.Transport{}}
	before := goruntime.NumGoroutine()
	ask := over(client, slow, good).each()["Sepolia"]
	for range 2 {
		start := time.Now()
		if hs, err := ask(context.Background(), top.Number-39, top.Number, common.Hash(top.Hash)); err != nil || len(hs) != 40 || time.Since(start) > 2*batchPatience {
			t.Fatalf("%d headers, %v after %s", len(hs), err, time.Since(start))
		}
	}
	client.CloseIdleConnections()
	for range 100 {
		if open.Load() == 0 && goruntime.NumGoroutine() <= before+4 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%d requests are open, goroutines %d -> %d", open.Load(), before, goruntime.NumGoroutine())
}
