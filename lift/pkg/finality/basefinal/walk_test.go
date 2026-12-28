package basefinal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/finality"
)

// A provider that answers with a true block, but not with the one whose hash was asked for.
func TestAnotherBlockThanTheOneAskedForIsRefused(t *testing.T) {
	z := "0x" + hex.EncodeToString(make([]byte, 32))
	blk := map[string]any{"parentHash": z, "sha3Uncles": z, "miner": z[:42], "stateRoot": z, "transactionsRoot": z, "receiptsRoot": z, "logsBloom": "0x00", "difficulty": "0x0",
		"number": "0x5", "gasLimit": "0x1", "gasUsed": "0x0", "timestamp": "0x1", "extraData": "0x", "mixHash": z, "nonce": "0x0000000000000000"}
	raw, err := headerFromBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	own, err := finality.ReadHeader(raw)
	if err != nil {
		t.Fatal(err)
	}
	blk["hash"] = "0x" + hex.EncodeToString(own.Hash[:])
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q struct{ ID any }
		_ = json.Unmarshal(b, &q)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": blk})
	}))
	defer s.Close()
	c := &RPC{BlockURLs: []string{s.URL}}
	if h, err := c.L1HeaderByHash(context.Background(), own.Hash); err != nil || h.Number != 5 {
		t.Fatalf("its own hash: block %d, %v", h.Number, err)
	}
	if h, err := c.L1HeaderByHash(context.Background(), [32]byte{0xaa}); err == nil {
		t.Fatalf("asked for another hash, and got block %d", h.Number)
	}
}

// roundL1 gives, for one hash, the block above it, as often as it is asked, whatever the time: a source with a memory that a provider has misled.
type roundL1 struct {
	L1Source
	child map[[32]byte]HeaderInfo
	ends  func()
	asked int
}

func (r *roundL1) L1HeaderByHash(ctx context.Context, h [32]byte) (HeaderInfo, error) {
	r.asked++
	if x, ok := r.child[h]; ok {
		return x, nil
	}
	if r.ends != nil && r.asked > 2 {
		r.ends()
	}
	return r.L1Source.L1HeaderByHash(context.WithoutCancel(ctx), h)
}

func TestTheWalkToTheBlockEnds(t *testing.T) {
	for _, name := range []string{"led round", "out of time"} {
		w := loadLive(t)
		store := &MemStore{}
		w.capture(t, store, w.body.StateBlock, aOf(w).Hash)
		b := w.builder(t, store)
		top, err := finality.ReadHeader(w.body.L1Spine[0])
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		l1 := &roundL1{L1Source: b.L1}
		if name == "led round" {
			l1.child = map[[32]byte]HeaderInfo{top.ParentHash: w.headers[top.Hash]}
		} else {
			l1.ends = stop
		}
		b.L1 = l1
		done := make(chan *finality.PendingState, 1)
		go func() {
			a, waits, _ := b.buildLeg(ctx, w.leg, finality.LevelSet(0).With(finality.LevelIncluded))
			if a != nil {
				t.Errorf("%s: a proof", name)
			}
			done <- waits
		}()
		select {
		case waits := <-done:
			if waits == nil || waits.Reason != "l1_state_unavailable" {
				t.Errorf("%s: it ended with %+v", name, waits)
			}
			if l1.asked > 10 {
				t.Errorf("%s: %d questions", name, l1.asked)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the walk goes on", name)
		}
		stop()
	}
}
