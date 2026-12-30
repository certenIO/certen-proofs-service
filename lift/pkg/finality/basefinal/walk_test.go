package basefinal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// laterL1 has a head above the capture that is there, and serves the state of the game at it.
type laterL1 struct {
	fakeL1
	now      HeaderInfo // the block that is captured now
	captures int
}

func (l *laterL1) ProofHead(context.Context) (uint64, error) { return l.now.Number + 12, nil }
func (l *laterL1) L1HeaderByNumber(_ context.Context, n uint64) (HeaderInfo, error) {
	if n != l.now.Number {
		return HeaderInfo{}, io.EOF
	}
	return l.now, nil
}
func (l *laterL1) L1HeaderByHash(ctx context.Context, h [32]byte) (HeaderInfo, error) {
	if h == l.now.Hash {
		return l.now, nil
	}
	return l.fakeL1.L1HeaderByHash(ctx, h)
}
func (l *laterL1) Code(context.Context, [20]byte, uint64) ([]byte, error) {
	l.captures++
	return l.w.body.GameCode, nil
}
func (l *laterL1) Proof(context.Context, [20]byte, [][32]byte, uint64) (StateProof, error) {
	return StateProof{Nodes: l.w.body.Nodes}, nil
}

// A capture of the very block in which the game was resolved is within the delay for ever, by the time of its own block, even when the pinned delay is 0. Once the
// chain is past the delay the game is captured again (T-521: a leg on Base Sepolia waited for a moment that was over, and called a person after 132 hours).
func TestACaptureWithinTheDelayIsTakenAgainWhenTheDelayIsOver(t *testing.T) {
	for _, delay := range []uint64{0, 1000} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) { captureAgain(t, delay) })
	}
}

func captureAgain(t *testing.T, delay uint64) {
	w := loadLive(t)
	a := aOf(w)
	resolved, err := strconv.ParseUint(w.expect["resolved_at"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	store := &MemStore{}
	w.capture(t, store, a.Number, a.Hash)
	a.Timestamp = resolved + delay
	w.headers[a.Hash] = a
	b := w.builder(t, store)
	m := baseSection(t)
	for _, v := range m["impl_pins"].(map[string]any) {
		if row := v.(map[string]any); row["role"] == RoleASRImpl {
			row["finality_delay_seconds"] = delay
		}
	}
	b.Pins = pinsWith(t, m)
	b.Pins.EthSepolia = w.pins.EthSepolia
	l1 := &laterL1{fakeL1: fakeL1{w: w}, now: a}
	l1.now.Number, l1.now.Hash = w.finalNum+50, [32]byte{0x52, 0x21}
	b.L1 = l1
	try := func() *finality.PendingState {
		t.Helper()
		_, p, err := b.buildLeg(context.Background(), w.leg, finality.LevelSet(0).With(finality.LevelIncluded))
		if err != nil || p == nil {
			t.Fatalf("%v, %v", p, err)
		}
		return p
	}
	// the block that would be captured now is not past the delay either: another capture would be no better
	if p := try(); p.Reason != "within_finality_delay" || p.ETA.Unix() != int64(resolved+delay) || l1.captures != 0 {
		t.Fatalf("%s after %d captures", p.State().Canonical(), l1.captures)
	}
	l1.now.Timestamp = resolved + delay + 1
	if p := try(); p.Reason != "block_not_yet_covered" || p.Judged["captured_l1_block"] != l1.now.Number || l1.captures != 1 {
		t.Fatalf("%s after %d captures", p.State().Canonical(), l1.captures)
	}
	// and the new capture is the one that counts: only its block has to become final
	if p := try(); p.Reason != "block_not_yet_covered" || p.Judged["latest_finalized_exec_number"] != w.finalNum || l1.captures != 1 {
		t.Fatalf("%s after %d captures", p.State().Canonical(), l1.captures)
	}
}
