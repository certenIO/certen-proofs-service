package build

import (
	"context"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// hashedL1 notes the hashes that a range must begin or end with.
type hashedL1 struct {
	*fakeL1
	top  uint64
	last [32]byte
	n    int
	from [][3]any
}

func (h *hashedL1) HeadersFrom(ctx context.Context, from, to uint64, first [32]byte) ([][]byte, error) {
	h.from = append(h.from, [3]any{from, to, common.Hash(first)})
	return h.fakeL1.Headers(ctx, from, to)
}

func (h *hashedL1) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	h.top, h.last = to, last
	h.n++
	return h.fakeL1.Headers(ctx, from, to)
}

// The source of Ethereum's headers is told the hash that the light client has proven, and the proof is the same.
func TestTheSourceOfTheHeadersIsToldTheProvenHash(t *testing.T) {
	w := newWorld(t)
	src := &hashedL1{fakeL1: w.l1}
	w.p.L1 = src
	add, pend, err := w.build(t)
	if err != nil || add == nil {
		t.Fatalf("%v %v", pend, err)
	}
	if src.n != 1 || src.top != w.F || common.Hash(src.last) != crypto.Keccak256Hash(w.l1.headers[w.F]) {
		t.Fatalf("asked %d times, up to %d with the hash %x", src.n, src.top, src.last)
	}
	k := crypto.Keccak256Hash(w.l1.headers[w.K])
	if len(src.from) != 2 || src.from[0] != [3]any{w.K, w.K, k} || src.from[1] != [3]any{w.K, w.S, k} {
		t.Fatalf("the blocks of the confirmation and of its state were asked for with %v", src.from)
	}
}

// Whatever the source is, a block that is not the one of the log, or does not descend from it, is not taken: neither is a state proof asked for under it.
func TestTheBlocksOfAConfirmationAreHeldToItsLog(t *testing.T) {
	for name, block := range map[string]uint64{"the block of the confirmation": wK, "the block of its state": wK + 2} {
		w := newWorld(t)
		var items [][]byte
		if err := rlp.DecodeBytes(w.l1.headers[block], &items); err != nil {
			t.Fatal(err)
		}
		items[0] = make([]byte, 32)
		w.l1.headers[block], _ = rlp.EncodeToBytes(items)
		add, pend, err := w.build(t)
		if err != nil || add != nil || pend == nil || pend.Reason != PendingL1State || pend.Judged["block"] != block {
			t.Fatalf("%s: %v %v %v", name, add, pend, err)
		}
	}
}
