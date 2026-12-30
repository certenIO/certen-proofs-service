package build

import (
	"context"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// hashedL1 notes the hash that a range must end with.
type hashedL1 struct {
	*fakeL1
	top  uint64
	last [32]byte
	n    int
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
}
