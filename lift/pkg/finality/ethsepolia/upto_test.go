package ethsepolia

import (
	"context"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/finality"
)

// hashedModel is a source over several nodes. It says which hash each range must end with.
type hashedModel struct {
	*modelHeaders
	t     *testing.T
	asked int
}

func (h *hashedModel) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	if h.asked++; crypto.Keccak256Hash(h.byNum[to]) != last {
		h.t.Errorf("range %d..%d is asked for with another hash: %x", from, to, last)
	}
	return h.modelHeaders.HeadersByNumber(ctx, from, to)
}

func (h *hashedModel) HeadersByNumber(_ context.Context, from, to uint64) ([][]byte, error) {
	h.t.Errorf("range %d..%d is asked for without its hash", from, to)
	return nil, &SourceError{}
}

// Each chunk of the spine is asked for with the hash that it must end with, so that a source of several nodes can leave one that is on another chain of blocks.
func TestEachChunkIsAskedForWithItsHash(t *testing.T) {
	l := loadRecorded(t, "gloas_latest")
	src := &hashedModel{modelHeaders: recordedModel(l, nil, 0, 0), t: t}
	p := &Prover{Source: l.source, Exec: src, Pins: embeddedPinsT(t), Verifier: New(), ExtraLinks: l.source.links, Store: finality.NewMemCaptureStore()}
	add, pend, err := p.BuildLeg(context.Background(), legAt(t, l, 200))
	if err != nil || add == nil {
		t.Fatalf("%v %v", pend, err)
	}
	if src.asked < 200/SpineWindow {
		t.Fatalf("%d ranges for 200 headers", src.asked)
	}
}
