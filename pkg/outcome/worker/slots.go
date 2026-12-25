package worker

import (
	"context"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Slots gives the values that storage slots had after the block in which a leg ran, for the gateway, whose customer said beforehand what they must be (C07-A9, T-213). The
// leg is the one whose verified evidence has this core. The header is that of the block in the evidence, and each value is proven from its state root, whichever node gave the
// proof; what was never written is zero, by a proof as well. A value is a fact of the block: another transaction of it may have written the slot.
//
// store.ErrAbsent: no executed leg stands on this core. Every other error says that nothing is known now, and never that a slot is zero.
func (w *Worker) Slots(ctx context.Context, core string, k store.Key, want map[common.Address][]common.Hash) (b store.Block, got map[common.Address]map[common.Hash]common.Hash, err error) {
	if _, err := w.Store.(interface {
		Whole(ctx context.Context, core string) (string, error)
	}).Whole(ctx, core); err != nil { // only what the separate verifier has accepted counts
		return b, nil, err
	}
	s, err := w.outcome(ctx, core, k)
	if err != nil {
		return b, nil, err
	}
	c := w.Chains[k.ChainID]
	if s.Status != "executed" || c == nil {
		return b, nil, store.ErrAbsent
	}
	h, err := c.Header(ctx, s.Block)
	if err != nil {
		return b, nil, err
	}
	if h.Hash() != common.HexToHash(s.BlockHash) {
		return b, nil, fmt.Errorf("block %d of chain %d is %s now, and the evidence has %s", s.Block, k.ChainID, h.Hash(), s.BlockHash)
	}
	got, err = c.SlotsAt(ctx, h, want)
	return store.Block{Number: fmt.Sprint(s.Block), Hash: s.BlockHash}, got, err
}

// outcome is that outcome of a leg which has this core: the one of its row, or of its last correction with the core.
func (w *Worker) outcome(ctx context.Context, core string, k store.Key) (store.State, error) {
	s, err := w.Store.State(ctx, k)
	if err != nil || s.Evidence == core {
		return s, err
	}
	lines, err := w.Store.Corrections(ctx)
	if err != nil {
		return s, err
	}
	for _, c := range slices.Backward(lines) {
		if c.Key == k && c.State != nil && c.State.Evidence == core {
			return *c.State, nil
		}
	}
	return s, store.ErrAbsent
}
