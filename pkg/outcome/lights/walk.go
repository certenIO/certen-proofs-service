// Package lights reads what the light clients of the release stored: their events, on a chain with one operator by walking every header
// (C07 DESIGN.md 4.3), and for each step that came through another contract the hop that proves it.
package lights

import (
	"context"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/pkg/outcome/chain"
)

// The events of a light client that move it, and the one of an anchor that changes a record.
var (
	headUpdated      = crypto.Keccak256Hash([]byte("HeadUpdated(uint64,bytes32,bytes32,uint64,uint32,bytes32,bytes32)"))
	headerBackfilled = crypto.Keccak256Hash([]byte("HeaderBackfilled(uint64,uint64,bytes32,bytes32,uint64,uint32,bytes32,bytes32)"))
	intentProven     = crypto.Keccak256Hash([]byte("IntentProven(bytes32,bytes32,bytes32,uint64,uint64,uint32,uint32)")) // of an anchor
	sectionAccepted  = crypto.Keccak256Hash([]byte("BatchSectionAccepted(bytes32,bytes)"))                               // of an anchor, for a batch
	checkpoint       = crypto.Keccak256Hash([]byte("Checkpoint(uint64,bytes32,bytes32,uint64,uint32)"))
)

// batch is how many headers one request asks for. The nodes of Adiri take no more than 100 questions at once.
const batch = 100

// ErrGap: a header or a list of receipts did not come, or does not fit. The cursor stays before it.
var ErrGap = errors.New("gap in the header walk")

// Cursor is the last block walked. Its hash is zero before the first block.
type Cursor struct {
	Number uint64
	Hash   common.Hash
}

// Walk goes from the cursor to the block `to`, which must be final, and finds every event of the light clients, or anchors, on the way. The hash of each
// header must be the parent hash of the next, so none can be left out; a block whose filter may hold such an event is opened whole, and its
// receipts must give the header's root, so no event can be left out either. commit gets each part that is complete, with the cursor after it.
func Walk(ctx context.Context, c *chain.Chain, at Cursor, to *types.Header, clients []common.Address, commit func(Cursor, []types.Log) error) error {
	for end := to.Number.Uint64(); at.Number < end; {
		last := min(at.Number+batch, end)
		headers, err := c.Headers(ctx, at.Number+1, last)
		if err != nil {
			return errors.Join(ErrGap, err)
		}
		var found []types.Log
		for _, h := range headers {
			if at.Hash != (common.Hash{}) && h.ParentHash != at.Hash {
				return fmt.Errorf("%w: block %s does not follow the one before it", ErrGap, h.Number)
			}
			at = Cursor{h.Number.Uint64(), h.Hash()}
			if !mayHold(h.Bloom, clients) {
				continue
			}
			b, err := c.Block(ctx, h)
			if err != nil {
				return errors.Join(ErrGap, err)
			}
			logs, err := logsOf(b, clients)
			if err != nil {
				return errors.Join(ErrGap, err)
			}
			found = append(found, logs...)
		}
		if at.Number == end && at.Hash != to.Hash() {
			return fmt.Errorf("%w: the walk does not end at the final block %s", ErrGap, to.Number)
		}
		if err := commit(at, found); err != nil {
			return err
		}
	}
	return nil
}

func mayHold(filter types.Bloom, clients []common.Address) bool {
	topic := filter.Test(headUpdated[:]) || filter.Test(headerBackfilled[:]) || filter.Test(checkpoint[:]) || filter.Test(intentProven[:]) || filter.Test(sectionAccepted[:])
	for _, a := range clients {
		if topic && filter.Test(a[:]) {
			return true
		}
	}
	return false
}

// logsOf are the logs of the addresses in a checked block, as a node would give them.
func logsOf(b *ethproof.Block, addresses []common.Address) ([]types.Log, error) {
	var out []types.Log
	index := uint(0)
	for i, raw := range b.Receipts {
		r, err := ethproof.DecodeReceiptLeaf(raw)
		if err != nil {
			return nil, err
		}
		for _, l := range r.Logs {
			for _, a := range addresses {
				if l.Address == a {
					out = append(out, types.Log{Address: a, Topics: l.Topics, Data: l.Data, BlockNumber: b.Header.Number.Uint64(), BlockHash: b.Header.Hash(),
						TxHash: crypto.Keccak256Hash(b.Txs[i]), TxIndex: uint(i), Index: index})
				}
			}
			index++
		}
	}
	return out, nil
}
