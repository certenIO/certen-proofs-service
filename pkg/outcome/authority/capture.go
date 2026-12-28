package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// Node is what one Accumulate node shows: its answers to queries, and the /commit of a height of the partition's consensus.
type Node struct {
	Name   string
	Query  Source
	Commit func(ctx context.Context, height uint64) ([]byte, error)
}

// Head is a header, with the steps to it from one that the core reaches; without steps the core reaches it itself. A Hash of zeros takes the
// node's: that is for the block after the payment's, whose header the payment's proof binds, and the verifier of the file judges it.
type Head struct {
	Height uint64
	Hash   [32]byte
	Steps  []rules.Step
}

// Want says what leg is asked about.
type Want struct {
	Core    string
	Account string   // the principal, a URL
	Tx      [32]byte // its transaction
	Raw     []byte   // the transaction's encoding
	Block   uint64   // that executed it
	ChainID string   // of the consensus: network and partition; empty takes the node's header's
}

// Capture makes the addition for a leg. A node serves past state only for a while, so the newest head is given first; the first addition that the
// check takes is the answer. Nothing that a node says is believed: the headers are held against the light client's, and Check has the last word.
func Capture(ctx context.Context, nodes []Node, w Want, heads []Head) ([]byte, error) {
	var errs []error
	for _, h := range heads {
		for _, n := range nodes {
			raw, err := capture(ctx, n, w, h)
			if err == nil {
				return raw, nil
			}
			errs = append(errs, fmt.Errorf("%s at header %d: %w", n.Name, h.Height, err))
			if ctx.Err() != nil {
				return nil, errors.Join(errs...)
			}
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("no node or no header to take who approved from")
	}
	return nil, errors.Join(errs...)
}

func capture(ctx context.Context, n Node, w Want, h Head) ([]byte, error) {
	in, err := n.Query(ctx, w.Account, map[string]any{"queryType": "chain", "name": "main", "entry": hexed(w.Tx[:])})
	if err != nil {
		return nil, err
	}
	var at struct{ Index *uint64 }
	if err := json.Unmarshal(in, &at); err != nil || at.Index == nil {
		return nil, errors.New("the node does not say where the transaction stands on the main chain")
	}
	answer, err := n.Commit(ctx, h.Height)
	if err != nil {
		return nil, err
	}
	c, err := ReadCommit(answer)
	if err != nil {
		return nil, err
	}
	if c.Height != h.Height || h.Hash != ([32]byte{}) && c.Hash != h.Hash {
		return nil, errors.New("the node's header is not the light client's")
	}
	h.Hash = c.Hash
	if w.ChainID == "" {
		w.ChainID = c.ChainID
	}
	f := Facts{Core: w.Core, Account: w.Account, Tx: w.Tx, Raw: w.Raw, Height: w.Block + 1, Index: *at.Index, ChainID: w.ChainID,
		Headers: map[uint64][32]byte{h.Height: h.Hash},
		// the light client judged the steps when it took them, and the verifier of the file judges them again
		Steps: func([]rules.Step, map[uint64][32]byte, uint64) ([32]byte, error) { return h.Hash, nil }}
	a, err := Build(ctx, n.Query, f, c, h.Steps)
	if err != nil {
		return nil, err
	}
	raw, err := evidence.Bytes(a)
	if err != nil {
		return nil, err
	}
	if _, err := Check(raw, f); err != nil {
		return nil, err
	}
	return raw, nil
}
