package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Slots gives the values that storage slots had after the block in which a leg ran, for the gateway, whose customer said beforehand what they must be (C07-A9, T-213). The
// leg is the one whose verified evidence has this core. The header is that of the block in the evidence, and each value is proven from its state root, whichever node gave the
// proof; what was never written is zero, by a proof as well. A value is a fact of the block: another transaction of it may have written the slot.
//
// The proof is kept as the addition `slots` of the core (ZKEV1 9.8), together with that of the slots that were asked before, and the finality keeper puts it into the file, so
// that the customer can check it alone. What he expects is not known here. A slot that was asked before is answered from there, also when no node has the state any more.
//
// What was named before the payment ran is answered from the proof that EarlySlots took while the block was new, when that is this very block. Else the nodes are asked now, and most have
// forgotten the state by then.
//
// store.ErrAbsent: no executed leg stands on this core. chain.ErrStateGone: the state is gone for good, see confirmed. Every other error says that nothing is known now, and never that a slot is zero.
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
	b = store.Block{Number: fmt.Sprint(s.Block), Hash: s.BlockHash}
	named, kept, _, err := w.kept(ctx, core, h)
	if err != nil {
		return b, nil, err
	}
	read, err := kept.Slots(want)
	if err != nil {
		var why error
		if read, why = w.fromEarly(ctx, k, kept, want); why == nil {
			err = nil
		} else {
			w.Log("%s: the nodes are asked for its storage slots at the final block %d: %v", subject(k), s.Block, why)
			began := w.now()
			read, err = c.SlotsAt(ctx, h, want)
			err = w.confirmed(c, h.Hash(), began, err)
			// Far back many nodes give no answer and never say that the state is gone. When the probe gets none either, it is no single failure.
			if red, _ := w.Probed(k.ChainID); errors.Is(err, chain.ErrStateGone) || err != nil && red > 0 {
				if bad := w.Store.MissSlots(context.WithoutCancel(ctx), k, store.NotNamed); bad != nil { // of one that was named the looks have said why
					w.Log("%s: %v", subject(k), bad)
				}
			}
		}
	} else if covers(named, want) {
		return b, read.Values, nil
	}
	if err == nil { // also when the nodes were there already: the file has to name each slot
		err = w.keepSlots(ctx, core, h, want, read.Nodes)
	}
	if err != nil {
		return b, nil, err
	}
	return b, read.Values, nil
}

func covers(named, want map[common.Address][]common.Hash) bool {
	for a, slots := range want {
		for _, s := range slots {
			if !slices.Contains(named[a], s) {
				return false
			}
		}
	}
	return true
}

// What one addition may hold: the verifier takes no more (ZKEV1 2.1).
const mostSlots, mostNodes = 1024, 8192

// kept gives the slots of the kept addition of a core, and the nodes with which it proves them; both are empty when there is none. An addition that does not hold is none.
// `was` is the hash of what is kept, also of one that does not hold.
func (w *Worker) kept(ctx context.Context, core string, h *types.Header) (of map[common.Address][]common.Hash, state chain.State, was string, err error) {
	of, state = map[common.Address][]common.Hash{}, chain.State{Header: h}
	raw, err := w.Store.SlotProof(ctx, core)
	if errors.Is(err, store.ErrAbsent) {
		return of, state, "", nil
	}
	if err != nil {
		return nil, state, "", err
	}
	var x evidence.Slots
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, state, "", err
	}
	was = evidence.Hash(raw)
	for _, a := range x.Accounts {
		for _, s := range a.Slots {
			of[common.HexToAddress(a.Address)] = append(of[common.HexToAddress(a.Address)], common.HexToHash(s))
		}
	}
	for _, n := range x.Nodes {
		state.Nodes = append(state.Nodes, common.FromHex(n))
	}
	if _, err := state.Slots(of); err != nil {
		w.Log("the kept proof of the storage slots of %s does not hold, and is made again: %v", core, err)
		return map[common.Address][]common.Hash{}, chain.State{Header: h}, was, nil
	}
	return of, state, was, nil
}

// keepSlots puts these slots into the addition of the core, beside those that it has. Another worker on the same store can do so at the same moment: then this one takes what that one
// has kept, and joins again.
func (w *Worker) keepSlots(ctx context.Context, core string, h *types.Header, want map[common.Address][]common.Hash, nodes [][]byte) error {
	w.proving.Lock()
	defer w.proving.Unlock()
	for again := 0; ; again++ {
		if err := w.joinSlots(ctx, core, h, want, nodes); !errors.Is(err, store.ErrMoved) || again == 20 {
			return err
		}
	}
}

func (w *Worker) joinSlots(ctx context.Context, core string, h *types.Header, want map[common.Address][]common.Hash, nodes [][]byte) error {
	of, state, was, err := w.kept(ctx, core, h)
	if err != nil {
		return err
	}
	for a, slots := range want {
		of[a] = append(of[a], slots...)
	}
	state.Nodes = append(state.Nodes, nodes...)
	raw, err := slotsFile(core, state, of)
	if errors.Is(err, errManySlots) { // the answer is proven all the same, and the proofs of before stay
		w.Log("the storage slots asked of %s are not put into its evidence: %v", core, err)
		return nil
	}
	if err != nil {
		return err
	}
	return w.Store.PutSlotProof(ctx, core, was, raw)
}

var errManySlots = errors.New("more slots or nodes than one file takes")

// slotsFile writes the addition: each account and slot once, ascending, and the nodes that prove them and no other.
func slotsFile(core string, state chain.State, of map[common.Address][]common.Hash) ([]byte, error) {
	proven, err := state.Slots(of)
	if err != nil {
		return nil, err
	}
	x, n := evidence.Slots{Core: core, Nodes: evidence.Hexes(proven.Nodes)}, 0
	for _, a := range slices.SortedFunc(maps.Keys(of), common.Address.Cmp) {
		slots := slices.Clone(of[a])
		slices.SortFunc(slots, func(a, b common.Hash) int { return bytes.Compare(a[:], b[:]) })
		slots = slices.Compact(slots)
		one := evidence.SlotAccount{Address: evidence.Hex(a[:])}
		for _, s := range slots {
			one.Slots = append(one.Slots, evidence.Hex(s[:]))
		}
		x.Accounts, n = append(x.Accounts, one), n+len(slots)
	}
	if n > mostSlots || len(x.Nodes) > mostNodes {
		return nil, errManySlots
	}
	return evidence.Bytes(&x)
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
