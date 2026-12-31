// Copyright 2026 Certen Protocol

package build

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal"
)

// ProvingL1 is an L1 over several nodes that is told what a state proof must hold to. A node can answer with a proof that is none, and nodes keep the state of a block
// only for a short time: so another one has to be asked at once, not at a later try (T-523).
type ProvingL1 interface {
	// ProofThat is Proof, of the first node whose answer holds. Several nodes can be asked at once, so holds must change nothing.
	ProofThat(ctx context.Context, addr common.Address, slots []common.Hash, block uint64, holds func(*StateProof) error) (*StateProof, error)
}

// proofThat gives a state proof that holds, whatever the source is.
func proofThat(ctx context.Context, l L1, addr common.Address, slots []common.Hash, block uint64, holds func(*StateProof) error) (*StateProof, error) {
	var p *StateProof
	var err error
	if h, ok := l.(ProvingL1); ok {
		p, err = h.ProofThat(ctx, addr, slots, block, holds)
	} else {
		p, err = l.Proof(ctx, addr, slots, block)
	}
	if err == nil {
		err = holds(p)
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// accountProof gives the nodes of the proof of one account under root.
func (p *Prover) accountProof(ctx context.Context, addr common.Address, block uint64, root common.Hash) ([][]byte, error) {
	sp, err := proofThat(ctx, p.L1, addr, nil, block, func(sp *StateProof) error {
		_, err := ethproof.VerifyAccount(root, addr, sp.Account)
		return err
	})
	if err != nil {
		return nil, err
	}
	return sp.Account, nil
}

// secondRow is what the name of a row ends with that stands in for one that does not hold.
const secondRow = "/2"

// kept gives the proof nodes of a capture row that hold, or takes them from the nodes of Ethereum and keeps them. The table changes no row: one that cannot be read or
// does not hold (older versions kept proofs without a look, T-523) stays as it is and is passed over, and what replaces it is kept under a second name. When that one is
// taken too, the proof is made without keeping what it was made of.
//
// needed gives those of the nodes that prove what is asked, or says that they do not. Only those are kept and go on into the evidence, from a row as well as from a node of
// Ethereum: what else is among them proves nothing, but it can be more than the verifier takes (T-523, L29).
func (p *Prover) kept(ctx context.Context, key finality.CaptureKey, have finality.LevelSet, needed func([][]byte) ([][]byte, error), take func() ([][]byte, error)) ([][]byte, *finality.PendingState, error) {
	var free *finality.CaptureKey
	cause := "no node gave state proofs that hold at this block"
	for _, item := range []string{key.Item, key.Item + secondRow} {
		k := key
		k.Item = item
		stored, ok, err := p.Store.Get(ctx, k)
		if err != nil || !ok {
			if free == nil {
				free = &k
			}
			continue
		}
		ns, err := decodeNodes(stored)
		if err == nil {
			ns, err = needed(ns)
		}
		if err == nil {
			return ns, nil, nil
		}
		cause = "the kept state proofs do not hold at this block, and no node gave others that do"
	}
	ns, err := take()
	if err == nil {
		ns, err = needed(ns)
	}
	if err != nil {
		// near-head proofs are the one thing a late attempt cannot redo: a named state, never a weaker level
		if p.OnStatus != nil {
			p.OnStatus(PendingProofWindow, map[string]any{"l1_block": key.L1Block, "item": key.Item, "error": ethrpc.RedactText(err.Error())})
		}
		return nil, p.pending(have, PendingProofWindow, "l1_block", key.L1Block, "providers", p.L1.Providers(), "cause", cause), nil
	}
	if free != nil {
		// a conflict: another process has kept its own in the meantime, and these hold as well
		if err := p.Store.Put(ctx, *free, encodeNodes(ns)); err != nil && !errors.Is(err, finality.ErrCaptureConflict) {
			return nil, nil, finality.AtStage(finality.StageBuild, errors.New(ethrpc.RedactText(err.Error())))
		}
	}
	return ns, nil, nil
}

// slotsRead are the slots of the Rollup that the verifier reads at a block: at S the assertion, at K for a confirmation through a wallet the fast confirmer.
func slotsRead(arb *arbfinal.Pins, a *Assertion, atS, wallet bool) []common.Hash {
	slots := []common.Hash{arb.AdminSlot, arb.UserSlot}
	if atS {
		slots = append(slots, arbfinal.NodeSlot(a.Hash, arb.Layout.AssertionsSlot), arbfinal.ConfigSlot(a.Parent, arb.Layout.AssertionsSlot, arb.Layout.ConfigSlotOffset))
	}
	if wallet {
		slots = append(slots, common.BigToHash(new(big.Int).SetUint64(arb.Layout.FastConfirmerSlot)))
	}
	return slots
}

// walked reads accounts and slots by the verifier's rule, and gathers the nodes that the walks of their proofs have read, each once.
type walked struct {
	nodes, read [][]byte
	seen        map[common.Hash]bool
}

func (w *walked) walk(root common.Hash, key []byte) error {
	_, read, err := ethproof.ProofWalk(root, crypto.Keccak256(key), w.nodes)
	if err != nil {
		return err
	}
	if w.seen == nil {
		w.seen = map[common.Hash]bool{}
	}
	for _, n := range read {
		if h := crypto.Keccak256Hash(n); !w.seen[h] {
			w.seen[h], w.read = true, append(w.read, n)
		}
	}
	return nil
}

func (w *walked) account(root common.Hash, addr common.Address) (*ethproof.AccountState, error) {
	acct, err := ethproof.VerifyAccount(root, addr, w.nodes)
	if err != nil {
		return nil, err
	}
	return acct, w.walk(root, addr[:])
}

func (w *walked) slot(acct *ethproof.AccountState, slot common.Hash) (common.Hash, error) {
	if acct.StorageRoot == types.EmptyRootHash {
		return common.Hash{}, nil // there is no proof to walk
	}
	word, err := ethproof.VerifySlot(acct.StorageRoot, slot, w.nodes)
	if err != nil {
		return word, err
	}
	return word, w.walk(acct.StorageRoot, slot[:])
}

// rollup reads the Rollup under root with these slots of it, and gives the addresses of its two logic contracts.
func (w *walked) rollup(arb *arbfinal.Pins, root common.Hash, slots []common.Hash) (*ethproof.AccountState, []common.Address, error) {
	acct, err := w.account(root, arb.Rollup)
	if err != nil {
		return nil, nil, fmt.Errorf("the account of the Rollup: %w", err)
	}
	if !acct.Exists {
		return nil, nil, errors.New("there is no account of the Rollup")
	}
	var logic []common.Address
	for _, slot := range slots {
		word, err := w.slot(acct, slot)
		if err != nil {
			return nil, nil, fmt.Errorf("slot %s of the Rollup: %w", slot, err)
		}
		if slot == arb.AdminSlot || slot == arb.UserSlot {
			logic = append(logic, common.BytesToAddress(word[12:]))
		}
	}
	return acct, logic, nil
}

// stateNodes gives the nodes that prove, by the verifier's rule, the Rollup under root with the slots that are read and the two logic accounts. The nodes of the other
// slots are among them when they are there, so that the evidence is the same whether it is made from a row or from what the nodes of Ethereum say.
func stateNodes(arb *arbfinal.Pins, a *Assertion, root common.Hash, nodes [][]byte, read []common.Hash) ([][]byte, error) {
	w := &walked{nodes: nodes}
	acct, logic, err := w.rollup(arb, root, read)
	if err != nil {
		return nil, err
	}
	for _, l := range logic {
		if _, err := w.account(root, l); err != nil {
			return nil, fmt.Errorf("the account of the logic %s: %w", l, err)
		}
	}
	for _, slot := range slotsRead(arb, a, true, true) {
		_, _ = w.slot(acct, slot) // whether it is there or not
	}
	return w.read, nil
}

// wallet reads what the callee is, as far as the verifier does, and says whether it reads the account of the pinned implementation too.
func (w *walked) wallet(arb *arbfinal.Pins, root common.Hash, callee common.Address) (bool, error) {
	acct, err := w.account(root, callee)
	if err != nil {
		return false, fmt.Errorf("the account of the wallet: %w", err)
	}
	if !acct.Exists || arb.LogicPins[acct.CodeHash] != arbfinal.RoleWalletProxy {
		return false, nil
	}
	word, err := w.slot(acct, arb.WalletImplSlot)
	if err != nil {
		return false, fmt.Errorf("the implementation slot of the wallet: %w", err)
	}
	return word == common.BytesToHash(arb.WalletImpl[:]), nil
}

// walletNodes gives the nodes that prove all that arbfinal.ProveWallet reads under root.
func walletNodes(arb *arbfinal.Pins, root common.Hash, callee common.Address, nodes [][]byte) ([][]byte, error) {
	w := &walked{nodes: nodes}
	impl, err := w.wallet(arb, root, callee)
	if err == nil && impl {
		_, err = w.account(root, arb.WalletImpl)
	}
	if err != nil {
		return nil, err
	}
	return w.read, nil
}

// all are the nodes of an answer.
func (p *StateProof) all(slots ...common.Hash) [][]byte {
	out := append([][]byte(nil), p.Account...)
	for _, s := range slots {
		out = append(out, p.Storage[s]...)
	}
	return out
}
