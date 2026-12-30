// Copyright 2026 Certen Protocol

package build

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"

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
func (p *Prover) kept(ctx context.Context, key finality.CaptureKey, have finality.LevelSet, holds func([][]byte) error, take func() ([][]byte, error)) ([][]byte, *finality.PendingState, error) {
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
			err = holds(ns)
		}
		if err == nil {
			return ns, nil, nil
		}
		cause = "the kept state proofs do not hold at this block, and no node gave others that do"
	}
	ns, err := take()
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

// stateHolds says whether nodes prove, by the verifier's rule, the Rollup under root with these slots of it and the two logic accounts.
func stateHolds(arb *arbfinal.Pins, root common.Hash, nodes [][]byte, slots []common.Hash) error {
	acct, err := ethproof.VerifyAccount(root, arb.Rollup, nodes)
	if err != nil {
		return fmt.Errorf("the account of the Rollup: %w", err)
	}
	if !acct.Exists {
		return errors.New("there is no account of the Rollup")
	}
	for _, slot := range slots {
		w, err := ethproof.VerifySlot(acct.StorageRoot, slot, nodes)
		if err == nil && (slot == arb.AdminSlot || slot == arb.UserSlot) {
			_, err = ethproof.VerifyAccount(root, common.BytesToAddress(w[12:]), nodes)
		}
		if err != nil {
			return fmt.Errorf("slot %s of the Rollup: %w", slot, err)
		}
	}
	return nil
}

// walletSlot says whether the nodes prove what the callee is, as far as the verifier reads it, and whether it reads the account of the pinned implementation too.
func walletSlot(arb *arbfinal.Pins, root common.Hash, callee common.Address, account, slot [][]byte) (bool, error) {
	acct, err := ethproof.VerifyAccount(root, callee, account)
	if err != nil {
		return false, fmt.Errorf("the account of the wallet: %w", err)
	}
	if !acct.Exists || arb.LogicPins[acct.CodeHash] != arbfinal.RoleWalletProxy {
		return false, nil
	}
	word, err := ethproof.VerifySlot(acct.StorageRoot, arb.WalletImplSlot, slot)
	if err != nil {
		return false, fmt.Errorf("the implementation slot of the wallet: %w", err)
	}
	return word == common.BytesToHash(arb.WalletImpl[:]), nil
}

// walletHolds says whether nodes prove all that arbfinal.ProveWallet reads under root.
func walletHolds(arb *arbfinal.Pins, root common.Hash, callee common.Address, nodes [][]byte) error {
	impl, err := walletSlot(arb, root, callee, nodes, nodes)
	if err == nil && impl {
		_, err = ethproof.VerifyAccount(root, arb.WalletImpl, nodes)
	}
	return err
}
