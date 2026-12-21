// Made by tools/lift from pkg/execution/member_execution.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"fmt"
	"github.com/ethereum/go-ethereum/common"
)

// slotsHoldAt is committedSlotsHold over proofs already read: each committed slot needs a proof that
// verifies against stateRoot, and holds when that proven value is the committed one.
func slotsHoldAt(proofs []*StateProof, stateRoot common.Hash, state []ExpectedStateSlot) ([]bool, error) {
	holds := make([]bool, len(state))
	for i, want := range state {
		var p *StateProof
		for _, sp := range proofs {
			if sp != nil && sp.Account == want.Account && sp.Slot == want.Slot {
				p = sp
				break
			}
		}
		if p == nil || !p.Verify(stateRoot) {
			return nil, readErr(fmt.Errorf("committed slot %d on %s has no verifying state proof", i, want.Account.Hex()))
		}
		holds[i] = p.Value == want.Value
	}
	return holds, nil
}
