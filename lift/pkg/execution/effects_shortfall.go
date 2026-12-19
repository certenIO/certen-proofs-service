// Made by tools/lift from pkg/execution/effects_shortfall.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// eventPresent reports whether an inclusion-proven log carries the committed event (same rule as the
// success gate, verifyExpectedEventsStrict).
func eventPresent(logs []LogEntry, exp ExpectedEvent) bool {
	var zero [32]byte
	for _, lg := range logs {
		if len(lg.Topics) == 0 || lg.Address != exp.Contract || lg.Topics[0] != exp.Topic0 {
			continue
		}
		if exp.DataHash != zero && crypto.Keccak256Hash(lg.Data) != common.Hash(exp.DataHash) {
			continue
		}
		return true
	}
	return false
}
