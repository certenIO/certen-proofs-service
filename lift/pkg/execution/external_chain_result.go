// Made by tools/lift from pkg/execution/external_chain_result.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"github.com/ethereum/go-ethereum/common"
)

// LogEntry represents an event log from the transaction
type LogEntry struct {
	Address common.Address `json:"address"`
	Topics  []common.Hash  `json:"topics"`
	Data    []byte         `json:"data"`
	Index   uint           `json:"index"`
}

// ExpectedEvent defines an event we expect to see in the logs
type ExpectedEvent struct {
	Contract common.Address `json:"contract"`
	Topic0   common.Hash    `json:"topic0"`              // Event signature
	DataHash [32]byte       `json:"data_hash,omitempty"` // Optional: hash of expected data
}

// ExpectedStateSlot is a committed storage-slot effect (RB-5): after execution, the
// contract `Account`'s storage slot `Slot` must hold `Value`, proven against the
// finalized block stateRoot.
type ExpectedStateSlot struct {
	Account common.Address `json:"account"`
	Slot    common.Hash    `json:"slot"`
	Value   common.Hash    `json:"value"`
}
