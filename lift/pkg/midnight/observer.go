// Made by tools/lift from pkg/midnight/observer.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package midnight

import (
	"math/big"
)

// Output is an unshielded output a transaction created.
type Output struct {
	Owner [32]byte
	Token [32]byte
	Value *big.Int
}

// Call is a contract call a transaction made, and the contract's state after it (serialized ContractState).
type Call struct {
	Address    [32]byte
	EntryPoint string
	State      []byte
}

// Observation is one finalized transaction.
type Observation struct {
	TxHash          string
	Height          uint64
	BlockHash       string // hex, no prefix
	BlockTimeMillis int64
	Status          string // the indexer's TransactionResultStatus: SUCCESS, PARTIAL_SUCCESS or FAILURE
	Calls           []Call
	Outputs         []Output
	FinalizedHeight uint64 // the node's finalized head when observed
}
