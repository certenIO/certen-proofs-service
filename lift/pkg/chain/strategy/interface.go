// Made by tools/lift from pkg/chain/strategy/interface.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package strategy

import (
	"time"
	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/midnight"
)

// EventLog represents an event log from transaction execution
type EventLog struct {
	// Address is the contract that emitted the event
	Address string `json:"address"`

	// Topics are the indexed event parameters
	Topics []string `json:"topics"`

	// Data is the non-indexed event data
	Data []byte `json:"data"`

	// LogIndex within the transaction
	LogIndex uint `json:"log_index"`
}

// ObservationResult is the chain-agnostic observation result
type ObservationResult struct {
	// TxHash of the observed transaction
	TxHash string `json:"tx_hash"`

	// BlockNumber where the transaction was included
	BlockNumber uint64 `json:"block_number"`

	// BlockHash of the block
	BlockHash string `json:"block_hash"`

	// BlockTimestamp when the block was created
	BlockTimestamp time.Time `json:"block_timestamp"`

	// Status of the transaction (0=pending, 1=success, 2=failed)
	Status uint8 `json:"status"`

	// Confirmations is the current confirmation count
	Confirmations int `json:"confirmations"`

	// RequiredConfirmations needed for finality
	RequiredConfirmations int `json:"required_confirmations"`

	// IsFinalized indicates if transaction has reached finality
	IsFinalized bool `json:"is_finalized"`

	// ResultHash is the hash of the execution result
	ResultHash [32]byte `json:"result_hash"`

	// MerkleProof is the transaction's inclusion proof. On an EVM chain it is the JSON of an ethproof.InclusionProof
	// against TransactionsRoot (RB5-F16), bound into ResultHash.
	MerkleProof []byte `json:"merkle_proof,omitempty"`

	// ReceiptProof is the receipt's inclusion proof (EVM): the JSON of an ethproof.InclusionProof against ReceiptsRoot,
	// bound into ResultHash.
	ReceiptProof []byte `json:"receipt_proof,omitempty"`

	// BlockHeaderRLP is the block header the EVM inclusion proofs resolve from: it hashes to BlockHash, so the proofs
	// verify offline from the observation alone (ethproof.VerifySettlement). Bound into ResultHash.
	BlockHeaderRLP []byte `json:"block_header_rlp,omitempty"`

	// StateRoot from the block (for state proofs)
	StateRoot [32]byte `json:"state_root,omitempty"`

	// TransactionsRoot from the block
	TransactionsRoot [32]byte `json:"transactions_root,omitempty"`

	// ReceiptsRoot from the block (EVM)
	ReceiptsRoot [32]byte `json:"receipts_root,omitempty"`

	// RawReceipt is the receipt's consensus encoding; on an EVM chain, exactly the leaf ReceiptProof proves.
	RawReceipt []byte `json:"raw_receipt,omitempty"`

	// Logs from transaction execution
	Logs []EventLog `json:"logs,omitempty"`

	// GasUsed by the transaction
	GasUsed uint64 `json:"gas_used,omitempty"`

	// ObservedAt is when observation completed
	ObservedAt time.Time `json:"observed_at"`

	// ObserverValidatorID is the validator who observed
	ObserverValidatorID string `json:"observer_validator_id,omitempty"`

	// TxFrom is the transaction sender address
	TxFrom string `json:"tx_from,omitempty"`

	// TxTo is the address the transaction called, and TxSelector the first four bytes of its input
	// (the function it called), read from the transaction itself. Empty for a contract creation or a
	// call with no input.
	TxTo       string `json:"tx_to,omitempty"`
	TxSelector string `json:"tx_selector,omitempty"`

	// Chain identification (populated by each strategy)
	ChainName      string `json:"chain_name,omitempty"`
	ChainIDNumeric int64  `json:"chain_id_numeric,omitempty"`

	// ReplayGuard is the S6 evidence of an account settlement (RB10, domain tag certen:s6-replay:v1): the storage proof
	// that the transaction's replay-guard slot was consumed, or the named state saying it could not be proven. It is a
	// snapshot taken when the observation returns - the capture runs beside the observation from inclusion and is
	// finished in the background, so it may be absent here; the ethproof store is authoritative. It is NOT an input of
	// ResultHash (computeResultHash) or of the attestation: its bytes depend on which provider still served the state.
	ReplayGuard *ethproof.ReplayGuardEvidence `json:"replay_guard,omitempty"`

	// Midnight is a Midnight observation (ChainPlatformMidnight): the transaction, its block, its contract calls with the
	// state each left, and its unshielded outputs, all read from this validator's own indexer and checked final on its
	// own node. ResultHash is its ResultHash. Nil on every other platform.
	Midnight *midnight.Observation `json:"midnight,omitempty"`
}
