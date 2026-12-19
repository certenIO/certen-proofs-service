package strategy

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
)

// This file is not lifted. Two of the source's tests also check code that is not here: the validator's attestation message
// and the strategy that sends transactions. These are their observer halves, with the source's own pinned result hash.

func invarianceObservation() *ObservationResult {
	return &ObservationResult{
		TxHash: "0x9b1f0c4d5e6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e", BlockNumber: 9_412_007,
		BlockHash: "0x4f6c2e1d0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d", BlockTimestamp: time.Unix(1_790_000_000, 0).UTC(),
		Status: 1, Confirmations: 64, RequiredConfirmations: 12, IsFinalized: true,
		StateRoot: common.HexToHash("0x11"), TransactionsRoot: common.HexToHash("0x22"), ReceiptsRoot: common.HexToHash("0x33"),
		MerkleProof: []byte{0xf8, 0x51, 0x80}, ReceiptProof: []byte{0xf9, 0x01, 0x11, 0xa0}, BlockHeaderRLP: []byte{0xf9, 0x02, 0x1a},
		ChainName: "sepolia", ChainIDNumeric: 11155111,
	}
}

func populatedReplayGuard() *ethproof.ReplayGuardEvidence {
	return &ethproof.ReplayGuardEvidence{Version: ethproof.ReplayGuardDomain, Proof: &ethproof.ReplayGuardProof{
		Version: ethproof.ReplayGuardDomain, ChainID: 11155111, Generation: ethproof.AccountGenerationV7_3,
		Contract: common.HexToAddress("0x1019dbd51aaDAb221fEB6D7b6ffc96D4e5e321AC"),
		Slot:     ethproof.ReplaySlot{Key: common.HexToHash("0xab"), Base: 4, Derivation: ethproof.ReplayDerivation, Slot: ethproof.ReplaySlotFor(common.HexToHash("0xab"), 4)},
		After:    ethproof.SlotProof{AccountProof: nil, Value: common.BigToHash(common.Big1)},
		BeforeUnavailable: &ethproof.ReplayBeforeUnavailable{Reason: "state_unavailable",
			Providers: []ethproof.ReplayProviderFailure{{Host: "rpc.example", Error: "missing trie node"}}}}}
}

const (
	goldenResultHash = "614bb572128b7191e78867df3202a045375eea5d24d05238375d5381e5c42920"
)

func TestTheReplayGuardIsNoInputOfTheResultHash(t *testing.T) {
	plain, carrying := invarianceObservation(), invarianceObservation()
	carrying.ReplayGuard = populatedReplayGuard()
	named := invarianceObservation()
	named.ReplayGuard = &ethproof.ReplayGuardEvidence{Version: ethproof.ReplayGuardDomain, State: &ethproof.ReplayNamedState{
		State: ethproof.ReplayUnproven, Reason: ethproof.ReasonStateUnavailable, ChainID: 11155111, BlockNumber: 9_412_007}}

	h0 := computeResultHash(plain)
	for name, r := range map[string]*ObservationResult{"a proof": carrying, "a named state": named} {
		if h := computeResultHash(r); h != h0 {
			t.Fatalf("with %s the result hash is %x, without it %x", name, h, h0)
		}
	}
	if got := hex.EncodeToString(h0[:]); got != goldenResultHash {
		t.Errorf("computeResultHash = %s, pinned at 6811172 as %s", got, goldenResultHash)
	}
}

// The observation calls the settlement hook right after it starts the S6 capture.
func TestTheObserverCallsTheSettlementHook(t *testing.T) {
	b, err := os.ReadFile("evm_observer.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "o.replay.Begin(txHash)\n\t}\n\t// The S8 contract-identity capture starts at the same moment (capture_hooks.go); it cannot delay or fail this observation.\n\tnotifySettlementObserved(o.chainID, txHash)") {
		t.Fatal("notifySettlementObserved does not follow the S6 capture start")
	}
}
