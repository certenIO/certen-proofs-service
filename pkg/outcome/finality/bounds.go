package finality

import (
	"time"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
)

// Bounds are how long after its block a leg may be without evidence of level 3 before a person is called. The times are the measured ones of
// V2_SPEC_S7.md 8.1 (runbooks/2026-10-proof-v2-completion/design), of 2026-10-17, with room for a few tries of an hour each.
var Bounds = map[uint64]time.Duration{
	// 13 to 19 minutes
	lift.ChainSepolia: 2 * time.Hour,
	// 65 to 108 minutes: Arbitrum confirms an assertion after 20 blocks of Ethereum Sepolia
	lift.ChainArbitrumSepolia: 6 * time.Hour,
	// 5.05 days: a game with one proof waits five days; and up to 70 minutes until there is a game for the block
	lift.ChainBaseSepolia: 132 * time.Hour,
	// 0 to 6 hours, the length of an epoch; two epochs and some, as for the worker's alarm awaiting_committee
	lift.ChainAdiri: 14 * time.Hour,
}
