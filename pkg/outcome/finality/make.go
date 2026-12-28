package finality

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/adiri"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/arbposted"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
	"github.com/certen/proofs-service/lift/pkg/finality/baseposted"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
	"github.com/certen/proofs-service/lift/pkg/finality/runtime"
)

// Config is the part "finality" of the worker's config. The URLs may hold keys, so they are never printed. A list that is missing is that of the library's
// measured public nodes; the nodes of the target chains are those of the chains' own "providers".
type Config struct {
	L1RPC   []string `json:"l1Rpc"`   // Ethereum Sepolia: blocks, receipts and logs
	L1Proof []string `json:"l1Proof"` // Ethereum Sepolia: eth_getProof near the head
	// L1Archive answers eth_getProof at every old block of Ethereum Sepolia. Without one nothing older than a quarter of an hour can be made again, so Base
	// and Arbitrum need it.
	L1Archive   []string `json:"l1Archive"`
	LightClient []string `json:"lightClient"` // the light client part of a beacon node's API
	Beacon      []string `json:"beacon"`      // blobs, which are gone after 18 days
	Pins        string   `json:"pins"`        // a file of finality pins, in place of those of this program; the separate verifier needs the same
	// NoLevel2 leaves the blobs alone, which are most of the disk that this takes: then the evidence goes from level 1 to 3.
	NoLevel2          bool    `json:"noLevel2"`
	CaptureSeconds    uint32  `json:"captureSeconds"`    // between two looks at Ethereum Sepolia; missing: 60
	Builders          int     `json:"builders"`          // proofs that are made at the same time; missing: 2
	RequestsPerSecond float64 `json:"requestsPerSecond"` // to one host, for all of this; missing: 5
}

// Maker makes one proof, or says for what it waits.
type Maker interface {
	Levels(chainID uint64) []lift.Level // that a proof can have here, ascending
	Make(ctx context.Context, h *types.Header, b lift.BlockRef, l lift.Level) ([]byte, *lift.PendingState, error)
	Judge(b lift.BlockRef, l lift.Level, raw []byte) error
}

// Library is the Maker over the finality library.
type Library struct {
	reg     *lift.Registry
	pins    *lift.Pins
	memory  *lift.MemoryBudget
	log     func(string, ...any)
	off     map[uint64]*lift.StateError
	noPosts bool
	forget  func(prover any) // the headers of Base and Arbitrum that are kept
	bodies  func(ctx context.Context, chainID uint64, h *types.Header) (*ethproof.Block, error)
}

const buildTime = 5 * time.Minute

// NewLibrary connects the library to its nodes. nodes are those of the target chains by id; bodies gives a checked block of one.
func NewLibrary(c Config, nodes map[uint64][]string, seen lift.CaptureStore, bodies func(context.Context, uint64, *types.Header) (*ethproof.Block, error), log func(string, ...any)) (*Library, error) {
	pins, err := Pins(c.Pins)
	if err != nil {
		return nil, fmt.Errorf("the finality pins: %w", err)
	}
	list := func(own, public []string) []string {
		if len(own) > 0 {
			return own
		}
		return public
	}
	if len(c.L1Archive) == 0 && (len(nodes[lift.ChainBaseSepolia]) > 0 || len(nodes[lift.ChainArbitrumSepolia]) > 0) {
		return nil, errors.New("finality of Base and Arbitrum needs l1Archive: without it nothing can be made again after a gap")
	}
	if c.CaptureSeconds > 600 { // the nearest proofs are gone after 100 blocks
		return nil, errors.New("captureSeconds is at most 600")
	}
	x := runtime.Config{
		L1RPC: list(c.L1RPC, runtime.DefaultL1RPCURLs), L1Proof: list(c.L1Proof, runtime.DefaultL1ProofURLs), Archive: c.L1Archive, ArchiveOrigin: "set",
		LC: list(c.LightClient, runtime.DefaultLCURLs), Beacon: list(c.Beacon, runtime.DefaultBeaconURLs),
		BaseL2: nodes[lift.ChainBaseSepolia], ArbL2: nodes[lift.ChainArbitrumSepolia], Adiri: nodes[lift.ChainAdiri], AdiriPF: nodes[lift.ChainAdiri],
		RateRPS: c.RequestsPerSecond, RateBurst: 5, MaxBatch: 40, BackoffRetries: 5, BackoffMax: time.Minute,
		CaptureEvery: time.Duration(c.CaptureSeconds) * time.Second, CaptureBytes: runtime.DefaultMaxCaptureBytesPerLeg, CaptureBlocks: 64,
		GapBlocks: runtime.DefaultGapBlocksPerTick, GapAuditSpacing: runtime.DefaultGapAuditSpacing,
		PrefixMax: runtime.DefaultPrefixMaxBlocks, PrefixLease: baseposted.DefaultLeaseSpan, PrefixChunk: int(baseposted.DefaultLeaseChunk), PrefixReprobe: 24 * time.Hour,
		PrefixArbScan: 2000, PrefixBackfill: true,
		BaseIndex: true, IndexGeneration: lift.DefaultIndexGeneration, ArbIndex: true, ArbIndexGeneration: lift.DefaultIndexGeneration, IndexBlocks: 128, IndexStep: 15 * time.Second,
		Concurrency: 1, Interval: time.Minute, BuildTimeout: buildTime, MemoryBudget: 1 << 30,
	}
	if len(c.L1Archive) == 0 {
		x.ArchiveOrigin = "unset"
	}
	if x.RateRPS <= 0 {
		x.RateRPS = 5
	}
	if x.CaptureEvery == 0 {
		x.CaptureEvery = time.Minute
	}
	http := runtime.NewTransport(x).Client(90 * time.Second)
	reg := lift.NewRegistry()
	w, err := runtime.Wire(x, runtime.Deps{Registry: reg, Store: seen, Logf: log, HTTP: http, Pins: pins, LC: &head{x.LC, pins, http, log, time.Now}})
	if err != nil {
		return nil, err
	}
	for id := range nodes {
		if st := w.Disabled[id]; st != nil {
			return nil, fmt.Errorf("the finality of chain %d: %w", id, st)
		}
	}
	var provers []any
	for id := range nodes {
		for _, p := range reg.Provers(id) {
			provers = append(provers, p)
		}
	}
	forget := remember(provers, time.Now)
	return &Library{reg: reg, forget: forget, pins: pins, memory: w.Upgrader.Memory, log: log, off: w.Disabled, noPosts: c.NoLevel2, bodies: bodies}, nil
}

// Watch looks at Ethereum Sepolia until ctx ends, and gives a function that waits for its end. Only level 2 needs what it sees.
func (l *Library) Watch(ctx context.Context) (wait func()) {
	if l.noPosts {
		return func() {}
	}
	off := map[uint64]bool{}
	for id := range l.off {
		off[id] = true
	}
	return lift.StartCapturers(ctx, l.reg, lift.SupervisorConfig{DisabledChains: off, DisabledReasons: l.off, Logf: l.log}).Wait
}

// Levels is Maker's.
func (l *Library) Levels(id uint64) []lift.Level {
	p, err := l.reg.Profile(id)
	if err != nil || l.off[id] != nil {
		return nil
	}
	var out []lift.Level
	for _, x := range p.Levels {
		if x.Stored() && !(l.noPosts && x == lift.LevelL1Posted && slices.Contains(p.Levels, lift.LevelFinalized)) {
			out = append(out, x)
		}
	}
	return out
}

// notOfHeaders: what these say of a leg stays, whatever is read again; such a leg must not empty the memory for all others at each try.
var notOfHeaders = []string{"finality_evidence_too_large", "confirmation_path_unproven", "game_challenger_wins"}

// spoiled: a proof of level 3, the only one with a chain of headers, was judged no, so what was read for it may be of blocks that were replaced. An error of a
// node or of the time says nothing about what was read.
func spoiled(ctx context.Context, level lift.Level, err error) bool {
	if err == nil || level != lift.LevelFinalized || ctx.Err() != nil {
		return false
	}
	named, ok := lift.AsNamed(err)
	return !ok || !strings.HasSuffix(named.Code, "_unavailable") && !slices.Contains(notOfHeaders, named.Code)
}

// Judge is Maker's: the library's own verifier under the same pins.
func (l *Library) Judge(b lift.BlockRef, level lift.Level, raw []byte) error {
	kind, err := lift.KindFor(b.Chain, level)
	if err != nil {
		return err
	}
	_, err = l.reg.JudgeAddendum(b, lift.Addendum{Level: level, Chain: b.Chain, Kind: kind, Evidence: raw}, l.pins)
	return err
}

// Make is Maker's. The block of a CONTROL or of an epoch's end need not hold a transaction of ours, and on Adiri and Ethereum Sepolia none at all; those
// chains' provers take the header alone. On Base each block has a transaction, by which its prover takes it.
func (l *Library) Make(ctx context.Context, h *types.Header, b lift.BlockRef, level lift.Level) ([]byte, *lift.PendingState, error) {
	ctx, stop := context.WithTimeout(lift.WithMemoryBudget(ctx, l.memory), buildTime)
	defer stop()
	have := lift.LevelSetOf(lift.LevelIncluded)
	var s *ethproof.Settlement
	for _, p := range l.reg.Provers(b.Chain) {
		var a *lift.Addendum
		var waits *lift.PendingState
		var err error
		switch p := p.(type) {
		case *adiri.Prover:
			if level == lift.LevelFinalized {
				a, waits, err = p.BuildLeg(ctx, b)
			}
		case *ethsepolia.Prover:
			if level == lift.LevelFinalized {
				a, waits, err = p.BuildLeg(ctx, b)
			}
		case *arbposted.Builder:
			if level == lift.LevelL1Posted {
				a, waits, err = p.BuildFor(ctx, b)
			}
		case *arbbuild.Prover:
			if level == lift.LevelFinalized {
				a, waits, err = p.BuildLeg(ctx, b, have)
			}
		default:
			if s == nil {
				block, err := l.bodies(ctx, b.Chain, h)
				if err != nil {
					return nil, nil, err
				}
				if len(block.Txs) == 0 {
					return nil, nil, fmt.Errorf("block %d of chain %d has no transaction", b.Number, b.Chain)
				}
				if s, err = block.Prove(crypto.Keccak256Hash(block.Txs[0]), 0); err != nil {
					return nil, nil, err
				}
			}
			a, waits, err = p.Build(ctx, s, have, level)
		}
		if base, ok := p.(*basefinal.Builder); ok && waits != nil && strings.HasSuffix(waits.Reason, "_unavailable") {
			if m, ok := base.L1.(*baseL1); ok { // a walk that goes on in the next try, and no missing block: the number says which
				l.log("finality: block %d on chain %d, level %d: %d headers of Ethereum are read so far", b.Number, b.Chain, level, m.size())
			}
		}
		if l.forget != nil && spoiled(ctx, level, err) {
			l.forget(p) // the prover judges what it made: its headers can be of blocks that were replaced
		}
		if err != nil || waits != nil {
			return nil, waits, err
		}
		if a != nil {
			if a.Chain != b.Chain || a.Level != level {
				return nil, nil, errors.New("the library made another proof than it was asked for")
			}
			err := l.Judge(b, level, a.Evidence)
			if l.forget != nil && spoiled(ctx, level, err) {
				l.forget(p)
			}
			return a.Evidence, nil, err
		}
	}
	return nil, nil, fmt.Errorf("nothing makes level %d of chain %d", level, b.Chain)
}
