// Copyright 2026 Certen Protocol

package basefinal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/l1adapt"
	"github.com/certen/proofs-service/lift/pkg/finality/olderhead"
)

// GameInfo is one DisputeGameFactory list entry.
type GameInfo struct {
	Type      uint32
	CreatedAt uint64
	Proxy     [20]byte
}

// GameSource is the builder's view of the factory and of games at the L1 head. Nothing it returns is evidence: it only decides
// which game to capture and what to tell the operator; the captured proofs are verified under the finalized L1 state.
type GameSource interface {
	GameCount(ctx context.Context) (uint64, error)
	GameAt(ctx context.Context, index uint64) (GameInfo, error)
	Code(ctx context.Context, proxy [20]byte) ([]byte, error)
	Slot(ctx context.Context, proxy [20]byte, slot [32]byte) ([32]byte, error)
}

// L1Source adds the L1 headers by hash (not windowed) to the near-head proof source.
type L1Source interface {
	ProofSource
	L1HeaderByHash(ctx context.Context, h [32]byte) (HeaderInfo, error)
}

// L2Source serves Base Sepolia headers (not windowed).
type L2Source interface {
	L2HeaderByNumber(ctx context.Context, n uint64) (HeaderInfo, error)
}

// LCSource serves the L1 light-client evidence of the current finalized head and the beacon head slot it observed.
type LCSource interface {
	Finalized(ctx context.Context) (lc ethl1.LC, observedHeadSlot uint64, err error)
}

// Builder is the finality.Prover of Base Sepolia level 3 (V2_SPEC_S7 2.8): capture near the L1 head, attest once the finalized
// head covers A, and return only evidence its own Kind has verified.
type Builder struct {
	Pins      *finality.Pins
	Store     CaptureStore
	Games     GameSource
	L1        L1Source
	L2        L2Source
	LC        LCSource
	Now       func() time.Time
	Back      uint64   // capture this many blocks behind the proof provider head (default 12)
	Providers []string // names carried by the provider-window states
	MaxScan   int      // bound of the probes one covering-game search may make (default 64; a gallop and a bisection need about 2*log2(games))
}

// The builder-side unavailability states of this prover (class U, go_operational scope of testdata/finality/states.json). A builder never
// reports finality_verifier_failed for a failure that is not a verification: no evidence was built in these cases.
const (
	// CodeGameSourceUnavailable: a read of the factory, a game or the capture store failed (step names which, cause carries the redacted text).
	CodeGameSourceUnavailable = "finality_game_source_unavailable"
	// CodeCoveringGameUnavailable: the factory lists games but none of them covers the leg's block (reason names why).
	CodeCoveringGameUnavailable = "finality_covering_game_unavailable"
)

// The steps of finality_game_source_unavailable (closed set, states.json).
const (
	StepGameCount   = "game_count"
	StepGameAt      = "game_at"
	StepGameCode    = "game_code"
	StepGameSlot    = "game_slot"
	StepCaptureRows = "capture_rows"
)

// The reasons of finality_covering_game_unavailable (closed set, states.json).
const (
	ReasonGapBetweenGames = "gap_between_games"
	ReasonBeforeFirstGame = "before_first_game"
	ReasonProbeBound      = "probe_bound"
)

// The expected time of the game that covers a block that is newer than the newest game (V2_SPEC_S7 section 7 Base named states, annex
// R11-base-sepolia "Named states": the game is created about 30-70 minutes after the block; Q8: one game per 1164 s at the median and
// 1536 s at p90). The eta is the late end of that window; once it has passed, the next game slot at the p90 gap.
const (
	noGameLag       = 70 * time.Minute
	noGameNextSlot  = 1536 * time.Second
	etaBasisLag     = "annex_base_sepolia_game_lag_70min"
	etaBasisNextGap = "annex_base_sepolia_game_create_gap_p90_1536s"
)

func sourceUnavailable(step string, err error) *finality.StateError {
	return redactState(CodeGameSourceUnavailable, err, "chain", uint64(Chain), "kind", KindName, "step", step)
}

func (b *Builder) Chain() uint64 { return uint64(Chain) }

// Ceiling is the highest level this prover can return: finalized (the l1_posted prover is the sibling package's).
func (b *Builder) Ceiling() finality.Level { return finality.LevelFinalized }

// RegisterProver adds a Builder to a registry.
func RegisterProver(reg *finality.Registry, b *Builder) error { return reg.RegisterProver(b) }

func (b *Builder) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func reached(have finality.LevelSet) finality.Level {
	if have.Has(finality.LevelL1Posted) {
		return finality.LevelL1Posted
	}
	return finality.LevelIncluded
}

func (b *Builder) pending(have finality.LevelSet, reason string, eta time.Time, kv ...any) *finality.PendingState {
	p := &finality.PendingState{Chain: uint64(Chain), LevelReached: reached(have), NextLevel: finality.LevelFinalized, Reason: reason, ETA: eta, Judged: map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		p.Judged[fmt.Sprint(kv[i])] = kv[i+1]
	}
	return p
}

func redactState(code string, err error, kv ...any) *finality.StateError {
	return finality.NewState(code, append(kv, "cause", ethrpc.RedactText(err.Error()))...)
}

// gameFacts are the values decoded from a game proxy's code (spec 5.5 O3), used to choose the output-root anchor.
type gameFacts struct {
	Index    uint64
	Info     GameInfo
	Code     []byte
	Row      ImplRow
	Start    uint64
	L2Seq    uint64
	Interval uint64
}

func (b *Builder) facts(p *Pins, info GameInfo, code []byte, start uint64Reader) (gameFacts, error) {
	lay := p.Layouts[LayoutAggregateV1]
	tl := len(lay.CloneHead) + 2 + len(lay.CloneMid) + 20 + len(lay.CloneTail)
	f := gameFacts{Info: info, Code: code}
	if len(code) < tl+2+lay.ArgsBaseLen {
		return f, st(CodeGameUnrecognised, "reason", ReasonArgsLen)
	}
	var impl [20]byte
	copy(impl[:], code[len(lay.CloneHead)+2+len(lay.CloneMid):])
	for _, r := range p.Impl {
		if r.Role == RoleGameImpl && r.Impl == impl && r.Complete(p.Layouts) {
			f.Row = r
		}
	}
	if f.Row.Role == "" {
		return f, st(CodeContractIdentity, "role", RoleGameImpl, "address", impl, "code_hash", [32]byte{}, "judged_at", uint64(0))
	}
	f.L2Seq = binary.BigEndian.Uint64(code[tl+84+24 : tl+84+32])
	s, err := start(info.Proxy)
	if err != nil {
		return f, err
	}
	f.Start = s
	total := f.L2Seq - f.Start
	for _, pr := range f.Row.IntervalPairs {
		if pr[0] == total {
			f.Interval = pr[1]
		}
	}
	if f.Interval == 0 {
		return f, st(CodeGameUnrecognised, "reason", ReasonIntervalPair, "total", total, "n", uint64(f.Row.NIntermediate))
	}
	return f, nil
}

type uint64Reader func(proxy [20]byte) (uint64, error)

// Build implements finality.Prover for level 3 of Base Sepolia.
func (b *Builder) Build(ctx context.Context, s *ethproof.Settlement, have finality.LevelSet, target finality.Level) (*finality.Addendum, *finality.PendingState, error) {
	if target != finality.LevelFinalized {
		return nil, nil, nil // l1_posted is the sibling prover's level
	}
	leg, err := finality.DeriveIncluded(uint64(Chain), s)
	if err != nil {
		return nil, nil, err
	}
	return b.build(ctx, leg, have)
}

// build is Build for a leg block that level 1 has already derived.
func (b *Builder) build(ctx context.Context, leg finality.BlockRef, have finality.LevelSet) (*finality.Addendum, *finality.PendingState, error) {
	bp, err := ParsePins(b.Pins)
	if err != nil {
		return nil, nil, err
	}
	startOf := func(proxy [20]byte) (uint64, error) {
		w, err := b.Games.Slot(ctx, proxy, be32(slotGameStartL2Seq))
		if err != nil {
			return 0, sourceUnavailable(StepGameSlot, err)
		}
		return binary.BigEndian.Uint64(w[24:]), nil
	}
	g, pend, err := b.covering(ctx, bp, leg.Number, startOf, have)
	if err != nil || pend != nil {
		if pend != nil && pend.Reason == "no_covering_game" {
			b.stampNoGameETA(pend, leg)
		}
		return nil, pend, err
	}
	// the live view of the game decides between "wait" and "capture"
	w0, err := b.Games.Slot(ctx, g.Info.Proxy, be32(slotGameMain))
	if err != nil {
		return nil, nil, sourceUnavailable(StepGameSlot, err)
	}
	created, resolved, status := u64Of(w0, 0), u64Of(w0, 8), w0[15]
	switch status {
	case StatusInProgress:
		return nil, b.unresolved(ctx, g, created, have), nil
	case StatusChallengerWins:
		return nil, nil, st(CodeGameChallengerWins)
	}
	// the output-root anchor: the nearest intermediate root at or above the leg
	k := uint32((leg.Number - g.Start + g.Interval - 1) / g.Interval)
	outBlock := g.Start + g.Interval*uint64(k)
	l2, err := b.l2Headers(ctx, outBlock, leg.Number)
	if err != nil {
		return nil, nil, err
	}
	rows, err := Rows(ctx, b.Store, uint64(Chain), ItemGame(g.Info.Proxy))
	if err != nil {
		return nil, nil, sourceUnavailable(StepCaptureRows, err)
	}
	bodyOf := func(c GameCapture) Body {
		return Body{StateBlock: c.L1Block, GameProxy: c.Game, GameCode: c.GameCode, OutputRootIndex: k, L2Spine: l2, Nodes: c.Nodes}
	}
	judged := func(c GameCapture, h HeaderInfo) error {
		_, err := Judge(bp, ethl1.L1Block{Hash: h.Hash, Number: h.Number, StateRoot: h.StateRoot, Timestamp: h.Timestamp}, bodyOf(c), leg, ethl1.FinalizedHead{})
		return err
	}
	var silent *finality.PendingState
	for _, row := range rows {
		c, err := DecodeGameCapture(row.Data)
		if err != nil {
			continue
		}
		ah, there, err := b.blockOf(ctx, c)
		if err != nil { // it may be good, and another capture would only wait for a later block
			if silent == nil {
				silent = b.pending(have, "l1_state_unavailable", time.Time{}, "block", c.L1Block, "providers", b.Providers)
			}
			continue
		}
		if !there {
			continue // the capture's block is no longer a block of the canonical chain: it is not used
		}
		if jerr := judged(c, ah); jerr != nil {
			if n, ok := finality.AsNamed(jerr); ok && again(n.Code) {
				if n.Code == CodeGameWithinDelay {
					// a capture is judged by the time of its own block, so this one stays within the delay for ever. It is taken again once the block that
					// would be captured now is past the delay (T-521)
					delay, _ := n.Fields["delay"].(uint64)
					if now, err := b.captureTime(ctx); err != nil || now <= resolved || now-resolved <= delay {
						return nil, b.pending(have, "within_finality_delay", time.Unix(int64(resolved+delay), 0)), nil
					}
				}
				continue // captured before the game resolved, within the delay, in a pause, or with proofs that do not hold: recapture below
			}
			return nil, nil, jerr
		}
		add, pend, err := b.attest(ctx, bp, leg, bodyOf(c), ah, have)
		if errors.Is(err, errReplaced) {
			continue // a node still gives the block by its hash, and its proofs hold in it, but the chain has another one there: recapture below (T-523)
		}
		return add, pend, err
	}
	if silent != nil {
		return nil, silent, nil
	}
	// nothing usable captured: capture now, near the head, and wait for A to be final. What does not hold against its block is not kept, for it
	// never would, and the next try captures again (T-523)
	c, err := CaptureGame(ctx, b.L1, b.Store, bp, g.Info.Proxy, b.back(), judged)
	if n, ok := finality.AsNamed(err); ok {
		if n.Code == CodeGameNotResolved || n.Code == CodeGameWithinDelay { // the block that is captured is some behind the head
			delay, _ := n.Fields["delay"].(uint64)
			return nil, b.pending(have, "within_finality_delay", time.Unix(int64(resolved+delay+(b.back()+1)*l1Slot), 0)), nil
		}
		return nil, nil, err
	}
	if err != nil {
		return nil, b.pending(have, "l1_proof_window_unavailable", time.Time{}, "l1_block", uint64(0), "providers", b.Providers), nil
	}
	eta := b.now().Add(19 * time.Minute)
	return nil, b.pending(have, "block_not_yet_covered", eta, "latest_finalized_exec_number", uint64(0), "latest_finalized_slot", uint64(0), "observed_head_slot", uint64(0), "captured_l1_block", c.L1Block), nil
}

// l1Slot is the time in seconds from one block of Ethereum to the next.
const l1Slot = 12

var errReplaced = errors.New("the block of the capture is not in the chain of the final head")

// again says whether a kept capture with this verdict can be of no use any more, while a new one can.
func again(code string) bool {
	return code == CodeGameNotResolved || code == CodeGameWithinDelay || code == CodeL1StateProofInvalid || code == CodeL1SystemPaused
}

// blockOf gives the header of the block of a capture. That no node gives it by its hash is no answer: only another block at its height says that it is gone.
func (b *Builder) blockOf(ctx context.Context, c GameCapture) (h HeaderInfo, there bool, err error) {
	if h, err = b.L1.L1HeaderByHash(ctx, c.L1Hash); err == nil {
		return h, true, nil
	}
	h, err = b.L1.L1HeaderByNumber(ctx, c.L1Block)
	return h, err == nil && h.Hash == c.L1Hash, err
}

// captureTime is the time of the block that CaptureGame would take now.
func (b *Builder) captureTime(ctx context.Context) (uint64, error) {
	head, err := b.L1.ProofHead(ctx)
	if err != nil {
		return 0, err
	}
	if head < b.back() {
		return 0, fmt.Errorf("proof provider head %d below the capture offset", head)
	}
	h, err := b.L1.L1HeaderByNumber(ctx, head-b.back())
	return h.Timestamp, err
}

func (b *Builder) back() uint64 {
	if b.Back == 0 {
		return 12
	}
	return b.Back
}

func (b *Builder) l2Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	var out [][]byte
	for n := from; ; n-- {
		h, err := b.L2.L2HeaderByNumber(ctx, n)
		if err != nil {
			return nil, redactState("l2_header_unavailable", err, "block", n)
		}
		out = append(out, h.Raw)
		if n == to {
			return out, nil
		}
	}
}

// stampNoGameETA gives the pending no_covering_game its eta from the spec (see noGameLag): the block's time plus the late end of the
// 30-70 minute window; once that has passed, the next game slot at the p90 creation gap. The basis is carried so the figure is never
// mistaken for a measurement of this leg.
func (b *Builder) stampNoGameETA(p *finality.PendingState, leg finality.BlockRef) {
	h, err := finality.ReadHeader(leg.HeaderRLP)
	if err != nil {
		return // a leg without a readable header was refused at level 1; there is no time to count from
	}
	now := b.now()
	eta := time.Unix(int64(h.Timestamp), 0).Add(noGameLag)
	basis := etaBasisLag
	if !eta.After(now) {
		eta, basis = now.Add(noGameNextSlot), etaBasisNextGap
	}
	p.ETA = eta.UTC()
	if p.Judged == nil {
		p.Judged = map[string]any{}
	}
	p.Judged["eta_basis"] = basis
}

// covering finds the game whose range (start, l2seq] holds the leg block. The factory lists games in creation order and their
// l2SequenceNumber grows with it, so the first game whose sequence number reaches the block is searched for, galloping back from the
// newest game (a recent leg is a few probes away) and then bisecting. The distance in games cannot be estimated from one game's
// range: it is 600 L2 blocks before the Denim fork and 6000 after it (RB12-F2). Nothing here is evidence; the capture and the
// verifier judge the game found.
func (b *Builder) covering(ctx context.Context, bp *Pins, leg uint64, startOf uint64Reader, have finality.LevelSet) (gameFacts, *finality.PendingState, error) {
	count, err := b.Games.GameCount(ctx)
	if err != nil {
		return gameFacts{}, nil, sourceUnavailable(StepGameCount, err)
	}
	if count == 0 {
		return gameFacts{}, b.pending(have, "no_covering_game", time.Time{}, "leg_block", leg, "game_count", uint64(0)), nil
	}
	maxProbes := b.MaxScan
	if maxProbes == 0 {
		maxProbes = 64
	}
	loaded := map[uint64]gameFacts{}
	probes := 0
	load := func(i uint64) (gameFacts, error) {
		if f, ok := loaded[i]; ok {
			return f, nil
		}
		if probes++; probes > maxProbes {
			return gameFacts{}, st(CodeCoveringGameUnavailable, "chain", uint64(Chain), "kind", KindName, "reason", ReasonProbeBound, "leg_block", leg, "probes", uint64(maxProbes), "game_count", count)
		}
		info, err := b.Games.GameAt(ctx, i)
		if err != nil {
			return gameFacts{}, sourceUnavailable(StepGameAt, err)
		}
		code, err := b.Games.Code(ctx, info.Proxy)
		if err != nil {
			return gameFacts{}, sourceUnavailable(StepGameCode, err)
		}
		f, err := b.facts(bp, info, code, startOf)
		f.Index = i
		if err == nil {
			loaded[i] = f
		}
		return f, err
	}
	newest, err := load(count - 1)
	if err != nil {
		return gameFacts{}, nil, err
	}
	if leg > newest.L2Seq {
		return gameFacts{}, b.pending(have, "no_covering_game", time.Time{}, "leg_block", leg, "newest_l2_sequence_number", newest.L2Seq, "game_count", count), nil
	}
	// gallop: hi always holds a game that reaches the block, lo is the first index that may still be the answer
	hi, lo := count-1, uint64(0)
	for step := uint64(1); hi > 0; step *= 2 {
		j := uint64(0)
		if (count - 1) > step {
			j = count - 1 - step
		}
		f, err := load(j)
		if err != nil {
			return gameFacts{}, nil, err
		}
		if f.L2Seq >= leg {
			hi = j
			if j == 0 {
				break
			}
			continue
		}
		lo = j + 1
		break
	}
	for lo < hi {
		mid := lo + (hi-lo)/2
		f, err := load(mid)
		if err != nil {
			return gameFacts{}, nil, err
		}
		if f.L2Seq >= leg {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	f, err := load(hi)
	if err != nil {
		return gameFacts{}, nil, err
	}
	if leg > f.Start {
		return f, nil, nil
	}
	// the first game that reaches the block starts at or above it: the block lies between two games' ranges, or before the first game
	var prev uint64
	reason := ReasonBeforeFirstGame
	if hi > 0 {
		p, err := load(hi - 1)
		if err != nil {
			return gameFacts{}, nil, err
		}
		prev, reason = p.L2Seq, ReasonGapBetweenGames
	}
	return gameFacts{}, nil, st(CodeCoveringGameUnavailable, "chain", uint64(Chain), "kind", KindName, "reason", reason, "leg_block", leg,
		"game_index", hi, "game_start", f.Start, "game_l2_sequence_number", f.L2Seq, "previous_l2_sequence_number", prev, "game_count", count)
}

// unresolved is the pending state of a game still IN_PROGRESS: the upper bound of its resolution time and what the proofs on it
// are (expectedResolution can only decrease with a second proof or increase when a proof is nullified).
func (b *Builder) unresolved(ctx context.Context, g gameFacts, created uint64, have finality.LevelSet) *finality.PendingState {
	var exp, proofs uint64
	if w, err := b.Games.Slot(ctx, g.Info.Proxy, be32(slotGameExpectedRes)); err == nil {
		exp, proofs = u64Of(w, 0), u64Of(w, 8)
	}
	var gs GameState
	if w, err := b.Games.Slot(ctx, g.Info.Proxy, mapSlot(be32(0), mapGameProver)); err == nil {
		gs.TEEProver = w
	}
	if w, err := b.Games.Slot(ctx, g.Info.Proxy, mapSlot(be32(1), mapGameProver)); err == nil {
		gs.ZKProver = w
	}
	parent := "unknown"
	lay := b.pinsLayout()
	if lay.ArgsBaseLen > 0 {
		tl := len(lay.CloneHead) + 2 + len(lay.CloneMid) + 20 + len(lay.CloneTail)
		var pa [20]byte
		copy(pa[:], g.Code[tl+116:tl+136])
		if w, err := b.Games.Slot(ctx, pa, be32(slotGameMain)); err == nil {
			parent = fmt.Sprint(w[15])
		}
	}
	eta := time.Unix(int64(exp), 0)
	remaining := int64(exp) - b.now().Unix()
	if remaining < 0 {
		remaining = 0
	}
	return b.pending(have, "game_unresolved", eta, "createdAt", created, "expectedResolution", exp, "proofCount", proofs,
		"proof_system", gs.proofSystem(), "parent_status", parent, "seconds_remaining", uint64(remaining))
}

func (b *Builder) pinsLayout() GameLayout {
	bp, err := ParsePins(b.Pins)
	if err != nil {
		return GameLayout{}
	}
	return bp.Layouts[LayoutAggregateV1]
}

// attest assembles the container once the finalized head covers A and returns the addendum its own Kind has verified.
//
// errReplaced: the way down from the final head comes to another block than the one of the capture.
func (b *Builder) attest(ctx context.Context, bp *Pins, leg finality.BlockRef, body Body, a HeaderInfo, have finality.LevelSet) (*finality.Addendum, *finality.PendingState, error) {
	lc, headSlot, err := b.LC.Finalized(ctx)
	if err != nil {
		if pd := finality.PendingOf(err); pd != nil { // the ledger is too far behind the head: its own pending state with the periods and the eta (RB12 OPS-A2 item 6)
			return nil, b.pending(have, pd.Reason, pd.ETA, pd.JudgedPairs()...), nil
		}
		return nil, b.pending(have, "finality_lc_unavailable", time.Time{}, "endpoints", b.Providers), nil
	}
	es, err := b.Pins.Sepolia()
	if err != nil {
		return nil, nil, err
	}
	ep := l1adapt.Pins(es)
	head, err := ethl1.VerifyFinalizedHead(ep, lc)
	if err != nil {
		return nil, nil, st(CodeL1FinalityUnproven, "reason", LCRefused, "inner", faultCode(err))
	}
	exec, err := b.L1.L1HeaderByHash(ctx, head.ExecHash)
	if err != nil {
		return nil, b.pending(have, "l1_state_unavailable", time.Time{}, "block", head.Slot, "providers", b.Providers), nil
	}
	if exec.Number < a.Number {
		return nil, b.pending(have, "block_not_yet_covered", b.now().Add(7*time.Minute),
			"latest_finalized_exec_number", exec.Number, "latest_finalized_slot", head.Slot, "observed_head_slot", headSlot), nil
	}
	// a leg too far below the newest head is proven under the oldest finalized head that still covers it
	older, fits, err := olderhead.For(ep, olderhead.Head{LC: lc, Fin: head, Number: exec.Number}, a.Number, a.Number, func(hash [32]byte) (uint64, error) {
		h, err := b.L1.L1HeaderByHash(ctx, hash)
		return h.Number, err
	})
	last := head.ExecHash
	if err == nil && older.Fin.ExecHash != head.ExecHash {
		lc, last = older.LC, older.Fin.ExecHash
		exec, err = b.L1.L1HeaderByHash(ctx, last)
	}
	if err != nil || exec.Hash != last {
		return nil, b.pending(have, "l1_state_unavailable", time.Time{}, "block", a.Number, "providers", b.Providers), nil
	}
	if !fits {
		return nil, nil, finality.EvidenceTooLarge("l1Spine", exec.Number-a.Number+1, uint64(ep.MaxSpineHeaders))
	}
	spine := [][]byte{exec.Raw}
	cur := exec
	for cur.Number > a.Number {
		below, parent := cur.Number-1, cur.Parent
		// a source that answers with another block must not lead the walk round, nor one with a memory past the time that is given
		if cur, err = b.L1.L1HeaderByHash(ctx, parent); err != nil || cur.Number != below || cur.Hash != parent || ctx.Err() != nil {
			return nil, b.pending(have, "l1_state_unavailable", time.Time{}, "block", a.Number, "providers", b.Providers), nil
		}
		spine = append(spine, cur.Raw)
	}
	if cur.Hash != a.Hash {
		return nil, nil, errReplaced
	}
	body.LC, body.L1Spine = lc, spine
	lh, err := finality.ReadHeader(leg.HeaderRLP)
	if err != nil {
		return nil, nil, err
	}
	c := finality.Container{Header: finality.ContainerHeader{Kind: KindName, Chain: uint64(Chain), Level: finality.LevelFinalized, BlockNumber: lh.Number, BlockHash: lh.Hash}, Body: EncodeBody(body)}
	ev, encErr := c.Encode()
	if encErr != nil {
		return nil, nil, encErr
	}
	if _, err := (Kind{}).Verify(b.Pins, leg, ev); err != nil {
		return nil, nil, err
	}
	return &finality.Addendum{Level: finality.LevelFinalized, Chain: uint64(Chain), Kind: KindName, Evidence: ev}, nil, nil
}

func faultCode(err error) string {
	if f, ok := err.(*ethl1.Fault); ok {
		return f.Code
	}
	return ""
}
