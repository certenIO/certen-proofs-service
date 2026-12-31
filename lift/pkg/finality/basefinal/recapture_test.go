package basefinal

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/finality"
)

// What is captured holds against its block before it is kept, and a kept capture that never can hold is taken again (T-523).

// madeWorld is the published world with another game, whose state is made by spec.
func madeWorld(t *testing.T, spec SynthSpec) (*liveWorld, *SynthOut) {
	t.Helper()
	w := loadLive(t)
	spec.CreatedAt, spec.ResolvedAt = 1791000000, 1791000000+432300
	o, err := BuildSynth(w.bp, spec)
	if err != nil {
		t.Fatal(err)
	}
	w.leg, w.body.GameProxy, w.body.GameCode, w.body.Nodes = o.Leg, o.Body.GameProxy, o.Body.GameCode, o.Body.Nodes
	w.expect["created_at"], w.expect["resolved_at"], w.expect["expected_resolution"] = fmt.Sprint(spec.CreatedAt), fmt.Sprint(spec.ResolvedAt), fmt.Sprint(spec.CreatedAt+432000)
	for _, raw := range o.Body.L2Spine {
		h, err := finality.ReadHeader(raw)
		if err != nil {
			t.Fatal(err)
		}
		w.l2[h.Number] = HeaderInfo{Raw: raw, Hash: h.Hash, Parent: h.ParentHash, Number: h.Number, Timestamp: h.Timestamp, StateRoot: h.StateRoot}
	}
	return w, o
}

// placeL1 has blocks with a state each. The block that is captured is the last one.
type placeL1 struct {
	fakeL1
	blocks   []HeaderInfo
	nodes    map[uint64][][]byte
	captures int
	silent   bool                       // no node gives a header by its hash
	byNumber func() (HeaderInfo, error) // what is said of a block by its number, in place of what is there
	lies     map[[32]byte]HeaderInfo    // what is said of a block by its hash, in place of what is there
}

func (l *placeL1) last() HeaderInfo                          { return l.blocks[len(l.blocks)-1] }
func (l *placeL1) ProofHead(context.Context) (uint64, error) { return l.last().Number + 12, nil }
func (l *placeL1) L1HeaderByNumber(_ context.Context, n uint64) (HeaderInfo, error) {
	if l.byNumber != nil && n != l.last().Number {
		return l.byNumber()
	}
	for _, h := range l.blocks {
		if h.Number == n {
			return h, nil
		}
	}
	return HeaderInfo{}, errors.New("no such block")
}
func (l *placeL1) L1HeaderByHash(ctx context.Context, h [32]byte) (HeaderInfo, error) {
	if x, ok := l.lies[h]; ok {
		return x, nil
	}
	for _, x := range l.blocks {
		if x.Hash == h && !l.silent {
			return x, nil
		}
	}
	return l.fakeL1.L1HeaderByHash(ctx, h)
}
func (l *placeL1) Code(context.Context, [20]byte, uint64) ([]byte, error) {
	l.captures++
	return l.w.body.GameCode, nil
}
func (l *placeL1) Proof(_ context.Context, _ [20]byte, _ [][32]byte, n uint64) (StateProof, error) {
	return StateProof{Nodes: l.nodes[n]}, nil
}

func (l *placeL1) add(root [32]byte, at uint64, nodes [][]byte) HeaderInfo {
	n := l.w.finalNum + 50 + uint64(len(l.blocks))
	h := HeaderInfo{Number: n, Hash: [32]byte{0x52, byte(len(l.blocks))}, StateRoot: root, Timestamp: at}
	l.blocks, l.nodes[n] = append(l.blocks, h), nodes
	return h
}

// play is a builder over the good world, and what a try of it gives.
type play struct {
	t     *testing.T
	w     *liveWorld
	good  *SynthOut
	l1    *placeL1
	store *MemStore
	over  uint64 // a time when the delay is over
}

func newPlay(t *testing.T) *play {
	w, o := madeWorld(t, SynthSpec{})
	return &play{t: t, w: w, good: o, store: &MemStore{}, over: 1791000000 + 432300 + 1200,
		l1: &placeL1{fakeL1: fakeL1{w: w}, nodes: map[uint64][][]byte{}}}
}

func (p *play) try() (*finality.PendingState, string) {
	p.t.Helper()
	b := p.w.builder(p.t, p.store)
	b.L1 = p.l1
	a, pend, err := b.buildLeg(context.Background(), p.w.leg, haveIncluded)
	if a != nil {
		p.t.Fatal("a proof of a block that is not final")
	}
	if err != nil {
		n, ok := finality.AsNamed(err)
		if !ok {
			p.t.Fatal(err)
		}
		return nil, n.Code
	}
	return pend, pend.Reason
}

func (p *play) kept() int {
	p.t.Helper()
	rows, err := Rows(context.Background(), p.store, uint64(Chain), ItemGame(p.w.body.GameProxy))
	if err != nil {
		p.t.Fatal(err)
	}
	return len(rows)
}

// goesOn: the last capture is there, holds, and only its block has to become final.
func (p *play) goesOn(captures int) {
	p.t.Helper()
	pend, _ := p.try()
	if pend == nil || pend.Reason != "block_not_yet_covered" || pend.Judged["latest_finalized_exec_number"] != p.w.finalNum || p.l1.captures != captures {
		p.t.Fatalf("%+v after %d captures", pend, p.l1.captures)
	}
}

type badState struct {
	name, says string
	put        func(p *play) HeaderInfo // a block of which nothing usable is captured
}

func badStates(t *testing.T) []badState {
	made := func(s SynthSpec) func(*play) HeaderInfo {
		return func(p *play) HeaderInfo {
			_, o := madeWorld(t, s)
			return p.l1.add(o.Root, p.over, o.Body.Nodes)
		}
	}
	open := StatusInProgress
	return []badState{
		{"proofs of another state", CodeL1StateProofInvalid, func(p *play) HeaderInfo { return p.l1.add([32]byte{1}, p.over, p.good.Body.Nodes) }},
		{"proofs with a part missing", CodeL1StateProofInvalid, func(p *play) HeaderInfo { return p.l1.add(p.good.Root, p.over, p.good.Body.Nodes[1:]) }},
		{"paused", CodeL1SystemPaused, made(SynthSpec{PauseZero: 1791400000})},
		{"the portal paused", CodeL1SystemPaused, made(SynthSpec{PausePort: 1791400000})},
		{"the block of the resolution", "within_finality_delay", func(p *play) HeaderInfo { return p.l1.add(p.good.Root, 1791000000+432300, p.good.Body.Nodes) }},
		{"a block before the resolution", "within_finality_delay", func(p *play) HeaderInfo {
			_, o := madeWorld(t, SynthSpec{Status: &open})
			return p.l1.add(o.Root, 1791000000+432300-12, o.Body.Nodes)
		}},
	}
}

func TestWhatDoesNotHoldAgainstItsBlockIsNotKept(t *testing.T) {
	for _, c := range badStates(t) {
		t.Run(c.name, func(t *testing.T) {
			p := newPlay(t)
			c.put(p)
			for n := 1; n <= 2; n++ {
				if _, says := p.try(); says != c.says || p.kept() != 0 || p.l1.captures != n {
					t.Fatalf("%s, want %s; %d kept after %d captures", says, c.says, p.kept(), p.l1.captures)
				}
			}
			p.l1.add(p.good.Root, p.over, p.good.Body.Nodes) // the node is well again, or the pause or the delay is over
			if pend, says := p.try(); says != "block_not_yet_covered" || pend.Judged["captured_l1_block"] != p.l1.last().Number || p.kept() != 1 {
				t.Fatalf("%s, %d kept", says, p.kept())
			}
			p.goesOn(3)
		})
	}
}

// What an older version has kept without that look.
func TestAKeptCaptureThatNeverHoldsIsTakenAgain(t *testing.T) {
	for _, c := range badStates(t) {
		t.Run(c.name, func(t *testing.T) {
			for _, older := range []bool{false, true} {
				p := newPlay(t)
				if older { // a good one below the bad one serves, and nothing is captured
					good := p.l1.add(p.good.Root, p.over-600, p.good.Body.Nodes)
					p.w.capture(t, p.store, good.Number, good.Hash)
				}
				bad := c.put(p)
				p.w.body.Nodes = p.l1.nodes[bad.Number]
				p.w.capture(t, p.store, bad.Number, bad.Hash)
				p.w.body.Nodes = p.good.Body.Nodes
				p.l1.add(p.good.Root, p.over, p.good.Body.Nodes)
				if older {
					p.goesOn(0)
					continue
				}
				if _, says := p.try(); says != "block_not_yet_covered" || p.l1.captures != 1 || p.kept() != 2 {
					t.Fatalf("%s after %d captures, %d kept", says, p.l1.captures, p.kept())
				}
				p.goesOn(1)
			}
		})
	}
}

// A refusal that another capture cannot change stays one.
func TestAKeptCaptureOfABlacklistedGameStaysARefusal(t *testing.T) {
	p := newPlay(t)
	_, o := madeWorld(t, SynthSpec{Blacklisted: true})
	bad := p.l1.add(o.Root, p.over, o.Body.Nodes)
	p.w.body.Nodes = o.Body.Nodes
	p.w.capture(t, p.store, bad.Number, bad.Hash)
	p.l1.add(o.Root, p.over+12, o.Body.Nodes)
	if _, says := p.try(); says != CodeGameBlacklisted || p.l1.captures != 0 {
		t.Fatalf("%s after %d captures", says, p.l1.captures)
	}
}

// A block whose header no node gives just now is not gone: its capture is good, and another one would only wait for a later block.
func TestASilentNodeLeadsToNoNewCapture(t *testing.T) {
	p := newPlay(t)
	good := p.l1.add(p.good.Root, p.over, p.good.Body.Nodes)
	p.w.capture(t, p.store, good.Number, good.Hash)
	p.l1.add(p.good.Root, p.over+120, p.good.Body.Nodes)
	p.l1.silent = true
	p.l1.byNumber = func() (HeaderInfo, error) { return HeaderInfo{}, errors.New("no answer") }
	if pend, says := p.try(); says != "l1_state_unavailable" || pend.Judged["block"] != good.Number || p.l1.captures != 0 {
		t.Fatalf("%s after %d captures", says, p.l1.captures)
	}
	p.l1.byNumber = nil // a node has the very block at that height
	p.goesOn(0)
	p.l1.byNumber = func() (HeaderInfo, error) {
		return HeaderInfo{Number: good.Number, Hash: [32]byte{9}, StateRoot: good.StateRoot, Timestamp: good.Timestamp}, nil
	}
	if _, says := p.try(); says != "block_not_yet_covered" || p.l1.captures != 1 { // the chain has another one there
		t.Fatalf("%s after %d captures", says, p.l1.captures)
	}
}

// replaced keeps a capture of a block that another one has replaced since. A node still gives it by its hash, and the proofs hold in it.
func (p *play) replaced(n uint64) {
	p.t.Helper()
	h := HeaderInfo{Number: n, Hash: [32]byte{0x53, byte(n)}, StateRoot: p.good.Root, Timestamp: p.over}
	p.l1.blocks = append(p.l1.blocks, h)
	p.w.capture(p.t, p.store, n, h.Hash)
}

// Only the way down from the final head says that the block is gone, and then the capture is gone too (T-523, L11).
func TestACaptureOfABlockThatWasReplacedIsTakenAgain(t *testing.T) {
	for name, below := range map[string]uint64{"the final head itself": 0, "a block below it": 3} {
		t.Run(name, func(t *testing.T) {
			p := newPlay(t)
			p.replaced(p.w.finalNum - below)
			p.l1.add(p.good.Root, p.over+600, p.good.Body.Nodes)
			if pend, says := p.try(); says != "block_not_yet_covered" || pend.Judged["captured_l1_block"] != p.l1.last().Number || p.l1.captures != 1 || p.kept() != 2 {
				t.Fatalf("%s after %d captures, %d kept", says, p.l1.captures, p.kept())
			}
			p.goesOn(1)
		})
	}
}

// A node that gives another header than the one it was asked for says nothing about the capture.
func TestAFalseHeaderOnTheWayDownDoesNotEndACapture(t *testing.T) {
	p := newPlay(t)
	p.replaced(p.w.finalNum - 1)
	p.l1.add(p.good.Root, p.over+600, p.good.Body.Nodes)
	top, err := p.l1.fakeL1.L1HeaderByNumber(context.Background(), p.w.finalNum)
	if err != nil {
		t.Fatal(err)
	}
	for asked, n := range map[[32]byte]uint64{top.Hash: top.Number, top.Parent: top.Number - 1} {
		p.l1.lies = map[[32]byte]HeaderInfo{asked: {Number: n, Hash: [32]byte{7}, Parent: top.Parent}}
		if pend, says := p.try(); says != "l1_state_unavailable" || pend.Judged["block"] != p.w.finalNum-1 || p.l1.captures != 0 {
			t.Fatalf("%d: %s after %d captures", n, says, p.l1.captures)
		}
	}
	p.l1.lies = nil
	if _, says := p.try(); says != "block_not_yet_covered" || p.l1.captures != 1 {
		t.Fatalf("%s after %d captures", says, p.l1.captures)
	}
}
