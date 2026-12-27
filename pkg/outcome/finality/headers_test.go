package finality

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
)

// slowL2 gives `left` headers and then nothing more, as a node does whose caller's time has run out.
type slowL2 struct {
	arbbuild.L2
	left, asked int
	fork        byte
}

var errTime = errors.New("context deadline exceeded")

func (s *slowL2) one(n uint64) ([]byte, error) {
	if s.left == 0 {
		return nil, errTime
	}
	s.left--
	s.asked++
	return []byte(fmt.Sprintf("%d/%d", n, s.fork)), nil
}

func (s *slowL2) L2HeaderByNumber(_ context.Context, n uint64) (basefinal.HeaderInfo, error) {
	raw, err := s.one(n)
	return basefinal.HeaderInfo{Raw: raw}, err
}

func (s *slowL2) Headers(_ context.Context, from, to uint64) (out [][]byte, err error) {
	for n := from; n <= to; n++ {
		raw, err := s.one(n)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

func TestHeadersReadBeforeTheTimeRanOutAreNotReadAgain(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	node := &slowL2{left: 1000}
	base, arb := &basefinal.Builder{L2: node}, &arbbuild.Prover{L2: node}
	forget := remember([]any{base, arb, "another prover"}, func() time.Time { return now })
	ctx := context.Background()

	walk := func() error { // the prover's own walk: down from the block that Ethereum speaks of
		for n := uint64(3000); n > 1500; n-- {
			h, err := base.L2.L2HeaderByNumber(ctx, n)
			if err != nil {
				return err
			}
			if string(h.Raw) != fmt.Sprintf("%d/%d", n, node.fork) {
				t.Fatalf("header %d is %q", n, h.Raw)
			}
		}
		return nil
	}
	if err := walk(); !errors.Is(err, errTime) {
		t.Fatalf("the first attempt ended with %v", err)
	}
	node.left = 1000
	if err := walk(); err != nil {
		t.Fatalf("the second attempt goes on where the first one ended: %v", err)
	}
	if node.asked != 1500 {
		t.Fatalf("%d headers were asked for, 1500 are needed", node.asked)
	}

	node.left, node.asked = 1000, 0
	if _, err := arb.L2.Headers(ctx, 1, 1500); !errors.Is(err, errTime) {
		t.Fatalf("Arbitrum: the first attempt ended with %v", err)
	}
	node.left = 1000
	hs, err := arb.L2.Headers(ctx, 1, 1500)
	if err != nil || len(hs) != 1500 {
		t.Fatalf("Arbitrum: %d headers, %v", len(hs), err)
	}
	for i, h := range hs {
		if string(h) != fmt.Sprintf("%d/0", i+1) {
			t.Fatalf("Arbitrum: header %d is %q", i+1, h)
		}
	}
	if node.asked != 1000+1500-1000 { // every chunk that came is kept
		t.Fatalf("Arbitrum: %d headers were asked for", node.asked)
	}
	node.asked = 0
	if hs, err := arb.L2.Headers(ctx, 700, 701); err != nil || len(hs) != 2 || node.asked != 0 {
		t.Fatalf("a part of what is kept: %d headers, %v, %d asked for", len(hs), err, node.asked)
	}

	// Another chain of blocks: what is kept does not outlive a judgement that says no, nor its age.
	for i, end := range []func(){func() { forget(base) }, func() { now = now.Add(headerAge + time.Second) }} {
		node.fork++
		node.left, node.asked = 10_000, 0
		end()
		if err := walk(); err != nil || node.asked != 1500 {
			t.Fatalf("end %d: %v, %d asked for", i, err, node.asked)
		}
	}
}

// slowL1 is Ethereum for both provers, as slowL2 is their chain.
type slowL1 struct {
	arbbuild.L1
	slowL2
}

func (s *slowL1) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	return s.slowL2.Headers(ctx, from, to)
}

type slowBaseL1 struct {
	basefinal.L1Source
	slowL2
}

func (s *slowBaseL1) L1HeaderByHash(ctx context.Context, h [32]byte) (basefinal.HeaderInfo, error) {
	return s.L2HeaderByNumber(ctx, uint64(h[0])<<8|uint64(h[1]))
}

// T-330: the finalized head is further away at each attempt. What the attempts before have read is not asked for again, or the proof is never made.
func TestTheHeadersOfEthereumAreReadOnce(t *testing.T) {
	ctx := context.Background()
	one := &slowL1{slowL2: slowL2{left: 1000}}
	two := &slowBaseL1{slowL2: slowL2{left: 1000}}
	arb, base := &arbbuild.Prover{L1: one}, &basefinal.Builder{L1: two}
	forget := remember([]any{arb, base}, time.Now)
	attempt := func(head uint64) (int, error) {
		hs, err := arb.L1.Headers(ctx, 1, head)
		for i, h := range hs {
			if string(h) != fmt.Sprintf("%d/%d", i+1, one.fork) {
				t.Fatalf("header %d is %q", i+1, h)
			}
		}
		return len(hs), err
	}
	for i, head := range []uint64{2500, 2600, 2700} {
		one.left = 1000
		n, err := attempt(head)
		if last := i == 2; last != (err == nil) || last && n != 2700 {
			t.Fatalf("attempt %d: %d headers, %v", i, n, err)
		}
	}
	if one.asked > 2700+2*l1Chunk {
		t.Fatalf("%d headers were asked for, 2700 are needed", one.asked)
	}
	walk := func(head int) error {
		for n := head; n > 0; n-- {
			if _, err := base.L1.L1HeaderByHash(ctx, [32]byte{byte(n >> 8), byte(n)}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(1500); !errors.Is(err, errTime) {
		t.Fatal(err)
	}
	two.left = 1000
	if err := walk(1600); err != nil || two.asked != 1600 {
		t.Fatalf("%v, %d headers were asked for, 1600 are needed", err, two.asked)
	}
	one.fork, one.left, two.asked, two.left = 1, 5000, 0, 5000 // the judgement of a proof was no
	forget(arb)
	forget(base)
	if n, err := attempt(2700); err != nil || n != 2700 {
		t.Fatalf("%d %v", n, err)
	}
	if err := walk(1600); err != nil || two.asked != 1600 {
		t.Fatalf("%v, %d", err, two.asked)
	}
}

func TestOnlyAJudgementEndsTheMemory(t *testing.T) {
	over, stop := context.WithCancel(context.Background())
	stop()
	for _, x := range []struct {
		ctx   context.Context
		level lift.Level
		err   error
		want  bool
	}{
		{context.Background(), lift.LevelFinalized, lift.NewState("l2_header_unavailable", "block", 7), false},
		{context.Background(), lift.LevelFinalized, lift.NewState("l2_headers_unavailable"), false},
		{over, lift.LevelFinalized, errors.New("anything"), false},
		{context.Background(), lift.LevelFinalized, errors.New("header chain broken"), true},
		{context.Background(), lift.LevelL1Posted, errors.New("header chain broken"), false},
		{context.Background(), lift.LevelFinalized, nil, false},
		{context.Background(), lift.LevelFinalized, lift.NewState("game_not_resolved"), true},
		{context.Background(), lift.LevelFinalized, lift.NewState("finality_evidence_too_large"), false},
		{context.Background(), lift.LevelFinalized, lift.NewState("confirmation_path_unproven"), false},
		{context.Background(), lift.LevelFinalized, lift.NewState("game_challenger_wins"), false},
	} {
		if got := spoiled(x.ctx, x.level, x.err); got != x.want {
			t.Errorf("level %d, %v: %v", x.level, x.err, got)
		}
	}
}

func TestTheHeadersKeptAreBounded(t *testing.T) {
	c := newHeaderCache[uint64, []byte](time.Now)
	at := time.Unix(0, 0)
	c.now = func() time.Time { return at }
	for n := uint64(0); n < headersKept+500; n++ {
		at = at.Add(time.Millisecond)
		c.put(n, []byte{1})
	}
	if len(c.have) > headersKept {
		t.Fatalf("%d headers are kept", len(c.have))
	}
	for n := uint64(headersKept / 2); n < headersKept+500; n++ { // what an attempt has just read stays whole
		if _, ok := c.get(n); !ok {
			t.Fatalf("header %d is gone, and older ones were there", n)
		}
	}
}

func TestTheLibraryKeepsHeaders(t *testing.T) {
	l := library(t, Config{L1Archive: []string{"http://127.0.0.1:1"}})
	found := 0
	for _, id := range []uint64{lift.ChainBaseSepolia, lift.ChainArbitrumSepolia} {
		for _, p := range l.reg.Provers(id) {
			switch p := p.(type) {
			case *basefinal.Builder:
				_, l1 := p.L1.(*baseL1)
				if _, ok := p.L2.(*baseHeaders); ok && l1 {
					found++
				}
			case *arbbuild.Prover:
				_, l1 := p.L1.(*arbL1)
				if _, ok := p.L2.(*arbHeaders); ok && l1 {
					found++
				}
			}
		}
	}
	if found != 2 {
		t.Fatalf("%d provers of level 3 keep the headers they read, not 2", found)
	}
}

// Errors of another chain, and of level 2, leave the headers of Base alone; so do those of a node.
func TestOnlyItsOwnProofEndsAChainsMemory(t *testing.T) {
	node := &slowL2{left: 10}
	base, arb := &basefinal.Builder{L2: node}, &arbbuild.Prover{L2: node}
	forget := remember([]any{base, arb}, time.Now)
	ctx := context.Background()
	read := func() int {
		node.left, node.asked = 10, 0
		if _, err := base.L2.L2HeaderByNumber(ctx, 5); err != nil {
			t.Fatal(err)
		}
		return node.asked
	}
	read()
	forget(arb)
	forget("a prover without a memory")
	if read() != 0 {
		t.Fatal("the headers of Base went with those of Arbitrum")
	}
	forget(base)
	if read() != 1 {
		t.Fatal("the headers of Base are still there")
	}
}

// A header that was replaced, or that a node gave wrongly, must not hold up a leg until it is old: the block of a confirmation and the finalized head are asked
// for at each attempt, and when they are others than those kept, nothing that was read stays.
func TestAnotherBlockAtTheEndOfARangeEndsTheMemory(t *testing.T) {
	node := &slowL1{slowL2: slowL2{left: 10_000}}
	arb := &arbbuild.Prover{L1: node, L2: node}
	remember([]any{arb}, time.Now)
	ctx := context.Background()
	all := func(from, to uint64, fork byte, asked int) {
		t.Helper()
		node.asked = 0
		hs, err := arb.L1.Headers(ctx, from, to)
		if err != nil || uint64(len(hs)) != to-from+1 || node.asked != asked {
			t.Fatalf("%d headers, %v, %d asked for, not %d", len(hs), err, node.asked, asked)
		}
		for i, h := range hs {
			if string(h) != fmt.Sprintf("%d/%d", from+uint64(i), fork) {
				t.Fatalf("header %d is %q", from+uint64(i), h)
			}
		}
	}
	if _, err := arb.L2.Headers(ctx, 1, 100); err != nil {
		t.Fatal(err)
	}
	all(1, 500, 0, 500)
	all(1, 500, 0, 1)
	node.fork = 1
	all(300, 300, 1, 1) // the block of the confirmation alone
	all(1, 500, 1, 499) // all but that one
	node.fork = 2
	all(1, 500, 2, 500) // the finalized head
	node.asked = 0
	if hs, err := arb.L2.Headers(ctx, 1, 100); err != nil || node.asked != 0 || string(hs[0]) != "1/0" {
		t.Fatalf("the headers of Arbitrum itself went too: %v, %d asked for", err, node.asked)
	}
	node.left = 0
	if hs, err := arb.L1.Headers(ctx, 1, 500); !errors.Is(err, errTime) || hs != nil {
		t.Fatalf("a node that gives nothing: %d headers, %v", len(hs), err)
	}
}
