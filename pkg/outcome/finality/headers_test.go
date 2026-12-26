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
	} {
		if got := spoiled(x.ctx, x.level, x.err); got != x.want {
			t.Errorf("level %d, %v: %v", x.level, x.err, got)
		}
	}
}

func TestTheHeadersKeptAreBounded(t *testing.T) {
	c := newHeaderCache[[]byte](time.Now)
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
				if _, ok := p.L2.(*baseHeaders); ok {
					found++
				}
			case *arbbuild.Prover:
				if _, ok := p.L2.(*arbHeaders); ok {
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
