package finality

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
)

// A proof of level 3 holds each header of Base or Arbitrum from the leg's block to the one that Ethereum speaks of: up to some thousands, one after the
// other, from public nodes that give a few in a second. What was read before the time of one attempt ran out is kept for the next one (T-273). A header is
// no evidence by itself: the proof is judged whole, and a chain's headers are dropped when the judgement of its proof is no.
const (
	headersKept = 40_000 // of each of the two chains, about 40 MB
	headerAge   = 12 * time.Hour
	headerChunk = 40          // as many as the library asks for in one call
	l1Chunk     = headerBatch // and of Ethereum
)

type headerCache[K comparable, H any] struct {
	mu   sync.Mutex
	now  func() time.Time
	have map[K]keptHeader[H]
}

type keptHeader[H any] struct {
	at time.Time
	h  H
}

func (c *headerCache[K, H]) get(n K) (H, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.have[n]
	if !ok || c.now().Sub(k.at) > headerAge {
		var none H
		return none, false
	}
	return k.h, true
}

func (c *headerCache[K, H]) put(n K, h H) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.have) >= headersKept {
		// The oldest quarter goes at once, so that not every new one looks through all. What an attempt has just read is the newest.
		order := slices.SortedFunc(maps.Keys(c.have), func(a, b K) int { return c.have[a].at.Compare(c.have[b].at) })
		for _, k := range order[:len(order)/4] {
			delete(c.have, k)
		}
	}
	c.have[n] = keptHeader[H]{c.now(), h}
}

func (c *headerCache[K, H]) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.have)
}

func (c *headerCache[K, H]) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.have)
}

func newHeaderCache[K comparable, H any](now func() time.Time) *headerCache[K, H] {
	return &headerCache[K, H]{now: now, have: map[K]keptHeader[H]{}}
}

// baseHeaders is the L2 of Base's prover with a memory.
type baseHeaders struct {
	basefinal.L2Source
	*headerCache[uint64, basefinal.HeaderInfo]
}

func (b *baseHeaders) L2HeaderByNumber(ctx context.Context, n uint64) (basefinal.HeaderInfo, error) {
	if h, ok := b.get(n); ok {
		return h, nil
	}
	h, err := b.L2Source.L2HeaderByNumber(ctx, n)
	if err == nil {
		b.put(n, h)
	}
	return h, err
}

// baseL1 is Base's view of Ethereum with a memory: its prover walks from the finalized head down to its block, one header in one question.
type baseL1 struct {
	basefinal.L1Source
	*headerCache[[32]byte, basefinal.HeaderInfo]
}

func (b *baseL1) L1HeaderByHash(ctx context.Context, hash [32]byte) (basefinal.HeaderInfo, error) {
	if h, ok := b.get(hash); ok {
		return h, nil
	}
	h, err := b.L1Source.L1HeaderByHash(ctx, hash)
	if err == nil {
		b.put(hash, h)
	}
	return h, err
}

// arbHeaders is the L2 of Arbitrum's prover with a memory. It asks for the headers it lacks in chunks, so that a chunk that came is kept.
type arbHeaders struct {
	arbbuild.L2
	*headerCache[uint64, []byte]
}

func (a *arbHeaders) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	return inChunks(ctx, a.headerCache, a.L2.Headers, from, to, headerChunk)
}

// arbL1 is Arbitrum's view of Ethereum with a memory. Its proof holds each header of Ethereum from the confirmation to the finalized head, 300 more in each
// hour: a proof that did not fit into the time of one attempt fitted into none after it (T-330).
type arbL1 struct {
	arbbuild.L1
	*headerCache[uint64, []byte]
}

// HeadersUpTo is the library's HashedL1. It goes down from the last header, whose hash the light client has proven, by the parents that the headers name: so what is
// kept, and what a node gives, is held to that hash one by one, and a header of another chain of blocks is neither used nor kept.
func (a *arbL1) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	if to < from {
		return nil, errors.New("no range of headers")
	}
	out := make([][]byte, to-from+1)
	for n := to; ; n-- {
		h, ok := a.get(n)
		f, err := lift.ReadHeader(h)
		if ok && err == nil && f.Hash == last {
			out[n-from], last = h, f.ParentHash
			if n == from {
				return out, nil
			}
			continue
		}
		low := n // the first one of this gap, and of this chunk
		for low > from && n-low+1 < l1Chunk {
			if _, ok := a.get(low - 1); ok {
				break
			}
			low--
		}
		hs, err := a.chunk(ctx, low, n, last)
		if err != nil {
			return nil, err
		}
		for i, h := range hs {
			a.put(low+uint64(i), h)
			out[low-from+uint64(i)] = h
		}
		if low == from {
			return out, nil
		}
		if f, err = lift.ReadHeader(hs[0]); err != nil {
			return nil, err
		}
		n, last = low, f.ParentHash
	}
}

func (a *arbL1) chunk(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	if l, ok := a.L1.(arbbuild.HashedL1); ok {
		return l.HeadersUpTo(ctx, from, to, last)
	}
	hs, err := a.L1.Headers(ctx, from, to)
	if err == nil {
		err = ethsepolia.CheckChain(hs, from, to, last)
	}
	if err != nil {
		return nil, err
	}
	return hs, nil
}

// Headers is asked for the block of a confirmation and the one of its state, before the light client has said what is final. Such an answer is held to nothing, so it
// is not kept. When it was of another chain of blocks the prover sees it at the end of its walk and waits; by then the right one is kept, and the next attempt has it.
func (a *arbL1) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	if h, ok := a.get(from); ok && from == to {
		return [][]byte{h}, nil
	}
	return a.L1.Headers(ctx, from, to)
}

// inChunks gives the headers from..to: those that are kept, and the others from ask, at most chunk in one call, each kept when it came.
func inChunks(ctx context.Context, a *headerCache[uint64, []byte], ask func(context.Context, uint64, uint64) ([][]byte, error), from, to, chunk uint64) ([][]byte, error) {
	if to < from {
		return ask(ctx, from, to)
	}
	var out [][]byte
	for n := from; n <= to; {
		if h, ok := a.get(n); ok {
			out = append(out, h)
			n++
			continue
		}
		end := n // the last one of this gap, and of this chunk
		for end < to && end-n+1 < chunk {
			if _, ok := a.get(end + 1); ok {
				break
			}
			end++
		}
		hs, err := ask(ctx, n, end)
		if err != nil {
			return nil, err
		}
		if uint64(len(hs)) != end-n+1 {
			return append(out, hs...), nil // not what was asked for: the prover counts them and says so
		}
		for i, h := range hs {
			a.put(n+uint64(i), h)
		}
		out = append(out, hs...)
		n = end + 1
	}
	return out, nil
}

// remember gives the provers of Base and Arbitrum a memory for headers, and all three the quickest node of Ethereum, and returns what empties that of one prover.
func remember(provers []any, now func() time.Time) (forget func(prover any)) {
	all := map[any]func(){}
	for _, p := range provers {
		switch p := p.(type) {
		case *basefinal.Builder:
			c := newHeaderCache[uint64, basefinal.HeaderInfo](now)
			p.L2 = &baseHeaders{p.L2, c}
			l1 := newHeaderCache[[32]byte, basefinal.HeaderInfo](now)
			if r, ok := p.L1.(*basefinal.RPC); ok {
				p.L1 = newQuickest(r)
			}
			p.L1 = &baseL1{p.L1, l1}
			all[p] = func() { c.forget(); l1.forget() }
		case *arbbuild.Prover:
			c := newHeaderCache[uint64, []byte](now)
			p.L2 = &arbHeaders{p.L2, c}
			l1 := newHeaderCache[uint64, []byte](now)
			if r, ok := p.L1.(*arbbuild.LiveL1); ok {
				p.L1 = newQuickestArb(r)
			}
			p.L1 = &arbL1{p.L1, l1}
			all[p] = func() { c.forget(); l1.forget() }
		case *ethsepolia.Prover: // it has a memory of its own, in the store
			if r, ok := p.Exec.(*ethsepolia.RPCHeaders); ok {
				p.Exec = newQuickestSpine(r)
			}
		}
	}
	return func(p any) {
		if f := all[p]; f != nil {
			f()
		}
	}
}
