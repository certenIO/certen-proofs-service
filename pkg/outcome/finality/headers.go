package finality

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
)

// A proof of level 3 holds each header of Base or Arbitrum from the leg's block to the one that Ethereum speaks of: up to some thousands, one after the
// other, from public nodes that give a few in a second. What was read before the time of one attempt ran out is kept for the next one (T-273). A header is
// no evidence by itself: the proof is judged whole, and a chain's headers are dropped when the judgement of its proof is no.
const (
	headersKept = 40_000 // of each of the two chains, about 40 MB
	headerAge   = 12 * time.Hour
	headerChunk = 40 // as many as the library asks for in one call
)

type headerCache[H any] struct {
	mu   sync.Mutex
	now  func() time.Time
	have map[uint64]keptHeader[H]
}

type keptHeader[H any] struct {
	at time.Time
	h  H
}

func (c *headerCache[H]) get(n uint64) (H, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.have[n]
	if !ok || c.now().Sub(k.at) > headerAge {
		var none H
		return none, false
	}
	return k.h, true
}

func (c *headerCache[H]) put(n uint64, h H) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.have) >= headersKept {
		// The oldest quarter goes at once, so that not every new one looks through all. What an attempt has just read is the newest.
		order := slices.SortedFunc(maps.Keys(c.have), func(a, b uint64) int { return c.have[a].at.Compare(c.have[b].at) })
		for _, k := range order[:len(order)/4] {
			delete(c.have, k)
		}
	}
	c.have[n] = keptHeader[H]{c.now(), h}
}

func (c *headerCache[H]) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.have)
}

func newHeaderCache[H any](now func() time.Time) *headerCache[H] {
	return &headerCache[H]{now: now, have: map[uint64]keptHeader[H]{}}
}

// baseHeaders is the L2 of Base's prover with a memory.
type baseHeaders struct {
	basefinal.L2Source
	*headerCache[basefinal.HeaderInfo]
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

// arbHeaders is the L2 of Arbitrum's prover with a memory. It asks for the headers it lacks in chunks, so that a chunk that came is kept.
type arbHeaders struct {
	arbbuild.L2
	*headerCache[[]byte]
}

func (a *arbHeaders) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	if to < from {
		return a.L2.Headers(ctx, from, to)
	}
	var out [][]byte
	for n := from; n <= to; {
		if h, ok := a.get(n); ok {
			out = append(out, h)
			n++
			continue
		}
		end := n // the last one of this gap, and of this chunk
		for end < to && end-n+1 < headerChunk {
			if _, ok := a.get(end + 1); ok {
				break
			}
			end++
		}
		hs, err := a.L2.Headers(ctx, n, end)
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

// remember gives the provers of Base and Arbitrum a memory for headers, and returns what empties that of one prover.
func remember(provers []any, now func() time.Time) (forget func(prover any)) {
	all := map[any]func(){}
	for _, p := range provers {
		switch p := p.(type) {
		case *basefinal.Builder:
			c := newHeaderCache[basefinal.HeaderInfo](now)
			p.L2 = &baseHeaders{p.L2, c}
			all[p] = c.forget
		case *arbbuild.Prover:
			c := newHeaderCache[[]byte](now)
			p.L2 = &arbHeaders{p.L2, c}
			all[p] = c.forget
		}
	}
	return func(p any) {
		if f := all[p]; f != nil {
			f()
		}
	}
}
