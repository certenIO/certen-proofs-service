package finality

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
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
	*headerCache[uint64, []byte]                              // what leads to a finalized head
	given                        *headerCache[uint64, []byte] // what the running proof is made of
	doubted                      *headerCache[[32]byte, bool] // blocks of a confirmation in which nothing fitted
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

// HeadersFrom gives the block of a confirmation and the one of its state, before the light client has said what is final. The first is held to the hash that the log
// names, the others follow it. That is no proof, so they are not kept among those that a walk has proven; what comes next of these blocks is held to them.
func (a *arbL1) HeadersFrom(ctx context.Context, from, to uint64, first [32]byte) ([][]byte, error) {
	var hs [][]byte
	for n := from; n <= to; n++ {
		if h, ok := a.get(n); ok {
			hs = append(hs, h)
		}
	}
	if arbbuild.CheckFrom(hs, from, to, first) != nil { // a walk has not proven them all
		var err error
		if l, ok := a.L1.(arbbuild.HashedL1); ok {
			hs, err = l.HeadersFrom(ctx, from, to, first)
		} else {
			hs, err = a.L1.Headers(ctx, from, to)
		}
		if err == nil {
			err = arbbuild.CheckFrom(hs, from, to, first)
		}
		if err != nil {
			return nil, err
		}
	}
	for i, h := range hs {
		a.given.put(from+uint64(i), h)
	}
	return hs, nil
}

// Logs come from a node whose blocks are those that a walk has proven, as far as one has. No walk comes where the state proofs or the block do not fit the confirmation
// that a node names, as those of other nodes do not when that one is on another chain of blocks: then that confirmation is taken only when no node names another one
// (T-513). When all are in doubt it begins anew: a doubt can be wrong.
func (a *arbL1) Logs(ctx context.Context, addr common.Address, topics [][]common.Hash, from, to uint64) ([]arbbuild.Log, error) {
	inDoubt := func(l arbbuild.Log) bool { _, ok := a.doubted.get(l.BlockHash); return ok }
	logs, err := fittest(ctx, a.L1, false, func(ctx context.Context, n arbbuild.L1) ([]arbbuild.Log, error) {
		return n.Logs(ctx, addr, topics, from, to)
	},
		func(logs []arbbuild.Log) error {
			for _, l := range logs {
				if h, ok := a.get(l.Block); ok && crypto.Keccak256Hash(h) != l.BlockHash {
					return fmt.Errorf("its log is of a block %d %w", l.Block, errOther)
				}
			}
			return nil
		},
		func(logs []arbbuild.Log) worth {
			switch {
			case len(logs) == 0:
				return empty
			case slices.ContainsFunc(logs, inDoubt):
				return doubted
			}
			return firm
		})
	if slices.ContainsFunc(logs, inDoubt) {
		a.doubted.forget()
	}
	return logs, err
}

// doubt is called with the answer of all nodes about a block of the running proof. Where one of them spoke of another block, this one may be that of a stray node.
func (a *arbL1) doubt(n uint64, err error) {
	if h, ok := a.given.get(n); ok && errors.Is(err, errOther) {
		a.doubted.put(crypto.Keccak256Hash(h), true)
	}
}

func (a *arbL1) Block(ctx context.Context, n uint64) (*arbbuild.L1Block, error) {
	b, err := fitting(ctx, a.L1, false, func(ctx context.Context, l arbbuild.L1) (*arbbuild.L1Block, error) { return l.Block(ctx, n) },
		func(b *arbbuild.L1Block) error {
			if h, ok := a.given.get(n); ok && crypto.Keccak256Hash(h) != b.Hash {
				return fmt.Errorf("its block %d is %w", n, errOther)
			}
			return nil
		})
	a.doubt(n, err)
	return b, err
}

func (a *arbL1) Proof(ctx context.Context, addr common.Address, slots []common.Hash, n uint64) (*arbbuild.StateProof, error) {
	return a.ProofThat(ctx, addr, slots, n, func(*arbbuild.StateProof) error { return nil })
}

// ProofThat is the library's ProvingL1: a node whose answer does not hold is passed over at once, for the nodes keep the state of a block only for a short time (T-523).
func (a *arbL1) ProofThat(ctx context.Context, addr common.Address, slots []common.Hash, n uint64, holds func(*arbbuild.StateProof) error) (*arbbuild.StateProof, error) {
	p, err := fitting(ctx, a.L1, true, func(ctx context.Context, l arbbuild.L1) (*arbbuild.StateProof, error) {
		return l.Proof(ctx, addr, slots, n)
	},
		func(p *arbbuild.StateProof) error {
			if h, ok := a.given.get(n); ok {
				f, err := lift.ReadHeader(h)
				if err == nil {
					_, err = ethproof.VerifyAccount(f.StateRoot, addr, p.Account)
				}
				if err != nil {
					return fmt.Errorf("its state proof does not fit block %d: it is %w: %w", n, errOther, err)
				}
			}
			return holds(p)
		})
	a.doubt(n, err)
	return p, err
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
			given := newHeaderCache[uint64, []byte](now)
			doubted := newHeaderCache[[32]byte, bool](now)
			p.L1 = &arbL1{p.L1, l1, given, doubted}
			all[p] = func() { c.forget(); l1.forget(); given.forget(); doubted.forget() }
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
