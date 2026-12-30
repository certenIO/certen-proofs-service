package finality

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
)

// patience is how long one node is waited for before the next one is asked beside it. Public nodes answer a header in a tenth of a second.
const (
	patience      = 2 * time.Second
	batchPatience = 5 * time.Second // for a batch of headers
	headerBatch   = 20              // headers in one request to a node of Ethereum: Tenderly's public node answers 429 to each batch of more, however long is waited (T-496)
)

// row are the nodes that can answer one question. The answer is held to a hash by whoever asks, so it is as good from any node: a node that is slow or refuses is
// not waited for, and the one that answered is the first to be asked the next time. The library itself asks them in the order of the settings, each time anew: with
// a slow one in front a proof of thousands of headers was not done in hours (T-439), and with one that refuses in front not at all (T-496).
type row[N comparable] struct {
	patience time.Duration
	mu       sync.Mutex
	nodes    []N // each with one address
}

func ask[N comparable, H any](all context.Context, r *row[N], one func(context.Context, N) (H, error)) (H, error) {
	r.mu.Lock()
	nodes := slices.Clone(r.nodes)
	r.mu.Unlock()
	var none H
	if len(nodes) == 0 {
		return none, errors.New("no node of Ethereum is named")
	}
	ctx, stop := context.WithCancel(all) // who is still being asked when an answer is there need not go on
	defer stop()
	type answer struct {
		from N
		h    H
		err  error
	}
	answers := make(chan answer, len(nodes))
	asked := 0
	ask := func() {
		n := nodes[asked]
		asked++
		go func() {
			h, err := one(ctx, n)
			answers <- answer{n, h, err}
		}()
	}
	ask()
	next := time.NewTicker(r.patience)
	defer next.Stop()
	var bad []error
	for {
		select {
		case <-all.Done():
			return none, errors.Join(append(bad, all.Err())...)
		case <-next.C:
			if asked < len(nodes) {
				ask()
			}
		case a := <-answers:
			if a.err == nil {
				r.first(a.from)
				return a.h, nil
			}
			if bad = append(bad, a.err); len(bad) == len(nodes) {
				return none, errors.Join(bad...)
			}
			if len(bad) == asked {
				ask()
				next.Reset(r.patience)
			}
		}
	}
}

// first puts the node that has answered before all others.
func (r *row[N]) first(n N) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.nodes, n); i > 0 {
		r.nodes = slices.Insert(slices.Delete(slices.Clone(r.nodes), i, i+1), 0, n)
	}
}

// quickest is Base's view of Ethereum: one header by its hash.
type quickest struct {
	basefinal.L1Source
	row[*basefinal.RPC]
}

func newQuickest(r *basefinal.RPC) *quickest {
	q := &quickest{L1Source: r, row: row[*basefinal.RPC]{patience: patience}}
	for _, u := range r.BlockURLs {
		one := *r
		one.BlockURLs = []string{u}
		q.nodes = append(q.nodes, &one)
	}
	return q
}

func (q *quickest) L1HeaderByHash(ctx context.Context, hash [32]byte) (basefinal.HeaderInfo, error) {
	return ask(ctx, &q.row, func(ctx context.Context, n *basefinal.RPC) (basefinal.HeaderInfo, error) {
		return n.L1HeaderByHash(ctx, hash)
	})
}

// quickestSpine is where the prover of Ethereum Sepolia reads its headers. Each node has a pace of its own, so that one that refuses does not slow down the others.
type quickestSpine struct{ row[*ethsepolia.RPCHeaders] }

func newQuickestSpine(r *ethsepolia.RPCHeaders) *quickestSpine {
	q := &quickestSpine{row[*ethsepolia.RPCHeaders]{patience: batchPatience}}
	for _, u := range r.Endpoints {
		q.nodes = append(q.nodes, &ethsepolia.RPCHeaders{Endpoints: []string{u}, Client: r.Client, BatchSize: headerBatch, MinGap: r.MinGap, MaxRetryAfter: r.MaxRetryAfter})
	}
	return q
}

func (q *quickestSpine) HeaderByHash(ctx context.Context, hash [32]byte) ([]byte, error) {
	return ask(ctx, &q.row, func(ctx context.Context, n *ethsepolia.RPCHeaders) ([]byte, error) { return n.HeaderByHash(ctx, hash) })
}

func (q *quickestSpine) HeadersByNumber(ctx context.Context, from, to uint64) ([][]byte, error) {
	return ask(ctx, &q.row, func(ctx context.Context, n *ethsepolia.RPCHeaders) ([][]byte, error) {
		return n.HeadersByNumber(ctx, from, to)
	})
}

// quickestArb is Arbitrum's view of Ethereum: only the long part, the headers, is asked of the quickest.
type quickestArb struct {
	arbbuild.L1
	row[*arbbuild.LiveL1]
}

func newQuickestArb(l *arbbuild.LiveL1) *quickestArb {
	q := &quickestArb{L1: l, row: row[*arbbuild.LiveL1]{patience: batchPatience}}
	for _, u := range l.Endpoints {
		one := *l
		one.Endpoints = []string{u}
		q.nodes = append(q.nodes, &one)
	}
	return q
}

func (q *quickestArb) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	return ask(ctx, &q.row, func(ctx context.Context, n *arbbuild.LiveL1) ([][]byte, error) { return n.Headers(ctx, from, to) })
}
