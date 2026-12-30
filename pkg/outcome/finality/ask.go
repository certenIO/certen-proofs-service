package finality

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
	"github.com/certen/proofs-service/lift/pkg/finality/runtime"
)

// patience is how long one node is waited for before the next one is asked beside it. Public nodes answer a header in a tenth of a second.
const (
	patience      = 2 * time.Second
	batchPatience = 5 * time.Second // for a batch of headers
	// headerBatch is how many headers are asked for in one request to a node of Ethereum. Measured on 30 December 2026: Tenderly's public node answers 429 to each batch
	// of more, however long is waited (T-496); publicnode and ethpandaops take 40 as well; drpc's free plan takes 3 and answers 400 to more, see fewer.
	headerBatch = 20
)

// row are the nodes that can answer one question. A node that is slow or refuses is not waited for. An answer that is held to a known hash is as good from any node,
// and the node that gave it is the first to be asked the next time. An answer that cannot be held to one says nothing for its node: it may be of another chain of
// blocks, so it changes no order. A node whose answer does not lead to the hash that was named is asked last from then on, and the question goes to the next at once.
// The library itself asks them in the order of the settings, each time anew: with a slow one in front a proof of thousands of headers was not done in hours (T-439),
// and with one that refuses in front not at all (T-496).
type row[N comparable] struct {
	patience time.Duration
	mu       sync.Mutex
	nodes    []N // each with one address
}

// strayed is the error of a node whose answer does not lead to the hash that was named.
type strayed struct{ error }

func (s strayed) Unwrap() error { return s.error }

// ask puts one question. held says that `one` holds the answer to a known hash.
func ask[N comparable, H any](all context.Context, r *row[N], held bool, one func(context.Context, N) (H, error)) (H, error) {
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
			return none, errors.Join(together(bad), all.Err())
		case <-next.C:
			if asked < len(nodes) {
				ask()
			}
		case a := <-answers:
			if a.err == nil {
				if held {
					r.first(a.from)
				}
				return a.h, nil
			}
			if errors.As(a.err, new(strayed)) {
				r.last(a.from)
			}
			if bad = append(bad, a.err); len(bad) == len(nodes) {
				return none, together(bad)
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

// last puts a node behind all others.
func (r *row[N]) last(n N) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i := slices.Index(r.nodes, n); i >= 0 {
		r.nodes = append(slices.Delete(slices.Clone(r.nodes), i, i+1), n)
	}
}

// together makes one error of those of all nodes. The library reads one SourceError: what each node said stays in it. Any node will do, so of the waits that nodes ask
// for the shortest is the one to keep; the others are in the text.
func together(bad []error) error {
	var all []ethsepolia.EndpointFailure
	for _, err := range bad {
		var s *ethsepolia.SourceError
		if !errors.As(err, &s) {
			return errors.Join(bad...)
		}
		all = append(all, s.Failures...)
	}
	if len(all) == 0 {
		return nil
	}
	var wait time.Duration
	for _, f := range all {
		if f.Throttled && f.RetryAfter > 0 && (wait == 0 || f.RetryAfter < wait) {
			wait = f.RetryAfter
		}
	}
	for i, f := range all {
		if f.RetryAfter > wait {
			all[i].Reason, all[i].RetryAfter = fmt.Sprintf("%s (asks for %s)", f.Reason, f.RetryAfter.Round(time.Second)), 0
		}
	}
	return &ethsepolia.SourceError{Failures: all}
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
	return ask(ctx, &q.row, true, func(ctx context.Context, n *basefinal.RPC) (basefinal.HeaderInfo, error) {
		return n.L1HeaderByHash(ctx, hash)
	})
}

// fewer is how many headers are asked of a node in one request after it refused so many: its limit is not known, and one that takes 20 is the rule.
func fewer(n uint64) uint64 {
	if n > 3 {
		return 3
	}
	return 1
}

// headerNode is one node of Ethereum that gives headers in batches of the size that it takes. Each has a pace of its own, so that one that refuses does not slow
// down the others.
type headerNode struct {
	*ethsepolia.RPCHeaders
	less atomic.Uint64 // the smaller size that it took, or 0
	from atomic.Int64  // when that was found out, in Unix seconds
}

// again is how long a node is asked in smaller batches: one error of another kind must not make a good node slow for ever.
const again = time.Hour

func (n *headerNode) headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	var out [][]byte
	most, less := uint64(headerBatch), n.less.Load()
	if less > 0 && time.Since(time.Unix(n.from.Load(), 0)) < again {
		most = less
	}
	known := most
	for from <= to {
		end := min(from+most-1, to)
		hs, err := n.RPCHeaders.HeadersByNumber(ctx, from, end)
		if err != nil && end > from && ctx.Err() == nil && tooMany(err) {
			most = fewer(end - from + 1)
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, hs...)
		from = end + 1
	}
	if most != known { // it took them so
		n.from.Store(time.Now().Unix())
		n.less.Store(most)
	}
	return out, nil
}

// tooMany says whether a node may have refused a batch for its size. A 429 is not taken for that: it is waited out, while the next node is asked.
func tooMany(err error) bool {
	var s *ethsepolia.SourceError
	if !errors.As(err, &s) {
		return false
	}
	return slices.ContainsFunc(s.Failures, func(f ethsepolia.EndpointFailure) bool {
		return !f.Throttled && (f.Reason == "HTTP 400" || f.Reason == "HTTP 413" || strings.Contains(strings.ToLower(f.Reason), "batch"))
	})
}

// quickestSpine is where the provers of Ethereum Sepolia and of Arbitrum read the headers of Ethereum.
type quickestSpine struct{ row[*headerNode] }

func newQuickestSpine(r *ethsepolia.RPCHeaders) *quickestSpine {
	q := &quickestSpine{row[*headerNode]{patience: batchPatience}}
	for _, u := range r.Endpoints {
		q.nodes = append(q.nodes, &headerNode{RPCHeaders: &ethsepolia.RPCHeaders{Endpoints: []string{u}, Client: r.Client, BatchSize: headerBatch, MinGap: r.MinGap,
			MaxRetryAfter: r.MaxRetryAfter}})
	}
	return q
}

func (q *quickestSpine) HeaderByHash(ctx context.Context, hash [32]byte) ([]byte, error) {
	return ask(ctx, &q.row, true, func(ctx context.Context, n *headerNode) ([]byte, error) { return n.HeaderByHash(ctx, hash) })
}

// HeadersByNumber is for a range whose last hash nobody knows yet.
func (q *quickestSpine) HeadersByNumber(ctx context.Context, from, to uint64) ([][]byte, error) {
	return ask(ctx, &q.row, false, func(ctx context.Context, n *headerNode) ([][]byte, error) { return n.headers(ctx, from, to) })
}

// HeadersUpTo is the library's HashedSource.
func (q *quickestSpine) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	return ask(ctx, &q.row, true, func(ctx context.Context, n *headerNode) ([][]byte, error) {
		hs, err := n.headers(ctx, from, to)
		if err != nil {
			return nil, err
		}
		if err := ethsepolia.CheckChain(hs, from, to, last); err != nil {
			return nil, strayed{&ethsepolia.SourceError{Failures: []ethsepolia.EndpointFailure{{Endpoint: runtime.HostLabel(n.Endpoints[0]), Op: "headers",
				Reason: fmt.Sprintf("its headers %d..%d are of another chain of blocks: %v", from, to, err)}}}}
		}
		return hs, nil
	})
}

// quickestArb is Arbitrum's view of Ethereum: only the long part, the headers, is asked of the quickest.
type quickestArb struct {
	arbbuild.L1
	spine *quickestSpine
}

func newQuickestArb(l *arbbuild.LiveL1) *quickestArb {
	return &quickestArb{l, newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: l.Endpoints, Client: l.HTTP})}
}

func (q *quickestArb) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	return q.spine.HeadersByNumber(ctx, from, to)
}

func (q *quickestArb) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	return q.spine.HeadersUpTo(ctx, from, to, last)
}
