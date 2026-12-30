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
// and the node that gave it is the first to be asked the next time. An answer that is held to nothing proven says nothing for its node: it may be of another chain of
// blocks. Such a question goes to the nodes in the order of the settings, and changes no order: the quickest node may have left the chain since it came first. A node
// whose answer does not lead to the proven hash is asked last from then on, and whatever does not fit goes to the next node at once.
// The library itself asks them in the order of the settings, each time anew: with a slow one in front a proof of thousands of headers was not done in hours (T-439),
// and with one that refuses in front not at all (T-496).
type row[N comparable] struct {
	patience time.Duration
	mu       sync.Mutex
	nodes    []N             // each with one address; the quickest first
	settings []N             // the same in the order of the settings
	idle     map[N]time.Time // until when nobody waits longer than usual for a node that let a question wait for `enough`
}

func newRow[N comparable](patience time.Duration, nodes []N) row[N] {
	return row[N]{patience: patience, nodes: nodes, settings: slices.Clone(nodes), idle: map[N]time.Time{}}
}

// strayed is the error of a node whose answer does not lead to the proven hash.
type strayed struct{ error }

func (s strayed) Unwrap() error { return s.error }

// worth is what an answer that nothing speaks against is worth.
type worth int

const (
	firm    worth = iota // it is taken at once
	empty                // it says that there is nothing, which a node that lags behind says too: taken when no node before it is still being asked
	doubted              // taken when no node has a firm one. An empty one is none
)

// enough is how many times its patience a question waits at most when it has only an answer that is not firm.
const enough = 6

// ask puts one question. held says that `one` holds the answer to a proven hash.
func ask[N comparable, H any](all context.Context, r *row[N], held bool, one func(context.Context, N) (H, error)) (H, error) {
	return weigh(all, r, held, one, func(H) worth { return firm })
}

// weigh is ask for a question whose answers are not all worth the same.
func weigh[N comparable, H any](all context.Context, r *row[N], held bool, one func(context.Context, N) (H, error), of func(H) worth) (H, error) {
	r.mu.Lock()
	nodes := r.settings
	if held {
		nodes = slices.Clone(r.nodes)
	}
	waited := make([]bool, len(nodes)) // which nodes are being asked, and worth waiting for
	for i, n := range nodes {
		waited[i] = time.Now().After(r.idle[n])
	}
	r.mu.Unlock()
	var none H
	if len(nodes) == 0 {
		return none, errors.New("no node of Ethereum is named")
	}
	ctx, stop := context.WithCancel(all) // who is still being asked when an answer is there need not go on
	defer stop()
	type answer struct {
		at   int
		from N
		h    H
		err  error
	}
	answers := make(chan answer, len(nodes))
	asked := 0
	ask := func() {
		i, n := asked, nodes[asked]
		asked++
		go func() {
			h, err := one(ctx, n)
			answers <- answer{i, n, h, err}
		}()
	}
	ask()
	next := time.NewTicker(r.patience)
	defer next.Stop()
	limit := time.NewTimer(enough * r.patience)
	defer limit.Stop()
	var bad []error
	best, late, ended := answer{}, false, 0 // the best answer that is not firm; its worth is not firm if there is one
	has := firm
	for {
		select {
		case <-all.Done():
			return none, errors.Join(together(bad), all.Err())
		case <-next.C:
			if asked < len(nodes) {
				ask()
			}
		case <-limit.C:
			late = true
			if has != firm {
				r.rest(nodes[:asked], waited)
			}
		case a := <-answers:
			ended++
			waited[a.at] = false
			if a.err != nil {
				if errors.As(a.err, new(strayed)) {
					r.last(a.from)
				}
				bad = append(bad, a.err)
			} else if w := of(a.h); w == firm {
				if held {
					r.first(a.from)
				}
				return a.h, nil
			} else if w > has || w == has && a.at < best.at {
				best, has = a, w
			}
		}
		if has != firm && (late || ended == len(nodes) || has == empty && !slices.Contains(waited[:best.at], true)) {
			return best.h, nil
		}
		if ended == len(nodes) {
			return none, together(bad)
		}
		if ended == asked {
			ask()
			next.Reset(r.patience)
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

// rest notes the nodes that have let a question wait for so long: the next ones of the same proof do not wait for them again.
func (r *row[N]) rest(asked []N, waited []bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, n := range asked {
		if waited[i] {
			r.idle[n] = time.Now().Add(again)
		}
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
	var nodes []*basefinal.RPC
	for _, u := range r.BlockURLs {
		one := *r
		one.BlockURLs = []string{u}
		nodes = append(nodes, &one)
	}
	return &quickest{L1Source: r, row: newRow(patience, nodes)}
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

// again is how long a node is asked in smaller batches before a full one is tried again: an error of another kind looks the same, and must not make a good node slow
// for long. A node with a limit is asked in vain once or twice in that time.
const again = 5 * time.Minute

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
	var nodes []*headerNode
	for _, u := range r.Endpoints {
		nodes = append(nodes, &headerNode{RPCHeaders: &ethsepolia.RPCHeaders{Endpoints: []string{u}, Client: r.Client, BatchSize: headerBatch, MinGap: r.MinGap,
			MaxRetryAfter: r.MaxRetryAfter}})
	}
	return &quickestSpine{newRow(batchPatience, nodes)}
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
		hs, err := n.held(ctx, from, to, func(hs [][]byte) error { return ethsepolia.CheckChain(hs, from, to, last) })
		if errors.Is(err, errOther) {
			err = strayed{err}
		}
		return hs, err
	})
}

// HeadersFrom is for a range that begins with a hash which nobody has proven.
func (q *quickestSpine) HeadersFrom(ctx context.Context, from, to uint64, first [32]byte) ([][]byte, error) {
	return ask(ctx, &q.row, false, func(ctx context.Context, n *headerNode) ([][]byte, error) {
		return n.held(ctx, from, to, func(hs [][]byte) error { return arbbuild.CheckFrom(hs, from, to, first) })
	})
}

var errOther = errors.New("of another chain of blocks")

// held asks the node for a range and holds it to what fits checks.
func (n *headerNode) held(ctx context.Context, from, to uint64, fits func([][]byte) error) ([][]byte, error) {
	hs, err := n.headers(ctx, from, to)
	if err != nil {
		return nil, err
	}
	if err := fits(hs); err != nil {
		s := &ethsepolia.SourceError{Failures: []ethsepolia.EndpointFailure{{Endpoint: runtime.HostLabel(n.Endpoints[0]), Op: "headers",
			Reason: fmt.Sprintf("its headers %d..%d are %v: %v", from, to, errOther, err)}}}
		return nil, errors.Join(errOther, s)
	}
	return hs, nil
}

// quickestArb is Arbitrum's view of Ethereum. The headers are asked of the quickest node. Logs, blocks and state proofs are held to nothing by themselves: each is
// asked of the nodes in the order of the settings, until one fits the headers that are known.
type quickestArb struct {
	arbbuild.L1
	spine  *quickestSpine
	whole  row[arbbuild.L1] // for logs and blocks
	proofs row[arbbuild.L1]
}

func newQuickestArb(l *arbbuild.LiveL1) *quickestArb {
	var whole, proofs []arbbuild.L1
	for _, u := range l.Endpoints {
		whole = append(whole, &arbbuild.LiveL1{Endpoints: []string{u}, HTTP: l.HTTP})
	}
	for _, u := range l.ProofEndpoints {
		proofs = append(proofs, &arbbuild.LiveL1{ProofEndpoints: []string{u}, HTTP: l.HTTP})
	}
	return &quickestArb{l, newQuickestSpine(&ethsepolia.RPCHeaders{Endpoints: l.Endpoints, Client: l.HTTP}), newRow(batchPatience, whole), newRow(batchPatience, proofs)}
}

func (q *quickestArb) Headers(ctx context.Context, from, to uint64) ([][]byte, error) {
	return q.spine.HeadersByNumber(ctx, from, to)
}

func (q *quickestArb) HeaderByHash(ctx context.Context, hash [32]byte) ([]byte, error) {
	return q.spine.HeaderByHash(ctx, hash)
}

func (q *quickestArb) HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error) {
	return q.spine.HeadersUpTo(ctx, from, to, last)
}

func (q *quickestArb) HeadersFrom(ctx context.Context, from, to uint64, first [32]byte) ([][]byte, error) {
	return q.spine.HeadersFrom(ctx, from, to, first)
}

// fitting asks for something that fits. Of an L1 that is no quickestArb there is one node, which is asked as it is.
func fitting[H any](ctx context.Context, l arbbuild.L1, proof bool, get func(context.Context, arbbuild.L1) (H, error), fits func(H) error) (H, error) {
	return fittest(ctx, l, proof, get, fits, func(H) worth { return firm })
}

func fittest[H any](ctx context.Context, l arbbuild.L1, proof bool, get func(context.Context, arbbuild.L1) (H, error), fits func(H) error, of func(H) worth) (H, error) {
	one := func(ctx context.Context, n arbbuild.L1) (H, error) {
		h, err := get(ctx, n)
		if err == nil {
			err = fits(h)
		}
		if err != nil {
			var none H
			return none, fmt.Errorf("%s: %w", strings.Join(n.Providers(), " "), err)
		}
		return h, nil
	}
	q, ok := l.(*quickestArb)
	if !ok {
		return one(ctx, l)
	}
	if proof {
		return weigh(ctx, &q.proofs, false, one, of)
	}
	return weigh(ctx, &q.whole, false, one, of)
}
