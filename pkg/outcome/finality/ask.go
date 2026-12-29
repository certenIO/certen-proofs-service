package finality

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
)

// patience is how long one node is waited for before the next one is asked beside it. Public nodes answer a header in a tenth of a second.
const patience = 2 * time.Second

// quickest asks for a header of Ethereum by its hash. The answer is held to that hash, so it is as good from any node: a node that is slow or refuses is not waited for, and the one that
// answered is the first to be asked the next time. The library itself asks them in the order of the settings, each time anew: with a slow one in front a proof of
// thousands of headers was not done in hours (T-439).
type quickest struct {
	basefinal.L1Source
	patience time.Duration
	mu       sync.Mutex
	nodes    []*basefinal.RPC // each with one address
}

func newQuickest(r *basefinal.RPC) *quickest {
	q := &quickest{L1Source: r, patience: patience}
	for _, u := range r.BlockURLs {
		one := *r
		one.BlockURLs = []string{u}
		q.nodes = append(q.nodes, &one)
	}
	return q
}

func (q *quickest) L1HeaderByHash(all context.Context, hash [32]byte) (basefinal.HeaderInfo, error) {
	q.mu.Lock()
	nodes := slices.Clone(q.nodes)
	q.mu.Unlock()
	if len(nodes) == 0 {
		return basefinal.HeaderInfo{}, errors.New("no node of Ethereum is named")
	}
	ctx, stop := context.WithCancel(all) // who is still being asked when an answer is there need not go on
	defer stop()
	type answer struct {
		from *basefinal.RPC
		h    basefinal.HeaderInfo
		err  error
	}
	answers := make(chan answer, len(nodes))
	asked := 0
	ask := func() {
		n := nodes[asked]
		asked++
		go func() {
			h, err := n.L1HeaderByHash(ctx, hash)
			answers <- answer{n, h, err}
		}()
	}
	ask()
	next := time.NewTicker(q.patience)
	defer next.Stop()
	var bad []error
	for {
		select {
		case <-all.Done():
			return basefinal.HeaderInfo{}, errors.Join(append(bad, all.Err())...)
		case <-next.C:
			if asked < len(nodes) {
				ask()
			}
		case a := <-answers:
			if a.err == nil {
				q.first(a.from)
				return a.h, nil
			}
			if bad = append(bad, a.err); len(bad) == len(nodes) {
				return basefinal.HeaderInfo{}, errors.Join(bad...)
			}
			if len(bad) == asked {
				ask()
				next.Reset(q.patience)
			}
		}
	}
}

// first puts the node that has answered before all others.
func (q *quickest) first(n *basefinal.RPC) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.Index(q.nodes, n); i > 0 {
		q.nodes = slices.Insert(slices.Delete(slices.Clone(q.nodes), i, i+1), 0, n)
	}
}
