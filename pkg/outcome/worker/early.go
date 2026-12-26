package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The storage slots that a customer has named are proven at the block in which his payment ran. Free nodes prove the state of the newest blocks only (Adiri's and most of Base's that of
// the newest one alone, those of Arbitrum 35 seconds back; T-278), and a block is final later than that. So the proof is taken as soon as the run is seen, and kept; Slots uses it when that very block is
// the one in the verified evidence. Nothing here is evidence, tells anybody anything, or changes a leg.

const (
	// perLook is how many requests one look at the newest blocks takes.
	perLook = 2
	// lookTime bounds one look, with the proofs that it asks for.
	lookTime = time.Minute
	// restful is the wait where no leg with named slots is on its way. That is read from the store and asks no node.
	restful = time.Second
	// overdue is how long after the end of its window, by the time of the chain, a leg is still looked for: its run may have been in the last block of it.
	overdue = 600
	// mostForks is of how many blocks the proofs are kept for one leg. A chain that is replaced more often has other troubles.
	mostForks = 8
)

// looks is what the looks at one chain remember. It is lost with the process, and that costs a few requests.
type looks struct {
	turn  int
	tips  map[int]common.Hash // by node, the newest block up to which nothing is left to do
	legs  map[store.Key]bool  // for which that is so
	time  uint64              // of the newest block that was seen
	again map[early]retry
	said  said
}

type early struct {
	leg   store.Key
	block common.Hash
}

type retry struct {
	tried int
	at    time.Time
}

// EarlySlots takes the proofs of named slots, for each chain beside its rounds, until ctx ends.
func (w *Worker) EarlySlots(ctx context.Context) {
	var wait sync.WaitGroup
	for _, c := range w.Chains {
		wait.Go(func() {
			m := &looks{}
			for ctx.Err() == nil {
				idle, err := false, error(nil)
				if bad := w.safely(func() error { idle, err = w.look(ctx, c, m); return nil }); bad != nil {
					err = bad
				}
				if err != nil && ctx.Err() == nil {
					if now := gist(err); m.said.gist != now || w.now().Sub(m.said.at) >= time.Hour {
						w.Log("chain %d: the named storage slots: %v", c.ID, err)
						m.said = said{now, w.now()}
					}
				}
				w.Beat("named slots")
				pause := c.Rhythm(perLook)
				if idle {
					pause = max(pause, restful)
				}
				select {
				case <-ctx.Done():
				case <-time.After(pause):
				}
			}
		})
	}
	wait.Wait()
}

// look looks once at the newest blocks of a chain, when a leg with named slots is on its way. idle: there is none, and no node was asked.
func (w *Worker) look(all context.Context, c *Chain, m *looks) (idle bool, err error) {
	legs, err := w.Store.NamedSlots(all, c.ID, m.time-min(m.time, overdue))
	if err != nil {
		return false, err
	}
	if len(legs) == 0 {
		m.tips, m.legs, m.again = nil, nil, nil
		return true, nil
	}
	if slices.ContainsFunc(legs, func(l store.Named) bool { return !m.legs[l.Key] }) || m.legs == nil {
		m.tips, m.legs = map[int]common.Hash{}, map[store.Key]bool{} // a new one may have run in blocks that were looked at
		for _, l := range legs {
			m.legs[l.Key] = true
		}
	}
	ctx, stop := chain.Within(all, lookTime, func(time.Duration) { w.Beat("named slots") }) // who waits for his turn at the nodes does not stand still
	defer stop()
	var kernels []common.Address
	for _, l := range legs {
		if a := common.HexToAddress(l.Kernel); !slices.Contains(kernels, a) {
			kernels = append(kernels, a)
		}
	}
	m.turn++ // another node each time: one that leaves out a log, or is on another branch, is not the only one that is heard
	seen, err := c.Recent(ctx, m.turn, m.tips, kernels, executed)
	if err != nil || seen.Same {
		return false, err
	}
	m.time = max(m.time, min(seen.Tip.Time, uint64(w.now().Unix()))) // a node that makes up a late time must not end the looks
	var bad error
	done := true
	for _, l := range legs {
		runs := map[common.Hash]bool{}
		for _, x := range seen.Logs {
			if len(x.Topics) < 2 || x.Address != common.HexToAddress(l.Kernel) || x.Topics[1] != common.HexToHash(l.TxHash) || runs[x.BlockHash] {
				continue
			}
			runs[x.BlockHash] = true
			if slices.ContainsFunc(l.Kept, func(e store.Early) bool { return e.Hash == x.BlockHash }) {
				continue
			}
			if len(l.Kept) >= mostForks {
				bad = errors.Join(bad, fmt.Errorf("%s was seen in more than %d blocks, and the slots at %s are not proven", subject(l.Key), mostForks, x.BlockHash))
				continue
			}
			at := early{l.Key, x.BlockHash}
			before := m.again[at]
			if w.now().Before(before.at) {
				done = false
				continue
			}
			if err := w.takeEarly(ctx, c, l, seen, x.BlockNumber, x.BlockHash); err != nil {
				// Asked again while the block is among the newest, less and less often: a node that has lost the state does not find it again.
				if m.again == nil {
					m.again = map[early]retry{}
				}
				m.again[at] = retry{before.tried + 1, w.now().Add(c.Rhythm(perLook) << min(before.tried, 8))}
				done, bad = false, errors.Join(bad, fmt.Errorf("%s, in block %d: %w", subject(l.Key), x.BlockNumber, err))
				continue
			}
			delete(m.again, at)
		}
		for _, e := range l.Kept {
			if runs[e.Hash] || e.Block < seen.From || e.Block > seen.Tip.Number.Uint64() {
				continue
			}
			// This node does not have the run where it was seen. Only the operators together can say that the block is gone.
			if h, err := c.Header(ctx, e.Block); err != nil {
				done, bad = false, errors.Join(bad, err)
			} else if h.Hash() != e.Hash {
				w.Log("%s: block %d is %s now and not %s, so the proof of its storage slots there is thrown away", subject(l.Key), e.Block, h.Hash(), e.Hash)
				if err := w.Store.DropEarly(ctx, l.Key, e.Hash); err != nil {
					return false, err
				}
			}
		}
	}
	if done {
		m.tips[seen.Node] = seen.Tip.Hash()
	}
	return false, bad
}

func (w *Worker) takeEarly(ctx context.Context, c *Chain, l store.Named, seen chain.Recent, number uint64, hash common.Hash) (err error) {
	h := seen.Tip
	if h.Hash() != hash {
		if h, err = c.HeaderOf(ctx, hash); err != nil {
			return err
		}
	}
	if h.Number.Uint64() != number {
		return fmt.Errorf("the block %s has the number %s", hash, h.Number)
	}
	got, err := c.SlotsAt(ctx, h, l.Want) // walked from the state root of this block
	if err != nil {
		return err
	}
	if err := w.Store.KeepEarly(context.WithoutCancel(ctx), l.Key, store.Early{Block: number, Hash: hash, Root: h.Root, Nodes: got.Nodes}); err != nil {
		return err
	}
	w.Log("%s: its storage slots are proven at block %d (%s), and wait until that is final", subject(l.Key), number, hash)
	return nil
}

// fromEarly gives the slots from the proof that was taken before the block was final. h has the header of the final block of the leg's evidence, and the nodes that were kept
// for it since. An error says why that proof does not serve: then the nodes are asked, as for a leg whose slots nobody has named.
func (w *Worker) fromEarly(ctx context.Context, k store.Key, h chain.State, want map[common.Address][]common.Hash) (chain.Slots, error) {
	e, err := w.Store.EarlyAt(ctx, k, h.Header.Hash())
	if errors.Is(err, store.ErrAbsent) {
		return chain.Slots{}, errors.New("no proof was taken when the block was new")
	}
	if err != nil {
		return chain.Slots{}, err
	}
	if e.Hash != h.Header.Hash() || e.Root != h.Header.Root || e.Block != h.Header.Number.Uint64() {
		return chain.Slots{}, fmt.Errorf("the proof that was taken early is of block %d (%s) with the state root %s, and not of the final one", e.Block, e.Hash, e.Root)
	}
	h.Nodes = slices.Concat(h.Nodes, e.Nodes)
	return h.Slots(want)
}
