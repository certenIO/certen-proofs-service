package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The storage slots that a customer has named are proven at the block in which his payment ran. Free nodes prove the state of the newest blocks only (Adiri's and most of Base's that of
// the newest one alone, those of Arbitrum 35 seconds back; T-278), and a block is final later than that. So the proof is taken as soon as the run is seen, and kept; Slots uses it when that very block is
// the one in the verified evidence. Nothing here is evidence, tells anybody anything, or changes a leg.

const (
	// perLook is how many requests one look at the newest blocks takes, for up to ten accounts. Each further ten take one more (chain.LookTakes). That one is allowed on top of every bound below, or many
	// accounts would leave no room for a proof; the share pays for it like for the others, so the looks get rarer.
	perLook = 2
	// lookTime bounds one look, with the proofs that it asks for.
	lookTime = time.Minute
	// restful is the wait where no leg with named slots is on its way. That is read from the store and asks no node.
	restful = time.Second
	// overdue is how long after the end of its window, by the time of the chain, a leg is still looked for: its run may have been in the last block of it.
	overdue = 600
	// mostForks is of how many blocks, as the node of one operator showed them, the proofs are kept for one leg. Each operator has a room of his own, so that none can fill that of another.
	mostForks = 8
	// credit is how many requests may be sent at once when nothing was for a while.
	credit = 10
	// After so many requests, and after so many proofs that failed, a look asks for no other proof. What is left over has its turn in the next one. More than the credit would be a debt, and whoever
	// comes meanwhile waits until it is paid: nodes of Arbitrum keep a state for 34 seconds, and 40 requests take 100 at the default rate. The last proof may go beyond it, by its 16 accounts.
	mostAsked, mostFailed = credit, 2
	// The proof of a leg with many accounts is asked for in one piece, while the state is there, and may leave a debt that takes longer to pay than a node keeps the state for whoever runs meanwhile.
	// So each time that so many requests are paid there is a glance: a look that begins no proof which makes it send more than mostGlanced, and asks no further node once it has sent so many. So a glance
	// sends less than was paid for it, also where nodes fail, and the debt still ends (T-298). One that a busy node was asked again and again in is paid for before the next. There is one only while a leg waits that a glance can take: any other would cost, and help nobody.
	paidBetween, mostGlanced = 8, 5
)

// looks is what the looks at one chain remember. It is lost with the process, and that costs a few requests.
type looks struct {
	turn  int
	asked int                 // requests of the last look
	left  float64             // requests that may be sent now; below 0: more were sent than the share allows
	since time.Time           // when left was so
	large bool                // what is owed was sent for a proof that no glance can take
	small bool                // a leg waits that a glance can take
	debt  bool                // the next look is a glance
	more  int                 // what a look costs beyond perLook, for the many accounts that wait
	tips  map[int]common.Hash // by node, the newest block up to which nothing is left to do
	legs  map[store.Key]bool  // for which that is so
	time  uint64              // of the newest block that was seen
	again map[early]retry
	been  map[early]bool // kept blocks about which the operators were asked, until they were asked about all of them
	said  said
}

type early struct {
	leg   store.Key
	block common.Hash
}

type retry struct {
	tried  int
	at     time.Time
	reason string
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
				pause := max(m.pay(c.Share(), w.now()), c.Rhythm(perLook))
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

// glanced says whether a glance can take the proof of a leg with so many accounts: two requests show the run, and a third one its block.
func glanced(accounts int) bool { return perLook+1+accounts <= mostGlanced }

// pay takes what the last look has sent off the share of the looks, which is so many requests a second, and gives how long it is until the account is even, or until the next glance is paid.
// Only a proof that no glance can take is worked off with glances. Whatever else was sent is paid before anything is asked again, so without such a proof the looks never go beyond their share.
func (m *looks) pay(share float64, now time.Time) time.Duration {
	if share == 0 {
		return 0
	}
	if m.since.IsZero() {
		m.left = credit
	} else {
		m.left = min(credit, m.left+now.Sub(m.since).Seconds()*share)
	}
	m.left, m.since = m.left-float64(m.asked), now
	// With many accounts a look sends so much more: else each one would be a new debt, and the glances would never end.
	between := float64(paidBetween + m.more)
	if m.debt { // this was a glance, and one that has sent more than it should is paid like the others: what is owed gets less with each
		between = max(between, float64(m.asked+paidBetween-mostGlanced))
	}
	owed := max(0, -m.left)
	m.large = m.large && owed > 0
	if m.debt = m.large && m.small && owed > between; m.debt {
		owed = between
	}
	return time.Duration(owed / share * float64(time.Second))
}

// run is a block in which a node shows the run of a leg.
type run struct {
	leg   *store.Named
	block uint64
	hash  common.Hash
}

func (x run) key() early { return early{x.leg.Key, x.hash} }

// look looks once at the newest blocks of a chain, when a leg with named slots is on its way. idle: there is none, and no node was asked.
func (w *Worker) look(all context.Context, c *Chain, m *looks) (idle bool, err error) {
	m.asked = 0
	legs, err := w.Store.NamedSlots(all, c.ID, m.time-min(m.time, overdue))
	if err != nil {
		return false, err
	}
	if len(legs) == 0 {
		m.tips, m.legs, m.again, m.been, m.small = nil, nil, nil, nil, false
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
	more := chain.LookTakes(len(kernels)) - perLook
	m.more = more
	most := 0
	if m.debt {
		most = mostGlanced + more
	}
	ctx, asked := chain.Counting(ctx, most)
	defer func() {
		m.asked = int(asked.Load())
		m.small = slices.ContainsFunc(legs, func(l store.Named) bool { // its accounts are known since it was named, long before it runs
			return len(l.Kept) == 0 && glanced(len(l.Want)) && !slices.ContainsFunc(slices.Collect(maps.Keys(m.again)), func(k early) bool { return k.leg == l.Key })
		})
	}()
	m.turn++ // another node each time: one that leaves out a log, or is on another branch, is not the only one that is heard
	seen, err := c.Recent(ctx, m.turn, m.tips, kernels, executed)
	if err != nil || seen.Same {
		return false, err
	}
	m.time = max(m.time, min(seen.Tip.Time, uint64(w.now().Unix()))) // a node that makes up a late time must not end the looks
	var runs []run
	for i := range legs {
		l := &legs[i]
		for _, x := range seen.Logs {
			if len(x.Topics) < 2 || x.Address != common.HexToAddress(l.Kernel) || x.Topics[1] != common.HexToHash(l.TxHash) ||
				slices.ContainsFunc(l.Kept, func(e store.Early) bool { return e.Hash == x.BlockHash }) || slices.ContainsFunc(runs, func(r run) bool { return r.key() == early{l.Key, x.BlockHash} }) {
				continue
			}
			runs = append(runs, run{l, x.BlockNumber, x.BlockHash})
		}
	}
	// Those that have failed least come first, so that none that cannot be proven keeps the others out. Of these the ones with the fewest accounts, for each account is a request:
	// a payment with 16 takes 40 seconds of the share at the default rate, and those of one account that came meanwhile would lose their state. Then the newest ones, for where a state is gone, those before it are too.
	slices.SortStableFunc(runs, func(a, b run) int {
		return cmp.Or(cmp.Compare(m.again[a.key()].tried, m.again[b.key()].tried), cmp.Compare(len(a.leg.Want), len(b.leg.Want)), cmp.Compare(b.block, a.block))
	})
	var bad error
	done, failed, gone := true, 0, uint64(0)
	headers := map[common.Hash]*types.Header{seen.Tip.Hash(): seen.Tip}
	for _, x := range runs {
		before := m.again[x.key()]
		if w.now().Before(before.at) || failed >= mostFailed || asked.Load() >= int64(mostAsked+more) || m.debt && asked.Load()+int64(len(x.leg.Want))+unread(headers, x.hash) > int64(most) {
			done = false
			continue
		}
		m.large = m.large || !glanced(len(x.leg.Want))
		err, reason := error(nil), store.StateGone
		if x.block > gone { // else no node has the state of a later block, and each has just said so
			err = w.room(ctx, c, m, x.leg, seen.Operator, asked, int64(mostAsked+more))
			if reason = store.TooManyBlocks; err == nil {
				err, reason = w.takeEarly(ctx, c, x, seen.Operator, headers), store.NoAnswer
			}
			if err == nil {
				delete(m.again, x.key())
				continue
			}
			if errors.Is(err, chain.ErrSpent) { // it has not had its turn at every node, so this was no try
				done, bad = false, errors.Join(bad, err)
				continue
			}
			if failed++; errors.Is(err, chain.ErrStateGone) {
				gone, reason = x.block, store.StateGone
			}
			bad = errors.Join(bad, fmt.Errorf("%s, in block %d: %w", subject(x.leg.Key), x.block, err))
		}
		if before.reason != reason {
			if err := w.Store.MissSlots(all, x.leg.Key, reason); err != nil {
				return false, err
			}
		}
		// Asked again while the block is among the newest, less and less often: a node that has lost the state does not find it again.
		if m.again == nil {
			m.again = map[early]retry{}
		}
		m.again[x.key()], done = retry{before.tried + 1, w.now().Add(c.Rhythm(perLook) << min(before.tried, 8)), reason}, false
	}
	if done {
		m.tips[seen.Node] = seen.Tip.Hash()
	}
	return false, bad
}

// unread is how many requests it takes to have the header of a block.
func unread(headers map[common.Hash]*types.Header, hash common.Hash) int64 {
	if headers[hash] != nil {
		return 0
	}
	return 1
}

// room makes room for one more block that this operator has shown. A block that is kept is thrown away only here, for a chain may come back to one that it has left. The operators are
// asked about all of them, as many as one look may ask for, and what is not on the chain goes. Who has room again waits for no more of it. What he has made up fills his own room and that of nobody else.
func (w *Worker) room(ctx context.Context, c *Chain, m *looks, l *store.Named, operator string, asked *atomic.Int64, most int64) (err error) {
	full := func() bool {
		n := 0
		for _, e := range l.Kept {
			if e.Operator == operator {
				n++
			}
		}
		return n >= mostForks
	}
	if !full() {
		return nil
	}
	if m.debt { // the questions are more than a glance may send
		return chain.ErrSpent
	}
	at := early{leg: l.Key} // once for all blocks that he shows
	before := m.again[at]
	if !w.now().Before(before.at) {
		if m.again == nil {
			m.again = map[early]retry{}
		}
		if m.been == nil {
			m.been = map[early]bool{}
		}
		his := func(e store.Early) int {
			if e.Operator == operator {
				return 0
			}
			return 1
		}
		kept := slices.Clone(l.Kept)
		slices.SortStableFunc(kept, func(a, b store.Early) int { // his own first, for only they make room for him
			return cmp.Compare(his(a), his(b))
		})
		over := true
		for _, e := range kept {
			this := early{l.Key, e.Hash}
			if m.been[this] {
				continue
			}
			if asked.Load() >= most { // the next look goes on with the others
				over = false
				break
			}
			gone, bad := c.Gone(ctx, e.Block, e.Hash)
			err = errors.Join(err, bad) // no answer about this one says nothing of the others, and it has its turn again with the next question
			if bad != nil || !gone {
				m.been[this] = true
				continue
			}
			w.Log("%s: block %d (%s) is not on the chain, so the proof of its storage slots there is thrown away", subject(l.Key), e.Block, e.Hash)
			if err := w.Store.DropEarly(ctx, l.Key, e.Hash); err != nil {
				return err
			}
			l.Kept = slices.DeleteFunc(l.Kept, func(x store.Early) bool { return x.Hash == e.Hash })
		}
		if over || !full() { // the next question is about all of them again, for the chain may have changed
			maps.DeleteFunc(m.been, func(k early, _ bool) bool { return k.leg == l.Key })
			m.again[at] = retry{before.tried + 1, w.now().Add(c.Rhythm(perLook) << min(before.tried, 8)), ""}
		}
	}
	if !full() {
		delete(m.again, at)
		return nil
	}
	return errors.Join(fmt.Errorf("%s has shown it in more than %d blocks", operator, mostForks), err)
}

func (w *Worker) takeEarly(ctx context.Context, c *Chain, x run, operator string, headers map[common.Hash]*types.Header) (err error) {
	h := headers[x.hash]
	if h == nil {
		if h, err = c.HeaderOf(ctx, x.hash); err != nil {
			return err
		}
		headers[x.hash] = h
	}
	if h.Number.Uint64() != x.block {
		return fmt.Errorf("the block %s has the number %s", x.hash, h.Number)
	}
	got, err := c.SlotsAt(ctx, h, x.leg.Want) // walked from the state root of this block
	if err != nil {
		return err
	}
	e := store.Early{Block: x.block, Hash: x.hash, Root: h.Root, Nodes: got.Nodes, Operator: operator}
	if err := w.Store.KeepEarly(context.WithoutCancel(ctx), x.leg.Key, e); err != nil {
		return err
	}
	x.leg.Kept = append(x.leg.Kept, e)
	w.Log("%s: its storage slots are proven at block %d (%s), and wait until that is final", subject(x.leg.Key), x.block, x.hash)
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
