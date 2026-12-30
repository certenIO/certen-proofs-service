package ethsepolia

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/l1adapt"
)

// A leg keeps the finalized head that its first attempt aimed at until its proof is made (T-496). The spine is walked from the head down, and each attempt used to
// take the newest head: when an attempt got through fewer headers than Ethereum made blocks until the next one, it never reached what the attempts before it had
// kept, and the leg fell behind for ever. Under one head every kept chunk is progress, and the walk has an end.
//
// Any finalized head at or above the leg, within the bound of the pins, serves the same proof: the evidence has the same form, and the registered verifier judges it
// as before. The head is kept in the store as well, from the end of the first attempt on, so a restart goes on with it. It is written as it was served, and neither it
// nor the store is believed: in each process the light client's proof of the head is checked under the pins before a second attempt uses it, and what does not hold is
// left for the newest head.

// SpineHeadItem is the capture item of that head: the finality update as it was served, under the leg's own block. The table is insert-only, so the first one stays.
// Items that begin with "spine/" are chunks of headers and are listed as such: this one is none.
const SpineHeadItem = "spinehead"

const headWriteTime = 5 * time.Second

// aim is what is known of one leg. Without a final update: nothing is to be read from the store, and the newest head is taken.
type aim struct {
	c      candidate
	proven bool
}

type aims struct {
	mu sync.Mutex
	m  map[[32]byte]aim
}

func (a *aims) get(leg [32]byte) (aim, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, ok := a.m[leg]
	return x, ok
}

func (a *aims) set(leg [32]byte, x aim) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.m[leg]; a.m == nil || !ok && len(a.m) >= maxStallKeys {
		a.m = map[[32]byte]aim{} // what was proven is in the store
	}
	a.m[leg] = x
}

// keep is for an attempt that ended before its proof was made. It says whether the head is a new one for this leg.
func (a *aims) keep(leg [32]byte, c candidate) bool {
	if x, ok := a.get(leg); ok && x.c.final != nil {
		return false
	}
	a.set(leg, aim{c: c})
	return true
}

// drop: the head did not lead to a proof. The one in the store is not taken again by this process.
func (a *aims) drop(leg [32]byte) { a.set(leg, aim{}) }

func (a *aims) done(leg [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.m, leg)
}

func headKey(leg finality.BlockRef) finality.CaptureKey {
	return finality.CaptureKey{Chain: finality.ChainSepolia, L1Block: leg.Number, L1Hash: leg.Hash, Item: SpineHeadItem}
}

// keepHead keeps the head of an attempt that ended before its proof was made, in this process and in the store. The attempt's own time may be over.
func (p *Prover) keepHead(ctx context.Context, leg finality.BlockRef, c candidate) {
	if p.aims.keep(leg.Hash, c) {
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), headWriteTime)
		defer stop()
		p.storeHead(ctx, leg, c)
	}
}

// storeHead writes the head. When it cannot, this process goes on with it all the same, and only a restart begins anew.
func (p *Prover) storeHead(ctx context.Context, leg finality.BlockRef, c candidate) {
	if p.Store == nil {
		return
	}
	if err := p.Store.Put(ctx, headKey(leg), c.final); err != nil {
		p.logf("[FINALITY] sepolia spine of leg %d: its head is not kept: %s", leg.Number, ethrpc.RedactText(err.Error()))
	}
}

// aimed gives the head that an earlier attempt of this leg aimed at, if there is one and it holds. A source that cannot be asked now is a pending state: the head stays.
func (p *Prover) aimed(ctx context.Context, e *finality.EthSepoliaPins, leg finality.BlockRef) (candidate, bool, *finality.PendingState) {
	a, known := p.aims.get(leg.Hash)
	if known && (a.c.final == nil || a.proven) {
		return a.c, a.proven, nil
	}
	no := func(err error) (candidate, bool, *finality.PendingState) {
		p.aims.drop(leg.Hash)
		p.logf("[FINALITY] sepolia spine of leg %d: the head of the attempts before does not serve, the newest is taken: %s", leg.Number, ethrpc.RedactText(err.Error()))
		return candidate{}, false, nil
	}
	var err error
	if !known {
		if p.Store == nil {
			return candidate{}, false, nil
		}
		raw, found, gerr := p.Store.Get(ctx, headKey(leg))
		if gerr != nil {
			return candidate{}, false, unavailable(fmt.Errorf("reading the head of the attempts before: %w", gerr))
		}
		if !found {
			return candidate{}, false, nil
		}
		if a.c, err = p.candidateOf(ctx, raw); err != nil {
			if notNow(ctx, err) { // no node gives its header now, and perhaps none ever will: the newest is as good
				return candidate{}, false, nil
			}
			return no(err)
		}
	}
	if a.c.execNumber < leg.Number || a.c.execNumber-leg.Number >= uint64(e.MaxSpineHeaders) {
		return no(fmt.Errorf("block %d is not within the bound of the leg", a.c.execNumber))
	}
	if err := p.proveHead(ctx, e, a.c); err != nil {
		if notNow(ctx, err) {
			return candidate{}, false, unavailable(err)
		}
		return no(err)
	}
	p.aims.set(leg.Hash, aim{c: a.c, proven: true})
	if known {
		p.storeHead(ctx, leg, a.c) // the row is there already, unless the store failed then
	}
	return a.c, true, nil
}

// notNow says whether err is about a source that could not be asked, and not about what it said.
func notNow(ctx context.Context, err error) bool {
	var se *SourceError
	return errors.As(err, &se) || ctx.Err() != nil
}

// proveHead checks the light client's proof of c under the pins, as the verifier will.
func (p *Prover) proveHead(ctx context.Context, e *finality.EthSepoliaPins, c candidate) error {
	anchor, err := e.AnchorFor(c.sigSlot / slotsPerPeriod)
	if err != nil {
		return err
	}
	if c.sigSlot/slotsPerPeriod-anchor.Period > uint64(e.MaxLinks) {
		return errors.New("the pins do not reach its signature")
	}
	lc, err := p.lightClient(ctx, anchor, c)
	if err != nil {
		return err
	}
	head, err := ethl1.VerifyFinalizedHead(l1adapt.Pins(e), lc)
	if err != nil {
		return stateOf(err)
	}
	if head.ExecHash != c.execHash {
		return errors.New("the light client proves another block")
	}
	return nil
}

func (p *Prover) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}
