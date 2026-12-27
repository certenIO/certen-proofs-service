package worker

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const (
	// ProbeEvery is the time between two probes of one chain.
	ProbeEvery = 6 * time.Hour
	// asked is how long after its block became final a payment's slots are asked for: a round of this worker, the verifier, and the gateway's minute.
	asked = 10 * time.Minute
	// probeTime bounds one probe, without the time that it waits for its turn at the nodes.
	probeTime = 3 * time.Minute
	// openQuestion is how long after a payment ran the gateway goes on asking for its slots.
	openQuestion = 72 * time.Hour
)

// The two questions that are probed. A payment whose slots were named beforehand needs the state of a new block, and one whose slots were not proven then that of a final one.
type probeOf struct {
	chain  uint64
	newest bool
}

// Probe is how the probes of a chain have gone.
type Probe struct {
	Failures int // in a row
	Checked  time.Time
}

// Probed gives that of a chain at a block as old as those of payments whose slots are asked for when it is final; the zero time: there was none since the start.
func (w *Worker) Probed(id uint64) (failures int, checked time.Time) {
	return w.probed(probeOf{id, false})
}

// ProbedNewest gives that at a new block, where slots that were named beforehand are proven (EarlySlots).
func (w *Worker) ProbedNewest(id uint64) (failures int, checked time.Time) {
	return w.probed(probeOf{id, true})
}

func (w *Worker) probed(of probeOf) (failures int, checked time.Time) {
	p, _ := w.probes.Load(of)
	last, _ := p.(Probe)
	return last.Failures, last.Checked
}

// ProbeStates asks now and then whether the nodes of each chain can still prove a storage slot of a recent block (VJ-081), and one of a new block (T-278). Without it, a chain on which no customer names
// slots would lose that silently. A person is called when a payment needs what cannot be had: see needed. It goes beside the rounds, holds nothing that they need, and stands in the queue at the nodes like any other question.
func (w *Worker) ProbeStates(ctx context.Context, every time.Duration) {
	var wait sync.WaitGroup
	for _, c := range w.Chains {
		wait.Go(func() {
			var next time.Time
			for ctx.Err() == nil {
				if !time.Now().Before(next) {
					w.probe(ctx, c)
					w.probeNewest(ctx, c)
					next = time.Now().Add(every)
				}
				var soon time.Duration
				if err := w.safely(func() (err error) { soon, err = w.needed(ctx, c); return err }); err != nil && ctx.Err() == nil {
					w.Log("chain %d: whether a payment needs the state proofs: %v", c.ID, err)
				}
				if at := time.Now().Add(soon); soon > 0 && at.Before(next) {
					next = at
				}
				select {
				case <-ctx.Done():
				case <-time.After(min(every, w.probeMinute())):
				}
			}
		})
	}
	wait.Wait()
}

// The troubles of a chain whose nodes cannot prove the storage slots that a payment needs.
const (
	newestUnproven = "new_state_not_proven"
	finalUnproven  = "final_state_not_proven"
)

// needed calls a person when a payment that is under way needs the state of new blocks, or one that has run that of final blocks, and two probes in a row did not get it. soon: a probe
// that has failed is made again then; 0: when its time comes.
func (w *Worker) needed(ctx context.Context, c *Chain) (soon time.Duration, err error) {
	at := uint64(w.now().Unix())
	named, err := w.Store.NamedSlots(ctx, c.ID, at-overdue)
	if err != nil {
		return 0, err
	}
	missed, err := w.Store.Unproven(ctx, at-overdue)
	if err != nil {
		return 0, err
	}
	waits := slices.ContainsFunc(named, func(x store.Named) bool { return len(x.Kept) == 0 }) // the others have their proof, and wait for the final block
	open := slices.ContainsFunc(missed, func(x store.Unproven) bool {
		return x.ChainID == c.ID && !x.Served && x.Time+uint64(openQuestion/time.Second) >= at
	})
	for _, x := range []struct {
		of           probeOf
		payment      bool
		blocks, kind string
	}{{probeOf{c.ID, true}, waits, "new", newestUnproven}, {probeOf{c.ID, false}, open, "final", finalUnproven}} {
		subject := fmt.Sprintf("the storage slots in %s blocks of chain %d", x.blocks, c.ID)
		failures, _ := w.probed(x.of)
		if !x.payment || failures == 0 {
			if err := w.Store.TroubleOver(ctx, subject); err != nil {
				return 0, err
			}
			continue
		}
		again := w.probeMinute()
		if failures > 1 {
			if err := w.trouble(ctx, subject, x.kind, fmt.Sprintf("a payment needs them, and %d probes in a row did not get a proof: see the last one in this log", failures)); err != nil {
				return 0, err
			}
			again *= 10
		}
		if soon == 0 || again < soon {
			soon = again
		}
	}
	return soon, nil
}

// probeMinute is the time between two looks at whether a payment needs a probe, and before the second probe.
func (w *Worker) probeMinute() time.Duration { return cmp.Or(w.minute, time.Minute) }

func (w *Worker) probe(ctx context.Context, c *Chain) {
	w.probeAt(ctx, c, false, "the probe of the state proofs", func(ctx context.Context, a common.Address) error { return c.ProbeState(ctx, asked, a, common.Hash{}) })
}

func (w *Worker) probeNewest(ctx context.Context, c *Chain) {
	w.probeAt(ctx, c, true, "the probe of the state proofs of new blocks", func(ctx context.Context, a common.Address) error {
		return c.ProbeNewest(ctx, c.Rhythm(perLook), a, common.Hash{})
	})
}

func (w *Worker) probeAt(ctx context.Context, c *Chain, newest bool, name string, ask func(context.Context, common.Address) error) {
	var a common.Address // one without an account is proven as well, by its absence
	for _, r := range w.Releases {
		for _, row := range r.On(c.ID) {
			a = common.HexToAddress(row.LightClient)
		}
	}
	err := w.safely(func() error {
		short, stop := chain.Within(ctx, probeTime, nil)
		defer stop()
		return ask(short, a)
	})
	if ctx.Err() != nil { // the program ends
		return
	}
	failures, _ := w.probed(probeOf{c.ID, newest})
	if failures++; err == nil {
		failures = 0
	} else {
		w.Log("chain %d: %s has failed, %d in a row: %v", c.ID, name, failures, err)
	}
	w.probes.Store(probeOf{c.ID, newest}, Probe{failures, w.now()})
}
