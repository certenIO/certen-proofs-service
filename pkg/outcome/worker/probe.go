package worker

import (
	"context"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
)

const (
	// ProbeEvery is the time between two probes of one chain.
	ProbeEvery = 6 * time.Hour
	// asked is how long after its block became final a payment's slots are asked for: a round of this worker, the verifier, and the gateway's minute.
	asked = 10 * time.Minute
	// probeTime bounds one probe, without the time that it waits for its turn at the nodes.
	probeTime = 3 * time.Minute
)

// Probe is how the probes of a chain have gone.
type Probe struct {
	Failures int // in a row
	Checked  time.Time
}

// Probed gives that of a chain; the zero time: there was none since the start.
func (w *Worker) Probed(id uint64) (failures int, checked time.Time) {
	p, _ := w.probes.Load(id)
	last, _ := p.(Probe)
	return last.Failures, last.Checked
}

// ProbeStates asks now and then whether the nodes of each chain can still prove a storage slot of a recent block (VJ-081). Without it, a chain on which no customer names
// slots would lose that silently. It goes beside the rounds, holds nothing that they need, and stands in the queue at the nodes like any other question.
func (w *Worker) ProbeStates(ctx context.Context, every time.Duration) {
	var wait sync.WaitGroup
	for _, c := range w.Chains {
		wait.Go(func() {
			for ctx.Err() == nil {
				w.probe(ctx, c)
				select {
				case <-ctx.Done():
				case <-time.After(every):
				}
			}
		})
	}
	wait.Wait()
}

func (w *Worker) probe(ctx context.Context, c *Chain) {
	var a common.Address // one without an account is proven as well, by its absence
	for _, r := range w.Releases {
		for _, row := range r.On(c.ID) {
			a = common.HexToAddress(row.LightClient)
		}
	}
	err := w.safely(func() error {
		short, stop := chain.Within(ctx, probeTime, nil)
		defer stop()
		return c.ProbeState(short, asked, a, common.Hash{})
	})
	if ctx.Err() != nil { // the program ends
		return
	}
	failures, _ := w.Probed(c.ID)
	if failures++; err == nil {
		failures = 0
	} else {
		w.Log("chain %d: the probe of the state proofs has failed, %d in a row: %v", c.ID, failures, err)
	}
	w.probes.Store(c.ID, Probe{failures, w.now()})
}
