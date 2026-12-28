package worker

import (
	"errors"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
)

const (
	// goneAgain is how long after its first word a single node has to say again that the state of a block is gone. One address can stand before several machines, of which one
	// has pruned or is being built up again: the gateway asks again meanwhile, any proof ends the matter, and a machine that is changed or restarted is back. It is little
	// beside the three days that the gateway asks, and costs a customer nothing but a later "no".
	goneAgain = 30 * time.Minute
	// goneKept is longer than the gateway asks. A word as old as this is dropped.
	goneKept = 4 * 24 * time.Hour
)

// confirmed lets chain.ErrStateGone pass, after which nobody asks again. Where nodes of several operators have said it in one question, that is enough. The word of a single node
// counts when the same block is said to be gone in a question that began goneAgain after the first such answer, and no proof came between; until then it is an error like any other.
//
// The first word is remembered in this process only. A restart forgets it, and then the time begins anew: that can delay the end of a question, and never bring it nearer.
func (w *Worker) confirmed(c *Chain, block common.Hash, began time.Time, err error) error {
	if err == nil {
		w.losing.Delete(block)
		return nil
	}
	if !errors.Is(err, chain.ErrStateGone) || !c.Alone() {
		return err
	}
	now := w.now()
	w.losing.Range(func(k, t any) bool {
		if now.Sub(t.(time.Time)) > goneKept {
			w.losing.Delete(k)
		}
		return true
	})
	first, _ := w.losing.LoadOrStore(block, now)
	if began.Sub(first.(time.Time)) >= goneAgain {
		return err
	}
	return fmt.Errorf("one node alone says so, since %s, and has to say it again %s later: %v", first.(time.Time).UTC().Format(time.RFC3339), goneAgain, err)
}
