package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// unexplained: a kernel has run something for which this worker has no leg. Its patience is the time that a payment may need to be taken from Accumulate.
const unexplained = "unexplained_execution"

const strangeForm = "transaction %s in block %d on chain %d, of kernel %s"

func strangeSubject(kernel, tx string, block, chain uint64) string {
	return fmt.Sprintf(strangeForm, tx, block, chain, kernel)
}

// strange looks for executions that no known leg explains, in the logs of kernels that the legs of this round have been judged by. It asks no node: it reads what
// is in the store. A kernel is looked at while it has legs that are not finished, or such an execution, and once after the start.
func (w *Worker) strange(ctx context.Context, c *Chain, legs []store.Leg) error {
	if !c.lookedBack {
		all, err := w.Store.All(ctx)
		if err != nil {
			return err
		}
		legs = append(slices.Clone(legs), slices.DeleteFunc(all, func(l store.Leg) bool { return l.ChainID != c.ID })...)
	}
	kernels := map[string]bool{}
	for _, l := range legs {
		kernels[l.Kernel] = true
	}
	for k := range c.odd {
		kernels[k] = true
	}
	read := map[string]uint64{} // up to which block
	odd, now := map[string]bool{}, map[string]string{} // by the subject, what was run
	for kernel := range kernels {
		at, logs, err := w.Store.Logs(ctx, c.ID, common.HexToAddress(kernel))
		if err != nil {
			return err
		}
		read[kernel] = at.Number
		for _, l := range logs {
			var kind uint8
			switch {
			case len(l.Topics) != 3:
				continue
			case l.Topics[0] == executed:
				kind = 1
			case l.Topics[0] == controlApplied:
				kind = 2
			default:
				continue
			}
			k := store.Key{ChainID: c.ID, Kernel: kernel, Kind: kind, TxHash: l.Topics[1].Hex()}
			if c.explained[k] {
				continue
			}
			if _, err := w.Store.State(ctx, k); err == nil { // a leg does not go away
				if c.explained == nil {
					c.explained = map[store.Key]bool{}
				}
				c.explained[k] = true
				continue
			} else if !errors.Is(err, store.ErrAbsent) {
				return err
			}
			odd[kernel] = true
			about := strangeSubject(kernel, l.TxHash.Hex(), l.BlockNumber, c.ID)
			now[about] = strings.TrimPrefix(now[about]+", "+k.TxHash, ", ")
		}
	}
	c.odd, c.lookedBack = odd, true

	troubles, err := w.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	for _, x := range troubles {
		var tx, kernel string
		var block, id uint64
		if x.Kind != unexplained {
			continue
		}
		if _, err := fmt.Sscanf(x.Subject, strangeForm, &tx, &block, &id, &kernel); err != nil || id != c.ID || read[kernel] < block {
			continue // of another chain, or its logs are just being read again
		}
		if now[x.Subject] == "" { // its leg has come, or the block was another one's
			if err := w.Store.TroubleOver(ctx, x.Subject); err != nil {
				return err
			}
		} else if x.Raised {
			delete(now, x.Subject) // once is enough
		}
	}
	for about, what := range now {
		if ended, err := w.Store.Ended(ctx, about); err != nil {
			return err
		} else if ended { // a person has looked at it
			continue
		}
		if err := w.trouble(ctx, about, unexplained, "it has run "+what+" of Accumulate, and no known leg explains that"); err != nil {
			return err
		}
	}
	return nil
}
