package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// unexplained: a kernel has run something for which this worker has no leg, or a leg that is recorded as not executed, or one leg twice. Its patience is the time that a payment may need to be taken from Accumulate.
const unexplained = "unexplained_execution"

const strangeForm = "transaction %s in block %d on chain %d, of kernel %s"

// nowhere stands for the transaction of a leg that this worker does not know.
const nowhere = "-"

func strangeSubject(kernel, tx string, block, chain uint64) string {
	return fmt.Sprintf(strangeForm, tx, block, chain, kernel)
}

// strange looks for executions that no known leg explains by its outcome, in the logs of kernels that the legs of this round have been judged by. It asks no node: it reads what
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
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)
	read := map[string]uint64{}                        // up to which block
	odd, now := map[string]bool{}, map[string]string{} // by the subject, what was run
	for kernel := range kernels {
		at, logs, err := w.Store.Logs(ctx, c.ID, common.HexToAddress(kernel))
		if err != nil {
			return err
		}
		read[kernel] = at.Number
		runs := map[store.Key]string{} // the first run of a leg in these logs that its outcome explains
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
			by, ok := c.explained[k]
			if !ok || len(lines[k]) > 0 {
				s, err := w.Store.State(ctx, k)
				if err != nil && !errors.Is(err, store.ErrAbsent) {
					return err
				}
				if by = nowhere; err == nil {
					is := store.Stand(s, lines[k])
					if is.Now.Status == "" || !is.Stands {
						continue // the chain is still being asked what has become of the leg
					}
					if by = is.Now.Tx; is.Now.Status != rules.Executed {
						by = ""
					}
					if s.Evidence != "" && s.Phase != store.Held { // it does not change any more, but by lines
						if c.explained == nil {
							c.explained = map[store.Key]string{}
						}
						c.explained[k] = by
					}
				}
			}
			at := fmt.Sprint(l.BlockNumber, "/", l.Index)
			why := ""
			switch {
			case by == nowhere:
				why = "no known leg explains that"
			case by == "":
				why = "its leg is recorded as not executed"
			case by != l.TxHash.Hex():
				why = "its leg is recorded as executed by " + by
			case runs[k] != "" && runs[k] != at:
				why = "that is the second time in this transaction"
			default:
				runs[k] = at
				continue
			}
			odd[kernel] = true
			about := strangeSubject(kernel, l.TxHash.Hex(), l.BlockNumber, c.ID)
			now[about] = strings.TrimPrefix(now[about]+"; "+k.TxHash+" of Accumulate, and "+why, "; ")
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
		if err := w.trouble(ctx, about, unexplained, "it has run "+what); err != nil {
			return err
		}
	}
	return nil
}
