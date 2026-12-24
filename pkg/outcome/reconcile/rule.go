package reconcile

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Rule is a person's word on a contradiction: the evidence with this hash holds. When that is what was told, the alarm ends, and the other evidence calls nobody again.
// When it is the other one, the leg is corrected like any other: the separate verifier must accept the evidence, the gateway hears of it as `corrected`, and the entry on
// the account follows by the rules of the writer. The line says that no block was replaced. find gives a judged outcome by its evidence, with its file.
func (r *Reconciler) Rule(ctx context.Context, l store.Leg, evidence, operator, reason string, find func(ctx context.Context, evidence string) (store.State, []byte, error)) error {
	if operator == "" || reason == "" {
		return errors.New("a ruling needs an operator and a reason")
	}
	if r.Rests == nil {
		return errors.New("a ruling needs the separate verifier")
	}
	own, err := r.Store.State(ctx, l.Key)
	if err != nil {
		return err
	}
	if own.Evidence == "" {
		return errors.New("the leg has no evidence yet, so there is nothing to rule")
	}
	list, err := r.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	troubles, err := r.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)[l.Key]
	open := slices.DeleteFunc(troubles, func(x store.InTrouble) bool { return !worker.Contradicts(x, l.Key) })
	told, now := store.Told(own, lines), store.Stand(own, lines).Now
	known := evidence == now.Evidence && len(open) > 0 || store.Overruled(own, lines, evidence) || // or it was held against something that was told
		slices.ContainsFunc(open, func(x store.InTrouble) bool { return worker.Rival(x.Subject) == evidence })
	for _, s := range told {
		about, _ := worker.Contradiction(l.Key, s, evidence)
		ended, err := r.Store.Ended(ctx, about)
		if err != nil {
			return err
		}
		known = known || ended
	}
	if !known {
		return fmt.Errorf("no judgement of this leg with the evidence %s contradicts another one, so there is nothing to rule", evidence)
	}
	var is store.State
	var file []byte
	if i := slices.IndexFunc(told, func(s store.State) bool { return s.Evidence == evidence }); i >= 0 {
		is = told[i]
		file, err = r.Store.File(ctx, is.File)
	} else {
		is, file, err = find(ctx, evidence)
	}
	if err != nil {
		return fmt.Errorf("the evidence %s: %w", evidence, err)
	}
	c, err := r.outcome(ctx, l, is, file, true)
	if err != nil {
		return err
	}
	c.Found, c.Operator, c.Reason = c.Hash, operator, reason
	if err := r.correct(ctx, l, own, &lines, c); err != nil {
		return err
	}
	for _, x := range open {
		if err := r.Store.CloseAlarm(ctx, x.Subject, operator, reason, false); err != nil {
			return err
		}
	}
	return nil
}
