package reconcile

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Rule is a person's word on a contradiction: the evidence with this hash holds. When that is what was told, the alarm ends, and the other evidence calls nobody again.
// When it is the other one, the leg is corrected like any other: the separate verifier must accept the evidence, the gateway hears of it as `corrected`, and the entry on
// the account follows by the rules of the writer. The line says that no block was replaced. find gives a judged outcome by its evidence, with its file.
//
// The ruling ends the contradictions that it names, and no other: those of this evidence, or those of the evidence `rival`, against which it holds. When what holds was
// contradicted by one other evidence only, and nobody has ruled for it yet, rival may be empty. The same ruling a second time adds nothing.
//
// A gateway that has refused the first outcome, because an older version of this program had told it another one, hears by a ruling for it that it holds.
func (r *Reconciler) Rule(ctx context.Context, l store.Leg, evidence, rival, operator, reason string, find func(ctx context.Context, evidence string) (store.State, []byte, error)) error {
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
	var tell [][]byte
	if evidence == own.Evidence && evidence == now.Evidence && r.Upheld != nil {
		if tell, err = r.Upheld(ctx, l, own, own.EntryTx); err != nil {
			return err
		}
	}
	ruled := evidence == now.Evidence && ruledLast(lines, evidence)
	known := evidence == now.Evidence && (len(open) > 0 || len(tell) > 0 || ruled) || store.Overruled(own, lines, evidence) || // or it was held against something that was told
		slices.ContainsFunc(open, func(x store.InTrouble) bool { return worker.Rival(x.Subject) == evidence })
	over := false // a person has ended the contradiction with that rival before
	for _, s := range told {
		for _, by := range []string{evidence, rival} {
			about, _ := worker.Contradiction(l.Key, s, by)
			ended, err := r.Store.Ended(ctx, about)
			if err != nil {
				return err
			}
			known, over = known || ended && by == evidence, over || ended && by == rival
		}
	}
	if !known {
		return fmt.Errorf("no judgement of this leg with the evidence %s contradicts another one, so there is nothing to rule", evidence)
	}
	var ends []store.InTrouble
	rivals := map[string]bool{}
	for _, x := range open {
		by := worker.Rival(x.Subject)
		if rivals[by] = true; by == evidence || by == rival {
			ends = append(ends, x)
		}
	}
	switch {
	case rival != "" && !rivals[rival] && !(ruled && over):
		return fmt.Errorf("no judgement of this leg with the evidence %s waits for a ruling", rival)
	case rival != "" || rivals[evidence]:
	case len(rivals) == 1 && !ruled:
		ends = open
	case len(rivals) > 0:
		return fmt.Errorf("%d open judgements contradict what was told, with the evidence %s: say against which one the evidence %s holds, each with a ruling of its own",
			len(rivals), strings.Join(slices.Sorted(maps.Keys(rivals)), " and "), evidence)
	}
	if len(tell) > 0 || !ruled {
		if err := r.hold(ctx, l, own, lines, told, evidence, operator, reason, find, tell); err != nil {
			return err
		}
	} else {
		r.Log("%s: a person has ruled before that the evidence %s holds, and it does", worker.Subject(l.Key), evidence)
	}
	if len(tell) > 0 {
		ends = append(ends, store.InTrouble{Subject: status.Subject(l.Key)})
	}
	for _, x := range ends {
		if err := r.Store.CloseAlarm(ctx, x.Subject, operator, reason, false); err != nil {
			return err
		}
		r.Log("ALARM ENDED %s: by %s: %s", x.Subject, operator, reason)
	}
	return nil
}

// ruledLast says whether the last outcome that was found for a leg holds by a person's word, and is this one.
func ruledLast(lines []store.Correction, evidence string) bool {
	for _, c := range slices.Backward(lines) {
		if c.About == store.Outcome {
			return c.Ruled() && c.State.Evidence == evidence
		}
	}
	return false
}

// hold adds the line that this evidence holds by a person's word.
func (r *Reconciler) hold(ctx context.Context, l store.Leg, own store.State, lines []store.Correction, told []store.State, evidence, operator, reason string,
	find func(ctx context.Context, evidence string) (store.State, []byte, error), tell [][]byte) (err error) {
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
	c, file, err := r.outcome(ctx, l, is, file, true)
	if err != nil {
		return err
	}
	if err := r.Store.PutFile(ctx, c.State.File, file); err != nil {
		return err
	}
	c.Found, c.Operator, c.Reason = c.Hash, operator, reason
	return r.correct(ctx, l, own, &lines, c, tell...)
}
