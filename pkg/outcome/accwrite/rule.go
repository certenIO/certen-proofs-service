package accwrite

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Rule keeps what an operator says of an entry that is not the one this worker would write (DESIGN 4, "An operator ends"). It adds one row and changes
// nothing: the running worker reads it. evidence is the file behind the entry, as zkev-file/1; nil when it cannot be had. same_outcome needs it, and the
// separate verifier's word on it.
func (w *Writer) Rule(ctx context.Context, r store.Ruling, verifier worker.Verifier, evidence []byte) error {
	v, err := w.scan(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(v.list, func(x one) bool { return x.tx == r.EntryTx })
	if i < 0 || v.list[i].entry == nil || !v.list[i].entry.keyed || v.list[i].entry.key != r.Key {
		return errors.New("the nodes show no such entry of this leg on the account")
	}
	f := v.list[i].entry
	if r.Position = f.position; f.whose == foreign {
		if r.Ruling != store.EntryWrong {
			return errors.New("nobody of our book has written it, so it cannot count: the only ruling is " + store.EntryWrong)
		}
		return w.Store.Rule(ctx, r)
	}
	return w.with(ctx, r.Key, func(leg store.Leg, s store.State) error {
		if s.Hold != store.Contradictory {
			return fmt.Errorf("the leg is not held as %s, but %s %s: there is nothing to rule", store.Contradictory, s.Phase, s.Hold)
		}
		same := errors.New("it says something else than this worker")
		if f.said != nil && f.said.Same(leg.Index, s) {
			if same = errors.New("its evidence is not given"); evidence != nil {
				theirs := s
				theirs.Evidence = f.said.State.Evidence
				_, _, _, same = worker.Taken(ctx, evidence, func(file []byte) (any, error) {
					line, err := verifier.Verify(ctx, file)
					if err != nil {
						return nil, err
					}
					return nil, worker.SaysTheSame(line, leg, theirs)
				})
				if same != nil && !errors.Is(same, worker.ErrOther) {
					return same // no answer, by which no entry is right or wrong
				}
			}
		}
		switch {
		case r.Ruling == store.SameOutcome && same != nil:
			return fmt.Errorf("the entry cannot be called %s: %w", store.SameOutcome, same)
		case r.Ruling == store.EntryWrong && same == nil:
			return errors.New("the entry's evidence is verified and shows our outcome: it is not wrong")
		}
		return w.Store.Rule(ctx, r)
	})
}
