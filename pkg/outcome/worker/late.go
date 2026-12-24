package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Alarms about what does not come, or comes twice in two forms (T-113, C16 ALERTS.md section 6).
const (
	outcomeLate     = "outcome_late"
	finalityOverdue = "finality_overdue"
	twice           = ":twice"
	contradiction   = "contradiction"
	notPinned       = "finality_not_pinned"
	pinsUnread      = "finality_pins_unread"
	poolWaits       = "db_pool_waits"
	lockWaits       = "db_lock_waits"
)

// waiting are holds under which a leg that is decided still has to wait, as a rule and not by a fault, and those that anybody can cause. Each has an alarm
// of its own, by its own time.
var waiting = []string{"state_pending", "awaiting_committee", "awaiting_next_epoch", "window_too_far", "kernel_not_deployed", "kernel_code_unknown",
	"not_the_kernels_account", "payloads_do_not_match", "kernel_salt_unknown"}

// outcomeOf begins a name of its own: another trouble with the outcome, such as Corrected, must not end together with this one.
const outcomeOf = "the wait for the outcome of "

// late calls a person for every leg of the chain whose end stands in a final block since ten minutes, and that has not come as far as this worker brings
// the legs of that chain (Ends). It asks no node, so it can tell also while the chain is silent, by the last final block that was seen.
func (w *Worker) late(ctx context.Context, c *Chain) error {
	if c.final == 0 { // since the start the chain has said nothing: nobody knows what is final, and so nothing is over either
		return nil
	}
	ends := w.Ends[c.ID]
	if ends == "" {
		ends = store.Built
	}
	order := []string{store.Built, store.Verified, store.Writing, store.Written}
	open, err := w.Store.Legs(ctx)
	if err != nil {
		return err
	}
	built, err := w.Store.Unwritten(ctx)
	if err != nil {
		return err
	}
	due := map[string]bool{}
	for _, l := range append(open, built...) {
		about := outcomeOf + subject(l.Key)
		if l.ChainID != c.ID || due[about] {
			continue
		}
		s, err := w.Store.State(ctx, l.Key)
		if err != nil {
			return err
		}
		name, _, _ := strings.Cut(s.Hold, ":")
		if slices.Index(order, s.Phase) >= slices.Index(order, ends) || slices.Contains(waiting, name) {
			continue
		}
		in, err := accumulate.Open(l.Record.Transaction)
		if err != nil || l.Index >= len(in.Legs) {
			continue // the round says so
		}
		var why string
		switch {
		case s.Status != "" && s.Block != 0 && c.final >= s.Block:
			why = fmt.Sprintf("block %d decides it", s.Block)
		case c.finalTime > in.Legs[l.Index].NotAfter:
			why = "its window is over"
		default:
			continue
		}
		due[about] = true
		if err := w.trouble(ctx, about, outcomeLate, fmt.Sprintf("on chain %d %s, the final block is %d, and the leg is %q %s, not %s", c.ID, why, c.final, s.Phase, s.Hold, ends)); err != nil {
			return err
		}
	}
	all, err := w.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	for _, x := range all {
		if x.Kind == outcomeLate && !due[x.Subject] && strings.Contains(x.Subject, fmt.Sprintf(" on chain %d,", c.ID)) {
			if err := w.Store.TroubleOver(ctx, x.Subject); err != nil {
				return err
			}
		}
	}
	return nil
}

// finality calls a person when a finished leg of the chain has no evidence of finality level 3 so long after its block as the config says, and louder after
// twice that time.
func (w *Worker) finality(ctx context.Context, c *Chain) error {
	if now := w.now(); c.FinalityWithin == 0 || now.Sub(c.watched) < 10*time.Minute {
		return nil
	} else {
		c.watched = now
	}
	legs, err := w.Store.All(ctx)
	if err != nil {
		return err
	}
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)
	var worst time.Duration
	var about store.Leg
	var unknown error // of a leg; the others are looked at all the same
	n := 0
	for _, l := range legs {
		if l.ChainID != c.ID {
			continue
		}
		s, err := w.Store.State(ctx, l.Key)
		if err != nil {
			return err
		}
		if s.Phase != store.Verified && s.Phase != store.Writing && s.Phase != store.Written {
			continue // late sees to it
		}
		began := time.Unix(int64(s.Time), 0)
		for _, x := range store.Stand(s, lines[l.Key]).Changes { // what holds now has evidence of its own, and nobody could make any before it was found
			if x.At.After(began) {
				began = x.At
			}
		}
		old := w.now().Sub(began)
		if old <= c.FinalityWithin {
			continue
		}
		if w.Level3 != nil {
			has, err := w.Level3(ctx, l, s)
			if err != nil {
				unknown = errors.Join(unknown, fmt.Errorf("%s: %w", subject(l.Key), err))
				continue
			}
			if has {
				continue
			}
		}
		if n++; old > worst {
			worst, about = old, l
		}
	}
	name := fmt.Sprintf("the finality of chain %d", c.ID)
	if n == 0 && unknown != nil { // what was known stays
		return unknown
	}
	if n == 0 {
		return w.Store.TroubleOver(ctx, name)
	}
	kind := fmt.Sprint(finalityOverdue, ":", c.ID)
	if worst > 2*c.FinalityWithin {
		kind += twice
	}
	return errors.Join(unknown, w.Store.TroubleOver(ctx, name, kind),
		w.trouble(ctx, name, kind, fmt.Sprintf("%d legs without level 3 after %s; the oldest is %s, for %s", n, c.FinalityWithin, subject(about.Key), worst.Round(time.Minute))))
}

// Pins looks once an hour, until ctx ends, whether the live contracts on which the finality of the chains rests are pinned, and calls a person when one is
// not: from then on no new proof of level 3 holds, and finality would say so days later only. unpinned names those contracts; its error is no answer.
func (w *Worker) Pins(ctx context.Context, chains []uint64, unpinned func(ctx context.Context, chain uint64) ([]string, error)) {
	for ctx.Err() == nil {
		for _, id := range chains {
			if err := w.safely(func() error { return w.pins(ctx, id, unpinned) }); err != nil && ctx.Err() == nil {
				w.Log("the pins of chain %d: %v", id, err)
			}
			w.Beat("pins")
		}
		for i := 0; i < 60 && ctx.Err() == nil; i++ { // the report must not grow old meanwhile
			select {
			case <-ctx.Done():
			case <-time.After(time.Minute):
				w.Beat("pins")
			}
		}
	}
}

func (w *Worker) pins(ctx context.Context, id uint64, unpinned func(ctx context.Context, chain uint64) ([]string, error)) error {
	name := fmt.Sprintf("the live contracts behind the finality of chain %d", id)
	missing, err := unpinned(ctx, id)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil { // what was known stays
		return w.trouble(ctx, name, fmt.Sprint(pinsUnread, ":", id), err.Error())
	}
	if len(missing) == 0 {
		return w.Store.TroubleOver(ctx, name)
	}
	kind := fmt.Sprint(notPinned, ":", id)
	return errors.Join(w.Store.TroubleOver(ctx, name, kind),
		w.trouble(ctx, name, kind, strings.Join(missing, "; ")+": no proof of level 3 that rests on it holds until the finality pins have a row for it, here and in the published verifier (certen-sdk, packages/verify/tools/finality-pins/README.md)"))
}

// contradicts holds two builds of a leg's evidence against each other: whoever builds it, and whenever, makes the same bytes. was is the state before is.
// The hash of a build is remembered, with its deciding block, while a leg is held in between. A build for another block is another outcome and no contradiction:
// the chain has replaced the block, or the second look has found the right one. What the verifier has refused does not count: another version is to build it otherwise.
// It says whether they contradict each other, and then a person was called.
func (w *Worker) contradicts(ctx context.Context, l store.Leg, was, is store.State) (bool, error) {
	if was.Evidence != "" && was.Refused == "" && was.Evidence != is.Evidence {
		about, _ := Contradiction(l.Key, was.Block)
		if _, err := w.Store.Trouble(ctx, about, was.Evidence+" "+was.BlockHash, w.now(), 1<<62); err != nil { // a mark, and never an alarm
			return false, err
		}
	}
	if is.Evidence == "" {
		return false, nil
	}
	all, err := w.Store.Troubles(ctx)
	if err != nil {
		return false, err
	}
	about, kind := Contradiction(l.Key, is.Block)
	for _, x := range all {
		if core, block, ok := strings.Cut(x.Kind, " "); ok && x.Subject == about && block == is.BlockHash && core != is.Evidence {
			return true, w.trouble(ctx, about, kind, Differ(core, is.Evidence))
		}
	}
	return false, nil
}

// firstStands gives what the leg says when a new build contradicts the outcome told before (is). One of the two is wrong, and nobody knows which, so the first one
// stands. When the row does not have it any more, the leg is held until a person ends the alarm; then it goes on with what the chain says. Both builds are kept:
// the core of each is a file by its hash.
func firstStands(was, is store.State) store.State {
	if was.Evidence != "" && was.Refused == "" {
		was.Phase, was.Hold, was.Detail, was.Retry = store.Built, "", "", 0
		return was
	}
	was.Phase, was.Hold, was.Detail = store.Held, Contradicted, fmt.Sprintf("another build for block %d gave another core than %s", is.Block, is.Evidence)
	return was
}

// contradicted says whether nobody has ended the contradiction for which the leg is held.
func (w *Worker) contradicted(ctx context.Context, l store.Leg) (bool, error) {
	all, err := w.Store.Troubles(ctx)
	return slices.ContainsFunc(all, func(x store.InTrouble) bool {
		return strings.HasPrefix(x.Kind, contradiction+":") && strings.HasPrefix(x.Subject, evidenceOf+subject(l.Key))
	}), err
}

const evidenceOf = "the evidence of "

// Contradicted is the hold of a leg of which two builds contradict each other, and whose row does not have the first one any more.
const Contradicted = contradiction

// Contradiction names the trouble that a leg's outcome, told as decided by this block, is contradicted by another build. It has no patience, and only a person ends
// it. The block is in the name, so that what a person has ended is this one and no later one.
func Contradiction(k store.Key, block uint64) (about, kind string) {
	return fmt.Sprintf("%s%s, by block %d", evidenceOf, subject(k), block), fmt.Sprintf("%s:%d:%d", contradiction, k.ChainID, block)
}

// Differ is what a person hears of it.
func Differ(was, is string) string {
	return fmt.Sprintf("the core of the evidence was %s, and now it is %s", was, is)
}

// database calls a person when connections to the database, or locks in it, are waited for all the time.
func (w *Worker) database(ctx context.Context) error {
	pool, locks, err := w.Store.Waits(ctx)
	if err != nil {
		return err
	}
	for _, x := range []struct {
		name, kind, detail string
		waits              bool
	}{
		{"the connections to the database", poolWaits, fmt.Sprintf("%d more waited for a free one since the last look", pool-w.waited), pool > w.waited},
		{"the locks in the database", lockWaits, fmt.Sprintf("%d sessions wait for one longer than a second", locks), locks > 0},
	} {
		if x.waits {
			err = errors.Join(err, w.trouble(ctx, x.name, x.kind, x.detail))
		} else {
			err = errors.Join(err, w.Store.TroubleOver(ctx, x.name))
		}
	}
	w.waited = pool
	return err
}
