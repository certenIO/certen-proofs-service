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
	poolWaits       = "db_pool_waits"
	lockWaits       = "db_lock_waits"
)

// waiting are holds under which a leg that is decided still has to wait, as a rule and not by a fault, and those that anybody can cause. Each has an alarm
// of its own, by its own time.
var waiting = []string{"state_pending", "awaiting_committee", "awaiting_next_epoch", "window_too_far", "kernel_not_deployed", "kernel_code_unknown",
	"not_the_kernels_account", "payloads_do_not_match", "kernel_salt_unknown"}

const outcomeOf = "the outcome of "

// late calls a person for every leg of the chain whose end stands in a final block since ten minutes, and that has not come as far as this worker brings
// the legs of that chain (Ends).
func (w *Worker) late(ctx context.Context, c *Chain) error {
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
		if err := w.trouble(ctx, about, outcomeLate, fmt.Sprintf("%s, the final block of chain %d is %d, and the leg is %q %s, not %s", why, c.ID, c.final, s.Phase, s.Hold, ends)); err != nil {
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
	var worst time.Duration
	var about store.Leg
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
		old := w.now().Sub(time.Unix(int64(s.Time), 0))
		if old <= c.FinalityWithin {
			continue
		}
		if w.Level3 != nil {
			has, err := w.Level3(ctx, l, s)
			if err != nil {
				return err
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
	if n == 0 {
		return w.Store.TroubleOver(ctx, name)
	}
	kind := fmt.Sprint(finalityOverdue, ":", c.ID)
	if worst > 2*c.FinalityWithin {
		kind += twice
	}
	return errors.Join(w.Store.TroubleOver(ctx, name, kind),
		w.trouble(ctx, name, kind, fmt.Sprintf("%d legs without level 3; the oldest is %s, for %s", n, subject(about.Key), worst.Round(time.Minute))))
}

// sameEvidence holds two builds of a leg's evidence against each other: whoever builds it, and whenever, makes the same bytes. was is the state before is.
// The hash of a build is remembered while a leg is held in between. What the verifier has refused does not count: another version is to build it otherwise.
func (w *Worker) sameEvidence(ctx context.Context, l store.Leg, was, is store.State) error {
	about := "the evidence of " + subject(l.Key)
	if was.Evidence != "" && was.Refused == "" && was.Evidence != is.Evidence {
		if _, err := w.Store.Trouble(ctx, about, was.Evidence, w.now(), 1<<62); err != nil { // a mark, and never an alarm
			return err
		}
	}
	if is.Evidence == "" {
		return nil
	}
	all, err := w.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	for _, x := range all {
		if x.Subject == about && strings.HasPrefix(x.Kind, "0x") && x.Kind != is.Evidence {
			return w.trouble(ctx, about, fmt.Sprintf("%s:%d:%d", contradiction, l.ChainID, is.Block), fmt.Sprintf("it was %s, and now it is %s", x.Kind, is.Evidence))
		}
	}
	return nil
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
