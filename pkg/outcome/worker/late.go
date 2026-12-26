package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/status"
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

// toldCore is the hash of the evidence with which the outcome of a leg was told, or "" when none was.
func (w *Worker) toldCore(ctx context.Context, k store.Key) (core string, err error) {
	all, err := w.Store.Pushes(ctx, k)
	for _, p := range all {
		var m struct{ Phase, EvidenceSHA256 string }
		if json.Unmarshal(p.Body, &m) == nil && m.Phase != status.Corrected && m.EvidenceSHA256 != "" {
			core = "0x" + m.EvidenceSHA256
		}
	}
	return core, err
}

// weigh gives what the row of a leg says after another look at the chain (is), when its outcome was told before. The outcome told first stands until a correction: the
// row keeps it, with its evidence, whatever the look has given, and so the leg's own messages never tell another one. When the look gives another outcome,
//   - the block that decided the first one is still on the chain: the two contradict each other. A person is called, and the leg goes on with the first;
//   - or it is not: the leg waits until reconcile has judged it from the beginning. What comes out is a correction.
//
// Only what the verifier has refused is built otherwise by another version, and then the leg's row takes it, as long as it says the same of the leg.
func (w *Worker) weigh(ctx context.Context, l store.Leg, was, is store.State) (store.State, error) {
	if was.Evidence == "" { // nothing was told, or an older version has lost it from the row
		core, err := w.toldCore(ctx, l.Key)
		if err != nil || core == "" || core == is.Evidence {
			return is, err
		}
		if is.Evidence != "" {
			return store.State{Phase: store.Held, Hold: rowLost, Detail: "its outcome was told with the evidence " + core + ", which its row does not name any more"}, nil
		}
		return store.State{Phase: is.Phase, Hold: is.Hold, Detail: is.Detail}, nil
	}
	if is.Evidence == was.Evidence {
		return is, nil
	}
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return is, err
	}
	lines := store.ByLeg(list)[l.Key]
	stop := func(hold, detail string) (store.State, error) {
		was.Phase, was.Hold, was.Detail, was.Retry = store.Held, hold, detail, 0
		return was, nil
	}
	switch {
	case is.Phase == store.Held:
		return stop(is.Hold, is.Detail)
	case is.Evidence == "":
		return stop("log_gap", fmt.Sprintf("block %d decided it, and by what the nodes give now nothing decides it", was.Block))
	case was.Refused != "" && len(lines) == 0 && is.Status == was.Status && is.Reason == was.Reason && is.Tx == was.Tx:
		return is, nil
	}
	told := store.Told(was, lines)
	if !slices.ContainsFunc(told, func(s store.State) bool { return s.Evidence == is.Evidence }) {
		found := ""
		now := store.Stand(was, lines).Now
		first, err := Against(told, now, is, func(s store.State) (bool, error) {
			h, err := w.Chains[l.ChainID].Header(ctx, s.Block)
			if err != nil {
				return false, err
			}
			found = h.Hash().Hex()
			return found == s.BlockHash, nil
		})
		if err != nil {
			return is, err
		}
		if first == nil {
			if err := w.Replaced(ctx, l.ChainID, now.Block, now.BlockHash, found); err != nil {
				return is, err
			}
			return stop(blockReplaced, fmt.Sprintf("the chain has %s for block %d, which decided it, and it is judged again", found, now.Block))
		}
		about, kind := Contradiction(l.Key, *first, is.Evidence)
		if ended, err := w.Store.Ended(ctx, about); err != nil {
			return is, err
		} else if !ended {
			if err := w.trouble(ctx, about, kind, Differ(*first, is)); err != nil {
				return is, err
			}
			if was.Refused != "" { // the verifier would refuse it again, so nothing goes on before a person has decided
				return stop(Contradicted, "another judgement gives the evidence "+is.Evidence)
			}
		}
	}
	return goesOn(was), nil
}

// goesOn is a held leg that goes on with the evidence that it has.
func goesOn(s store.State) store.State {
	s.Phase, s.Hold, s.Detail, s.Retry, s.Refused = store.Built, "", "", 0, ""
	return s
}

// Against gives the outcome told before that a new one contradicts: the chain still has the block that decided it, so no block was replaced, and one of the two is
// wrong. told are all of them, now the one that holds, and has says whether the chain has the block that decided an outcome. nil: there is none, and the new one
// may correct what holds now. An error is no answer yet: a block could not be read, or the chain has moved on since the leg was judged.
func Against(told []store.State, now, is store.State, has func(store.State) (bool, error)) (*store.State, error) {
	if is.Evidence == now.Evidence { // it holds already, maybe by a person's word against one that the same block gave
		return nil, nil
	}
	// The same block needs no look at the chain. The last outcome that was told of it decides, for a person may have ruled which one holds. When it is this one, those before
	// it have no say any more, also when the block was gone meanwhile.
	for _, s := range slices.Backward(told) {
		if s.Block == is.Block && s.BlockHash == is.BlockHash {
			if s.Evidence != is.Evidence {
				return &s, nil
			}
			break
		}
	}
	if still, err := has(is); err != nil {
		return nil, fmt.Errorf("whether the chain still has block %d: %w", is.Block, err)
	} else if !still {
		return nil, fmt.Errorf("the chain has another block %d again than the one by which the leg was judged", is.Block)
	}
	if still, err := has(now); err != nil {
		return nil, fmt.Errorf("whether the chain still has block %d: %w", now.Block, err)
	} else if !still {
		return nil, nil
	}
	return &now, nil
}

// contradicted says whether nobody has ended a contradiction of the leg.
func (w *Worker) contradicted(ctx context.Context, l store.Leg) (bool, error) {
	all, err := w.Store.Troubles(ctx)
	return slices.ContainsFunc(all, func(x store.InTrouble) bool { return Contradicts(x, l.Key) }), err
}

const (
	evidenceOf = "the evidence of "
	against    = ", against "
	// Contradicted is the hold of a leg that waits for a person: another judgement contradicts evidence that the verifier has refused.
	Contradicted = contradiction
	// rowLost is the hold of a leg whose outcome was told, and whose row does not have the evidence. The gate puts it back: see recall.
	rowLost = "first_evidence_missing"
)

// Contradiction names the trouble that an outcome of a leg (first) is contradicted by another judgement, with this evidence. It has no patience, and only a person
// ends it. The hash of the block and the evidence are in the name, so that what he has ended is this one and no other.
func Contradiction(k store.Key, first store.State, evidence string) (about, kind string) {
	return fmt.Sprintf("%s%s, by block %d (%s)%s%s", evidenceOf, subject(k), first.Block, first.BlockHash, against, evidence), fmt.Sprintf("%s:%d:%d", contradiction, k.ChainID, first.Block)
}

// Contradicts says whether a trouble is a contradiction of that leg.
func Contradicts(x store.InTrouble, k store.Key) bool {
	return strings.HasPrefix(x.Kind, contradiction+":") && strings.HasPrefix(x.Subject, evidenceOf+subject(k)+", ")
}

// Rival is the evidence that such a trouble holds against what was told.
func Rival(about string) string {
	_, evidence, _ := strings.Cut(about, against)
	return evidence
}

// Differ is what a person hears of it.
func Differ(first, is store.State) string {
	return fmt.Sprintf("told first: %s %s by block %d in %q; and now: %s %s by block %d (%s) in %q. The core of the evidence was %s, and now it is %s. Nothing is corrected; the files are %s and %s. `outcome-worker rule --ruling evidence_holds --holds` with one of the two cores decides",
		first.Status, first.Reason, first.Block, first.Tx, is.Status, is.Reason, is.Block, is.BlockHash, is.Tx, first.Evidence, is.Evidence, first.File, is.File)
}

// FileOf gives the smallest kept file with this core, or store.ErrAbsent. It reads all files.
func (w *Worker) FileOf(ctx context.Context, core string) (name string, file []byte, err error) {
	err = w.Store.EachFile(ctx, func(hash string, raw []byte) error {
		var f struct{ Core json.RawMessage }
		if json.Unmarshal(raw, &f) == nil && f.Core != nil && evidence.Hash(f.Core) == core && (file == nil || len(raw) < len(file)) {
			name, file = hash, bytes.Clone(raw)
		}
		return nil
	})
	if err == nil && file == nil {
		err = store.ErrAbsent
	}
	return name, file, err
}

// recall puts the outcome that was told back into the row of a held leg that does not have it: an older version of this program lost it there. The separate verifier
// reads it out of the kept file.
func (w *Worker) recall(ctx context.Context, v Verifier, l store.Leg, s store.State) error {
	core, err := w.toldCore(ctx, l.Key)
	if err != nil || core == "" {
		return err
	}
	name, file, err := w.FileOf(ctx, core)
	if err != nil {
		return fmt.Errorf("the evidence %s with which its outcome was told: %w", core, err)
	}
	is, err := w.Reread(ctx, v, l, file)
	if err != nil {
		return err
	}
	is.Phase, is.Hold, is.Detail, is.File, is.Final = store.Held, s.Hold, s.Detail, name, true
	return w.note(ctx, l, is)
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
