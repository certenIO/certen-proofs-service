package worker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// budget is how long one round over the legs of a chain may take. The next round goes on where this one stopped.
const budget = 5 * time.Minute

// patience is how old a trouble may become before an operator is called. A name that does not stand here calls him at once.
var patience = map[string]time.Duration{
	"providers_disagree": time.Hour, "log_gap": time.Hour, "step_hop_missing": time.Hour, "step_record_missing": time.Hour, "control_salt_unknown": time.Hour,
	"state_pending": 3 * time.Hour, "awaiting_committee": 14 * time.Hour, "awaiting_next_epoch": 14 * time.Hour, // two epochs of Adiri, and some
	// Anybody can write such a leg. It is for a person to look at, and not at night.
	"kernel_not_deployed": 24 * time.Hour, "kernel_code_unknown": 24 * time.Hour, "not_the_kernels_account": 24 * time.Hour, "window_too_far": 8 * 24 * time.Hour,
	"payloads_do_not_match": 24 * time.Hour, "kernel_salt_unknown": 24 * time.Hour,
	// A certificate or another file beside the evidence may be what is missing.
	"evidence_unverifiable": 3 * time.Hour,
	// It lasts until the chain has been read once more.
	"contradictory_entry": 3 * time.Hour,
	// These are no holds, but standstills.
	pinsUnread: 24 * time.Hour, outcomeLate: 10 * time.Minute, poolWaits: 5 * time.Minute, lockWaits: 5 * time.Minute,
	servedSilent: time.Hour, configuredNotServed: 24 * time.Hour,
	unexplained: time.Hour, // the payment may still be on its way
	Unanswered:  3 * time.Hour, noAnswer: time.Hour, legReset: time.Hour, stillOpen: 3 * time.Hour, stillFinal: 3 * time.Hour, stillHeld: 24 * time.Hour,
}

const (
	noAnswer   = "no_answer"
	stillOpen  = "open_after_its_window"
	stillFinal = "does_not_move"
	stillHeld  = "held_under_changing_names"
	panicked   = "panicked"
	tooFew     = "too_few_operators"
	// One false answer of the only node reaches every leg of the chain. So the alarm is of the chain, and of a leg only when it lasts.
	reset    = "chain_reset"
	legReset = "held_on_a_reset_chain"
)

var errPanic = errors.New("a fault of this program")

// safely ends a fault of this program where it is. One leg, or one chain, must not end the work for all.
func (w *Worker) safely(do func() error) (err error) {
	defer func() {
		if x := recover(); x != nil {
			w.Log("%v\n%s", x, debug.Stack())
			err = fmt.Errorf("%w: %v", errPanic, x)
		}
	}()
	return do()
}

// trouble calls an operator when the subject has had this trouble for too long: once, and once a day after that.
func (w *Worker) trouble(ctx context.Context, subject, kind, detail string) error {
	name, _, _ := strings.Cut(kind, ":")
	if name == outcomeLate || name == finalityOverdue || name == contradiction {
		w.details.Store([2]string{subject, kind}, detail)
	}
	now, err := w.Store.Trouble(ctx, subject, kind, w.now(), patience[name])
	if now {
		w.Log("ALARM %s: %s: %s", subject, kind, detail)
	}
	return err
}

// Unanswered: the blocks of finished legs could not be read again. blockReplaced: the chain has another block than the one on which finished evidence rests;
// it has no patience.
const (
	Unanswered    = "recheck_unanswered"
	blockReplaced = "block_replaced"
	// Corrected: another outcome of a finished leg holds now. It has no patience either, and only a person ends it.
	Corrected = "corrected_outcome"
)

// Outcome is the name of a leg's outcome in troubles.
func Outcome(k store.Key) string { return "the outcome of " + subject(k) }

// Block is the name of a block in troubles. Its hash is in it, so that a second replacement in the same place is a trouble of its own.
func Block(chain, number uint64, hash string) string {
	return fmt.Sprintf("block %d (%s) on chain %d", number, hash, chain)
}

// Replaced calls a person at once: evidence that is finished, and may be written, rests on a block that the chain has replaced.
func (w *Worker) Replaced(ctx context.Context, chain, number uint64, hash, found string) error {
	return w.trouble(ctx, Block(chain, number, hash), fmt.Sprint(blockReplaced, ":", chain),
		"finished evidence rests on it, and the chain has "+found+" there now. What was written stays; the table kernel_outcome_corrections says what holds")
}

// Trouble is for what works beside the rounds: see trouble.
func (w *Worker) Trouble(ctx context.Context, subject, kind, detail string) error {
	return w.trouble(ctx, subject, kind, detail)
}

// Subject is the name of a leg in troubles and in the log.
func Subject(k store.Key) string { return subject(k) }

func subject(k store.Key) string {
	return fmt.Sprintf("leg %s of kernel %s on chain %d, kind %d", k.TxHash, k.Kernel, k.ChainID, k.Kind)
}

// rounds are the chains, each to be looked at for itself, and nil for the legs of chains that the config does not have.
func (w *Worker) rounds() []*Chain {
	out := []*Chain{nil}
	for _, c := range w.Chains {
		out = append(out, c)
	}
	return out
}

// Pass looks once at every chain's light clients and at every leg without finished evidence, the chains side by side.
func (w *Worker) Pass(ctx context.Context) error {
	all := w.rounds()
	errs := make([]error, len(all))
	var wait sync.WaitGroup
	for i, c := range all {
		wait.Go(func() { errs[i] = w.round(ctx, c, budget) })
	}
	wait.Wait()
	return errors.Join(append(errs, ctx.Err())...)
}

// Run goes on until ctx ends. Each chain has its own rhythm, so one whose nodes hang keeps no other waiting. It may be stopped at any point: what a
// round has not written, the next one finds again.
func (w *Worker) Run(ctx context.Context, every time.Duration) error {
	var wait sync.WaitGroup
	for _, c := range w.rounds() {
		w.beats.Store(c, w.now())
		wait.Go(func() {
			for ctx.Err() == nil {
				if err := w.round(ctx, c, budget); err != nil && ctx.Err() == nil {
					w.Log("a round ended early: %v", err)
				}
				w.beats.Store(c, w.now())
				select {
				case <-ctx.Done():
				case <-time.After(every):
				}
			}
		})
	}
	w.Beat("database")
	wait.Go(func() {
		for ctx.Err() == nil {
			if err := w.database(ctx); err != nil && ctx.Err() == nil {
				w.Log("the database's waits: %v", err)
			}
			w.Beat("database")
			select {
			case <-ctx.Done():
			case <-time.After(every):
			}
		}
	})
	wait.Wait()
	return nil
}

// round looks at one chain and its legs. The error is of the store only, or a fault of this program.
func (w *Worker) round(all context.Context, c *Chain, budget time.Duration) error {
	name := "the legs of no chain"
	if c != nil {
		name = fmt.Sprintf("the round of chain %d", c.ID)
	}
	err := w.safely(func() error { return w.roundOf(all, c, budget) })
	if errors.Is(err, errPanic) {
		return errors.Join(err, w.trouble(context.WithoutCancel(all), name, panicked, err.Error()))
	}
	return err
}

func (w *Worker) roundOf(all context.Context, c *Chain, budget time.Duration) (err error) {
	legs, err := w.Store.Legs(all)
	if err != nil {
		return err
	}
	legs = slices.DeleteFunc(legs, func(l store.Leg) bool { return w.Chains[l.ChainID] != c })
	var left atomic.Int64
	left.Store(int64(len(legs)))
	slow := chain.Each(budget, func(waited time.Duration) {
		w.Log("chain %d: requestsPerSecond is low for the work: this round has waited %s for its turn at the nodes, and %d of its %d legs are not looked at yet", c.ID, waited.Round(time.Second), left.Load(), len(legs))
	})
	ctx, stop := chain.Within(all, budget, func(waited time.Duration) { w.beats.Store(c, w.now()); slow(waited) }) // a round that waits for its turn at the nodes does not hang
	defer stop()
	if c != nil {
		if answers, err := w.follow(ctx, c); err != nil {
			return err
		} else if !answers { // the writer may have gone on, and what is late stays so
			return w.late(context.WithoutCancel(all), c)
		}
		defer func() { // after the legs have been looked at
			if after := context.WithoutCancel(all); all.Err() == nil {
				err = errors.Join(err, w.late(after, c), w.finality(after, c), w.strange(after, c, legs))
			}
		}()
		i := slices.IndexFunc(legs, func(l store.Leg) bool { return l.Key == c.last }) + 1
		legs = slices.Concat(legs[i:], legs[:i])
	}
	for i, l := range legs {
		late, err := w.one(ctx, l)
		if all.Err() != nil {
			return all.Err()
		}
		if late && i > 0 { // the others took its time, so it begins the next round
			w.Log("chain %d: no time for %d of %d legs in this round", l.ChainID, len(legs)-i, len(legs))
			return nil
		}
		if err != nil {
			return err
		}
		if left.Add(-1); c != nil {
			c.last = l.Key
		}
	}
	return nil
}

// one looks at a leg, and sees to it that somebody hears when it stands still. late: the time of the round was over before there was an answer.
func (w *Worker) one(ctx context.Context, l store.Leg) (late bool, err error) {
	// What is written down here must be written also when the round has no time left.
	after := context.WithoutCancel(ctx)
	was, err := w.Store.State(after, l.Key)
	if err != nil {
		return false, err
	}
	// The evidence is there, and it is for the gate to go on. A refusal waits for another version: the same file would get the same answer.
	if was.Refused != "" && was.Refused == w.Build || was.Hold == crashed {
		return false, w.trouble(after, subject(l.Key), was.Hold, was.Detail)
	}
	if was.Hold == Contradicted {
		if open, err := w.contradicted(after, l); err != nil || open {
			return false, err // a person was called, and he decides
		}
	}
	if c := w.Chains[l.ChainID]; c != nil && was.Hold == blockReplaced {
		is, on, err := w.settled(ctx, c, l, was)
		if err != nil {
			w.sayOnce(c, subject(l.Key), err)
			return ctx.Err() != nil, w.trouble(after, subject(l.Key), noAnswer, err.Error())
		}
		if !on { // reconcile judges it
			return false, w.Store.TroubleOver(after, subject(l.Key))
		}
		if err := w.note(after, l, is); err != nil && !errors.Is(err, store.ErrDecided) {
			return false, err
		}
		return false, w.Store.TroubleOver(after, subject(l.Key))
	}
	if store.OfWriter(was.Hold) {
		return false, nil // the evidence is good, and the writer goes on by itself
	}
	if l.Operators < w.Operators { // it was taken under another config; with more operators' word it goes on
		return false, w.trouble(after, subject(l.Key), tooFew, fmt.Sprintf("the Accumulate nodes of %d operators gave it, and the config wants %d", l.Operators, w.Operators))
	}
	if c := w.Chains[l.ChainID]; c != nil && was.Hold == store.Checking {
		// Another entry stands on the account. Before anybody is called, everything about the leg is read from the chain again.
		all := []common.Address{common.HexToAddress(l.Kernel)}
		for _, r := range w.Releases {
			for _, row := range r.On(c.ID) {
				all = append(all, common.HexToAddress(row.LightClient), common.HexToAddress(row.Anchor))
			}
		}
		if err := w.doubt(after, c, l.Key, all...); err != nil {
			return false, err
		}
	}
	var is store.State
	err = w.safely(func() (err error) { is, err = w.Judge(ctx, l); return err })
	if errors.Is(err, store.ErrDecided) { // the gate was faster, with the file that was there before
		w.Log("%s: %v", subject(l.Key), err)
		return false, nil
	}
	c := w.Chains[l.ChainID]
	if err != nil {
		if c == nil {
			w.Log("%s: %v", subject(l.Key), err)
		} else {
			w.sayOnce(c, subject(l.Key), err)
		}
		kind := noAnswer
		if errors.Is(err, errPanic) {
			kind = panicked
		}
		return ctx.Err() != nil, w.trouble(after, subject(l.Key), kind, err.Error())
	}
	if c != nil {
		delete(c.said, subject(l.Key))
	}
	if is.Phase != was.Phase || is.Hold != was.Hold || is.Status != was.Status {
		w.Log("%s: %s %s %s %s %s", subject(l.Key), is.Phase, is.Status, is.Reason, is.Hold, is.Detail)
	}
	// An answer ends what was the matter before. A leg that goes from one hold to the next, or is open after its window
	// now and then, is a trouble of its own, or nobody would ever hear of it.
	switch is.Phase {
	case store.Held:
		kind := is.Hold
		if kind == Contradicted || kind == blockReplaced { // its alarm is there, under its own name
			return false, w.Store.TroubleOver(after, subject(l.Key))
		}
		if kind == reset {
			kind = legReset
			if err := w.trouble(after, fmt.Sprintf("the legs of chain %d", l.ChainID), reset, is.Detail); err != nil {
				return false, err
			}
		}
		if err := w.Store.TroubleOver(after, subject(l.Key), kind, stillHeld, stillOpen); err != nil {
			return false, err
		}
		if was.Phase != store.Held || was.Hold != is.Hold {
			if err := w.trouble(after, subject(l.Key), stillHeld, "now "+is.Hold+": "+is.Detail); err != nil {
				return false, err
			}
		}
		return false, w.trouble(after, subject(l.Key), kind, is.Detail)
	case store.Open:
		in, err := accumulate.Open(l.Record.Transaction)
		if err != nil {
			return false, err
		}
		if uint64(w.now().Unix()) > in.Legs[l.Index].NotAfter {
			return false, errors.Join(w.Store.TroubleOver(after, subject(l.Key), stillOpen, stillHeld),
				w.trouble(after, subject(l.Key), stillOpen, "its window is over, and no final block says so"))
		}
	}
	return false, w.Store.TroubleOver(after, subject(l.Key))
}

// settled says whether a leg that waits for a correction can go on: reconcile has found what holds now, or the chain has the block again that decided it.
func (w *Worker) settled(ctx context.Context, c *Chain, l store.Leg, was store.State) (is store.State, on bool, err error) {
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return is, false, err
	}
	now := store.Stand(was, store.ByLeg(list)[l.Key])
	if !now.Stands {
		return is, false, nil
	}
	if len(now.Blocks) == 0 { // the leg's own outcome: nobody has written down that its block was replaced, or it is there again
		h, err := c.Header(ctx, was.Block)
		if err != nil || h.Hash().Hex() != was.BlockHash {
			return is, false, err
		}
	}
	return goesOn(was), true, nil
}

var numbers = regexp.MustCompile(`0x[0-9a-f]+|-?[0-9][0-9.]*`)

// gist is what stays the same in an error while its cause does: not the newest block, nor how long it took, nor which nodes it names and
// how many (their names stand before a colon). The codes of JSON-RPC (below zero) and HTTP (three digits) count.
func gist(err error) string {
	words := strings.Fields(numbers.ReplaceAllStringFunc(err.Error(), func(n string) string {
		if n[0] == '-' || len(n) == 3 {
			return n
		}
		return "N"
	}))
	words = slices.DeleteFunc(words, func(s string) bool { return strings.HasSuffix(s, ":") })
	slices.Sort(words)
	return strings.Join(slices.Compact(words), " ")
}

// sayOnce puts a trouble into the log when it is a new one, and once an hour while it lasts, not in every round.
func (w *Worker) sayOnce(c *Chain, subject string, err error) {
	if old, now := c.said[subject], gist(err); old.gist != now || w.now().Sub(old.at) >= time.Hour {
		w.Log("%s: %v", subject, err)
		if c.said == nil {
			c.said = map[string]said{}
		}
		c.said[subject] = said{now, w.now()}
	}
}

// follow asks for the newest final block, and reads every light client up to it, so that the hops behind wrapped steps are kept while nodes still
// have them. answers is false when the chain says nothing at all: then its legs need not be asked about one by one.
func (w *Worker) follow(ctx context.Context, c *Chain) (answers bool, err error) {
	after := context.WithoutCancel(ctx)
	name := fmt.Sprintf("chain %d", c.ID)
	final, err := c.Final(ctx)
	if pin := c.CheckPin(ctx); pin != nil {
		err = pin
	}
	if err != nil {
		w.sayOnce(c, name, err)
		kind := noAnswer
		if errors.Is(err, chain.ErrReset) {
			kind = reset
		}
		return errors.Is(err, chain.ErrReset) || errors.Is(err, chain.ErrDisagree), w.trouble(after, name, kind, err.Error())
	}
	delete(c.said, name)
	if err := w.Store.TroubleOver(after, name); err != nil {
		return false, err
	}
	// A final block that does not move looks like a quiet chain, and nothing else here would notice.
	at, still := final.Number.Uint64(), "the final block of "+name
	switch {
	case at == c.final:
		c.Turn() // one of the nodes may stand still
	case c.final != 0:
		if err := w.Store.TroubleOver(after, still); err != nil {
			return false, err
		}
	}
	c.final, c.finalTime = at, final.Time
	if err := w.trouble(after, still, fmt.Sprint(stillFinal, ":", at), "it is the same since long"); err != nil {
		return false, err
	}

	if c.Agreed() { // one walk for all the contracts of the releases; what goes wrong in it comes again below, with a name
		var all []common.Address
		for _, r := range w.Releases {
			for _, row := range r.On(c.ID) {
				all = append(all, common.HexToAddress(row.LightClient), common.HexToAddress(row.Anchor))
			}
		}
		slices.SortFunc(all, common.Address.Cmp)
		_, _ = w.read(ctx, c, final, false, slices.Compact(all)...)
	}
	seen := []string{}
	for _, r := range w.Releases {
		for _, row := range r.On(c.ID) {
			if slices.Contains(seen, row.LightClient) {
				continue
			}
			seen = append(seen, row.LightClient)
			client := fmt.Sprintf("light client %s on %s", row.LightClient, name)
			if _, err := w.lights(ctx, c, row, final, nil); err != nil {
				w.sayOnce(c, client, err)
				err = w.trouble(after, client, noAnswer, err.Error())
				if err != nil {
					return false, err
				}
			} else {
				delete(c.said, client)
				if err := w.Store.TroubleOver(after, client); err != nil {
					return false, err
				}
			}
		}
	}
	return true, w.rows(ctx, c, name)
}

// rows compares the release list's rows for version 5 with the chain, so that an operator hears of a wrong one before a leg needs it. Nothing waits for it.
func (w *Worker) rows(ctx context.Context, c *Chain, name string) error {
	after := context.WithoutCancel(ctx)
	for _, r := range w.Releases {
		for _, d := range r.On(c.ID) {
			if !d.V5() {
				continue
			}
			row := fmt.Sprintf("verifier %s on %s in release %s", d.Adapter, name, r.ID)
			against, err := c.stated(ctx, d)
			switch {
			case err != nil: // nor are the others asked about in this round: the legs want its time
				w.sayOnce(c, row, err)
				return w.trouble(after, row, noAnswer, err.Error())
			case against != "":
				err = w.trouble(after, row, rowContradicted, against)
			default:
				delete(c.said, row)
				err = w.Store.TroubleOver(after, row)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}
