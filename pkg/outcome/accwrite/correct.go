package accwrite

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// again: the outcome that holds now was told by a correction before, and another one stands after it. There is no second correction with the same evidence.
const again = "corrected_twice"

// correcting says whether a correction may be written for a chain now: the owner has allowed it, and the chain is open.
func (w *Writer) correcting(chain uint64) bool { return w.Corrections && w.open[chain] }

// amend is a written leg whose last word on the account is not the outcome that holds now.
type amend struct {
	leg    store.Leg
	own    store.State
	lines  []store.Correction
	now    store.Standing
	number int // of the change that holds
}

// amends are the legs of open chains whose outcome of now this store does not have on the account. It costs nothing while there are no lines.
func (w *Writer) amends(ctx context.Context, lines map[store.Key][]store.Correction, rows []store.WriteBack) (out []amend, err error) {
	if len(lines) == 0 {
		return nil, nil
	}
	legs, err := w.Store.All(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range legs {
		if len(lines[l.Key]) == 0 || !w.open[l.ChainID] || w.Now().Sub(w.checked[l.Key]) < regate {
			continue
		}
		own, err := w.Store.State(ctx, l.Key)
		if err != nil {
			return nil, err
		}
		now := store.Stand(own, lines[l.Key])
		if own.Phase != store.Written || !now.Stands || len(now.Changes) == 0 {
			continue
		}
		var last store.WriteBack // the one that stands last on the account
		open := false
		for _, c := range rows {
			if c.Key == l.Key {
				open = open || c.State == store.Claimed
				if c.State == store.Landed && (last.ID == 0 || c.Position > last.Position) {
					last = c
				}
			}
		}
		if open || last.Evidence == now.Now.Evidence {
			continue
		}
		out = append(out, amend{l, own, lines[l.Key], now, len(now.Changes)})
	}
	return out, nil
}

// word gives the entry of a leg and its corrections, as they stand on the account. ok is false when that is not certain now.
func (w *Writer) word(v view, k store.Key, entryTx string) (first entry.Said, corrections []entry.Correction, at map[string]*found, ok bool) {
	about := worker.Outcome(k)
	i := slices.IndexFunc(v.list, func(x one) bool { return x.tx == entryTx && x.entry != nil && x.entry.said != nil && x.entry.key == k })
	if i < 0 {
		w.once(about, "the nodes do not show the entry that is to be corrected, "+entryTx) // reconcile calls a person
		return first, nil, nil, false
	}
	at = map[string]*found{}
	for j, x := range slices.Concat(v.list, v.tail) {
		f := x.entry
		if f == nil || f.fix == nil || f.key != k || f.whose == foreign || j < i {
			continue
		}
		if j >= len(v.list) || f.whose == unknown {
			w.once(about, "not every node shows the correction "+f.tx+", or nobody shows who wrote it")
			return first, nil, nil, false
		}
		corrections = append(corrections, *f.fix)
		if at[f.fix.Hash] == nil {
			at[f.fix.Hash] = f
		}
	}
	return *v.list[i].entry.said, corrections, at, true
}

// correct claims the corrections that are to be written, and writes those down that stand on the account already. made: there is something to send.
func (w *Writer) correct(ctx context.Context, v view, list []amend) (made bool, err error) {
	var p page
	for n, a := range list {
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		if n >= batch {
			break
		}
		k, about := a.leg.Key, worker.Outcome(a.leg.Key)
		first, corrections, at, ok := w.word(v, k, a.own.EntryTx)
		if !ok {
			continue
		}
		last := entry.Newest(first, corrections)
		target := a.now.Now
		if i := slices.IndexFunc(corrections, func(c entry.Correction) bool { return c.State.Evidence == target.Evidence }); i >= 0 {
			if last.State.Evidence != target.Evidence {
				w.checked[k] = w.Now()
				if err := w.trouble(ctx, about, again, "what the chain says now was told by the correction "+at[corrections[i].Hash].tx+" already, and another one stands after it: there is no second one with the same evidence"); err != nil {
					return made, err
				}
				continue
			}
			f := at[last.Hash] // it was written, and this store did not know it
			if err := w.landFix(ctx, v, store.WriteBack{Key: k, Account: w.Account, Worker: w.Name, Evidence: target.Evidence, Entry: f.bytes, EntryHash: last.Hash}, f, a.lines); err != nil {
				return made, err
			}
			continue
		}
		if i := slices.IndexFunc(v.list, func(x one) bool { return x.tx == a.own.EntryTx }); last.State.Evidence == target.Evidence || last.Hash == first.Hash && first.Same(a.leg.Index, target) {
			// The leg's entry says what holds: it was written after the block was replaced. So it stands where a correction would.
			f := v.list[i].entry
			if err := w.landFix(ctx, v, store.WriteBack{Key: k, Account: w.Account, Worker: w.Name, Evidence: target.Evidence, Entry: f.bytes, EntryHash: first.Hash}, f, a.lines); err != nil {
				return made, err
			}
			continue
		}
		if !w.correcting(k.ChainID) {
			w.checked[k] = w.Now()
			continue
		}
		if !w.given(ctx, a.leg) {
			if err := w.trouble(ctx, subject(k), "too_few_operators", "no correction for a leg that the nodes of two operators have not given"); err != nil {
				return made, err
			}
			continue
		}
		w.checked[k] = w.Now()
		if p.version == 0 {
			if p, err = w.rules(ctx); err != nil {
				return made, w.cannot(ctx, err)
			}
			if err := w.supply(ctx, p); err != nil {
				return made, err
			}
		}
		verified, err := w.Recheck(ctx, a.leg, target)
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		if err != nil {
			w.once(about, "no correction yet: "+err.Error())
			continue
		}
		e, err := entry.Correct(verified, last, store.Replacement(a.own, a.lines, last.State.Evidence))
		if err != nil {
			w.once(about, err.Error())
			if err := w.trouble(ctx, about, "no_entry", err.Error()); err != nil {
				return made, err
			}
			continue
		}
		c, enough, err := w.envelope(v, k, e, p)
		if err != nil {
			return made, err
		}
		if !enough {
			if err := w.trouble(ctx, about, store.NoCredits, "the key page "+w.Page+" cannot pay for a correction"); err != nil {
				return made, err
			}
			continue
		}
		c.Evidence = target.Evidence
		if err := w.Store.ClaimFix(ctx, c); errors.Is(err, store.ErrClaimed) || errors.Is(err, store.ErrAbsent) {
			continue // the other worker was faster
		} else if err != nil {
			return made, err
		}
		p.credits -= cost(len(c.Entry))
		delete(w.checked, k)
		made = true
	}
	return made, nil
}

// settleFixes brings the open claims of corrections on, by the rules of settle. With the switch off nothing is sent any more, and what was sent before is still
// written down.
func (w *Writer) settleFixes(ctx context.Context, v view, rows []store.WriteBack, lines map[store.Key][]store.Correction) error {
	for _, c := range rows {
		if c.State != store.Claimed || c.Account != w.Account {
			continue
		}
		about := worker.Outcome(c.Key)
		if i := slices.IndexFunc(v.list, func(x one) bool { return x.tx == c.EnvelopeTx }); i >= 0 && v.list[i].entry != nil {
			if err := w.landFix(ctx, v, c, v.list[i].entry, lines[c.Key]); err != nil {
				return err
			}
			continue
		}
		switch end := c.Expire + uint64(margin/time.Second); {
		case v.at > end && len(v.tail) == 0:
			if err := w.Store.GiveUpFix(ctx, c.ID, v.at); err != nil && !errors.Is(err, store.ErrAbsent) {
				return err
			}
			w.Log("%s: the claim %d of its correction has ended without an entry", about, c.ID)
		case v.at > end:
			if err := w.trouble(ctx, about, store.SubmitUnknown, "some nodes show more entries than others, so nobody can say that its correction was not executed"); err != nil {
				return err
			}
		case v.at <= c.Expire && w.correcting(c.ChainID) && !slices.ContainsFunc(v.tail, func(x one) bool { return x.tx == c.EnvelopeTx }):
			if err := w.submit(ctx, about, c.Envelope); err != nil {
				return err
			}
		}
	}
	return nil
}

// landFix writes down where a correction stands, and tells the gateway.
func (w *Writer) landFix(ctx context.Context, v view, c store.WriteBack, f *found, lines []store.Correction) error {
	hash, err := hex.DecodeString(f.tx[2:])
	if err != nil {
		return err
	}
	r, _, err := v.node.Receipt(ctx, w.Account, [32]byte(hash))
	if err != nil {
		w.once(worker.Outcome(c.Key), "its correction is there, and the receipt is not: "+err.Error())
		return ctx.Err()
	}
	if c.Receipt, err = json.Marshal(r); err != nil {
		return err
	}
	c.Tx, c.Position = f.tx, f.position
	return w.with(ctx, c.Key, func(leg store.Leg, own store.State) error {
		var news [][]byte
		was := own
		for i, x := range store.Stand(own, lines).Changes {
			if x.State.Evidence == c.Evidence {
				if news, err = worker.Correction(leg, was, x, i+1, f.tx); err != nil {
					return err
				}
			}
			was = x.State
		}
		if err := w.Store.LandFix(ctx, c, news...); errors.Is(err, store.ErrClaimed) {
			return nil // the other worker was faster
		} else if err != nil {
			return err
		}
		w.Log("%s: the outcome that holds now is entry %d of %s in %s", subject(c.Key), c.Position, w.Account, c.Tx)
		return nil
	})
}

// comparedFixes holds the corrections that this store knows against the account: see reconcile.
func (w *Writer) comparedFixes(ctx context.Context, v view, rows []store.WriteBack) error {
	for _, c := range rows {
		if c.State != store.Landed {
			continue
		}
		about, err := fmt.Sprintf("the correction %s of %s", c.Tx, subject(c.Key)), error(nil)
		if c.Account != w.Account || uint64(len(v.list)) > c.Position && v.list[c.Position].tx == c.Tx {
			err = w.Store.TroubleOver(ctx, about)
		} else {
			err = w.trouble(ctx, about, entryGone, fmt.Sprintf("the store has it as entry %d, %s, and the nodes do not", c.Position, c.Tx))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
