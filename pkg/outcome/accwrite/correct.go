package accwrite

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// most is how many corrections of one leg count on the account. A chain that changes back and forth is for a person, and usedUp calls him: another outcome holds than
// the account says, and no correction is written any more.
const (
	most   = 5
	usedUp = "corrections_used_up"
)

// correcting says whether a correction may be written for a chain now: the owner has allowed it, and the chain is open.
func (w *Writer) correcting(chain uint64) bool { return w.Corrections && w.open[chain] }

// amend is a written leg whose last word on the account is not the outcome that holds now.
type amend struct {
	leg   store.Leg
	own   store.State
	lines []store.Correction
	now   store.State
	rows  []store.WriteBack // what this store knows of its corrections
}

// amends are the legs of open chains whose outcome of now is not the last one on the account, by the store alone. It costs nothing while there are no lines. every: all that
// have lines are given, for another worker may have written what this store does not know.
func (w *Writer) amends(ctx context.Context, lines map[store.Key][]store.Correction, rows []store.WriteBack, every bool) (out []amend, err error) {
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
		mine := slices.DeleteFunc(slices.Clone(rows), func(c store.WriteBack) bool { return c.Key != l.Key || c.State == store.NotSent })
		if slices.ContainsFunc(mine, func(c store.WriteBack) bool { return c.State == store.Claimed }) {
			continue
		}
		last := store.ChainEnd(own.EntryHash, mine)
		if i := slices.IndexFunc(mine, func(c store.WriteBack) bool { return c.EntryHash == own.EntryHash }); last == nil && i >= 0 {
			last = &mine[i]
		}
		if !every && last != nil && last.Evidence == now.Now.Evidence {
			continue
		}
		out = append(out, amend{l, own, lines[l.Key], now.Now, mine})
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
	at = map[string]*found{v.list[i].entry.said.Hash: v.list[i].entry}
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
	n := 0
	for _, a := range list {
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
		chain, target := entry.Chain(first, corrections), a.now
		last, unknown := first, false
		for _, x := range chain { // what another worker has written belongs to the chain, whatever this store thinks of it
			last = x.Said
			if !slices.ContainsFunc(a.rows, func(c store.WriteBack) bool { return c.EntryHash == x.Hash }) {
				unknown = true
				if err := w.landFix(ctx, v, w.row(x.Said, x.Corrects), at[x.Hash], nil); err != nil {
					return made, err
				}
			}
		}
		if last.State.Evidence == target.Evidence || len(chain) == 0 && first.Same(a.leg.Index, target) {
			// The account says what holds, by a correction, or by the first entry where that was written after the block was replaced.
			if len(chain) == 0 && !slices.ContainsFunc(a.rows, func(c store.WriteBack) bool { return c.EntryHash == first.Hash }) {
				x := first
				x.State.Evidence = target.Evidence
				if err := w.landFix(ctx, v, w.row(x, ""), at[first.Hash], nil); err != nil {
					return made, err
				}
			}
			if err := w.toldOf(ctx, k, target.Evidence, at[last.Hash].tx, a.lines); err != nil {
				return made, err
			}
			if err := w.Store.TroubleOver(ctx, about, worker.Corrected); err != nil { // that one only a person ends
				return made, err
			}
			continue
		}
		if unknown {
			continue // the next pass goes on from there
		}
		if len(chain) >= most {
			w.checked[k] = w.Now()
			if err := w.trouble(ctx, about, usedUp, fmt.Sprintf("%d corrections of it stand on the account, the last one is %s, and what the chain says now is another outcome again, with the evidence %s. No more is written", len(chain), at[last.Hash].tx, target.Evidence)); err != nil {
				return made, err
			}
			continue
		}
		if !w.correcting(k.ChainID) {
			w.checked[k] = w.Now()
			continue
		}
		if ok, err := w.given(ctx, a.leg); err != nil {
			w.unread(a.leg, err)
			continue
		} else if !ok {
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
		c.Evidence, c.Corrects = target.Evidence, last.Hash
		if err := w.Store.ClaimFix(ctx, c); errors.Is(err, store.ErrClaimed) || errors.Is(err, store.ErrAbsent) {
			continue // the other worker was faster
		} else if err != nil {
			return made, err
		}
		p.credits -= cost(len(c.Entry))
		delete(w.checked, k)
		n, made = n+1, true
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
			own, err := w.Store.State(ctx, c.Key)
			if err != nil {
				return err
			}
			first, corrections, _, ok := w.word(v, c.Key, own.EntryTx)
			if !ok {
				continue
			}
			var told []store.Correction // only of the end of the chain: another worker may have corrected the same entry before
			if entry.Newest(first, corrections).Hash == c.EntryHash {
				told = lines[c.Key]
			}
			if err := w.landFix(ctx, v, c, v.list[i].entry, told); err != nil {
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
		case v.at <= c.Expire && w.correcting(c.ChainID) && !overtaken(v, c) && !slices.ContainsFunc(v.tail, func(x one) bool { return x.tx == c.EnvelopeTx }):
			if holds, err := w.holds(ctx, c.Key, c.Evidence, lines[c.Key]); err != nil {
				return err
			} else if !holds { // another outcome holds since it was claimed
				continue
			}
			if err := w.submit(ctx, about, c.Envelope); err != nil {
				return err
			}
		}
	}
	return nil
}

// overtaken: another worker has corrected the same entry. A second correction of it would say nothing, so it is not sent any more.
func overtaken(v view, c store.WriteBack) bool {
	return slices.ContainsFunc(v.list, func(x one) bool {
		return x.entry != nil && x.entry.fix != nil && x.entry.whose != foreign && x.entry.key == c.Key && x.entry.fix.Corrects == c.Corrects
	})
}

// row is an entry that stood on the account before this store knew of it.
func (w *Writer) row(x entry.Said, corrects string) store.WriteBack {
	return store.WriteBack{Key: x.Key, Account: w.Account, Worker: w.Name, Evidence: x.State.Evidence, Corrects: corrects, Entry: x.Bytes, EntryHash: x.Hash}
}

// news is what the gateway is to hear when the entry in tx says the outcome with this evidence. An outcome may come back: the last time counts. said is what was told before.
func news(leg store.Leg, own store.State, lines []store.Correction, evidence, tx string, said []store.Push) (out [][]byte, err error) {
	was, shift := own, status.Shift(said)
	for i, x := range store.Stand(own, lines).Changes {
		if x.State.Evidence == evidence {
			if out, err = worker.Correction(leg, was, x, i+1+shift, tx); err != nil {
				return nil, err
			}
		}
		was = x.State
	}
	return out, nil
}

// toldOf tells the gateway which entry says what holds, unless it was told.
func (w *Writer) toldOf(ctx context.Context, k store.Key, evidence, tx string, lines []store.Correction) error {
	return w.with(ctx, k, func(leg store.Leg, own store.State) error {
		said, err := w.Store.Pushes(ctx, k)
		if err != nil {
			return err
		}
		out, err := news(leg, own, lines, evidence, tx, said)
		if err != nil {
			return err
		}
		out = slices.DeleteFunc(out, func(b []byte) bool {
			return slices.ContainsFunc(said, func(p store.Push) bool { return bytes.Equal(p.Body, b) })
		})
		if len(out) == 0 {
			return nil
		}
		return w.Store.SetState(ctx, k, own, out...)
	})
}

// landFix writes down where a correction stands. With lines it tells the gateway.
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
		said, err := w.Store.Pushes(ctx, c.Key)
		if err != nil {
			return err
		}
		out, err := news(leg, own, lines, c.Evidence, f.tx, said)
		if err != nil {
			return err
		}
		if err := w.Store.LandFix(ctx, c, out...); errors.Is(err, store.ErrClaimed) {
			return nil // the other worker was faster
		} else if err != nil {
			return err
		}
		w.Log("%s: corrected by entry %d of %s in %s", subject(c.Key), c.Position, w.Account, c.Tx)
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
