// Package accwrite brings the permanent entries of legs to Accumulate, each once (C07 DESIGN.md 4). It takes what the gate has let through and nothing
// else. It may be stopped between any two steps: what is on the account and in the store says how it goes on.
package accwrite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	lasts     = 10 * time.Minute // a claim
	margin    = time.Minute      // after it, before it is given up
	batch     = 20               // claims in one pass
	reconcile = 10 * time.Minute
	settled   = 10 * time.Minute // a trouble with the nodes that lasts so long holds the legs, by name
	regate    = 10 * time.Minute // before the gate is asked again about a leg of which nothing came
	week      = 7 * 24 * time.Hour
	perWeek   = 70  // entries, when fewer were written
	usual     = 100 // hundredths of a credit for an entry
)

// Names of troubles that are no holds.
const (
	lowCredits   = "low_credits"
	foreignEntry = "foreign_entry"
	entryGone    = "entry_gone"
	entryAlone   = "entry_without_leg"
	unreadable   = "unreadable_entry"
	entryDiffers = "entry_differs"
	accountRules = "account_rules"
	noAnswer     = "accumulate_no_answer"
)

var patience = map[string]time.Duration{store.SubmitUnknown: time.Hour, store.Unsure: time.Hour, store.NoCredits: 0, store.Contradictory: 0, entryAlone: 3 * time.Hour, noAnswer: time.Hour}

// Writer writes the entries of one account. Only one may run for an account; two that share a store do no harm.
type Writer struct {
	Config
	Nodes    []accumulate.Node
	Store    store.Store
	Gate     func(context.Context, store.Leg) (*worker.Verified, error)
	Recheck  func(context.Context, store.Leg, store.State) (*worker.Verified, error) // for an outcome that holds in the place of the leg's own: worker.Recheck
	Name     string                                                                  // of this worker, for people
	Log      func(format string, args ...any)
	Now      func() time.Time
	Read     func(ctx context.Context, n accumulate.Node, txHash [32]byte) (accumulate.Record, error) // a transaction from one node; nil: accumulate.Read
	Beat     func()                                                                                   // after each pass, for the watch; nil: nobody listens
	key      ed25519.PrivateKey
	own      [32]byte
	known    map[string]bool // keys of the book
	pinned   map[[32]byte]bool
	mirrors  []mirror
	open     map[uint64]bool
	blind    time.Time            // since when the nodes do not show one account
	split    map[string]time.Time // since when an entry stands on some nodes only
	asked    map[store.Key]time.Time
	checked  map[store.Key]time.Time // the same for a correction
	compared time.Time               // the last reconcile
	stamp    uint64                  // of the last signature
	said     map[string]string
	turn     int
	mute     []store.Key // the legs of this pass that the nodes did not give, for they did not answer
	muteWhy  error
}

// New makes the start-up checks of DESIGN 4. Any error ends the start.
func New(ctx context.Context, w Writer) (*Writer, error) {
	if err := w.check(); err != nil {
		return nil, err
	}
	operators := map[string]bool{}
	for _, n := range w.Nodes {
		operators[n.Operator] = true
	}
	if len(w.Nodes) == 0 {
		return nil, errors.New("the writer needs Accumulate nodes")
	}
	if len(operators) < 2 && w.OneOperatorNetwork == "" {
		return nil, errors.New("the writer needs the Accumulate nodes of two operators, whatever accumulateOperators says")
	}
	var err error
	if w.key, err = loadKey(w.KeyFile); err != nil {
		return nil, err
	}
	w.own, w.known, w.pinned, w.open = hashOf(w.key), map[string]bool{}, map[[32]byte]bool{}, map[uint64]bool{}
	for _, h := range append(slices.Concat(w.FormerKeys, w.OtherKeys), hex.EncodeToString(w.own[:])) {
		w.known[h] = true
	}
	for _, h := range w.Pinned {
		b, _ := hex.DecodeString(h)
		w.pinned[[32]byte(b)] = true
	}
	for _, id := range w.Chains {
		w.open[id] = true
	}
	w.mirrors, w.split, w.asked, w.said = make([]mirror, len(w.Nodes)), map[string]time.Time{}, map[store.Key]time.Time{}, map[string]string{}
	w.checked = map[store.Key]time.Time{}
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.Read == nil {
		w.Read = func(ctx context.Context, n accumulate.Node, txHash [32]byte) (accumulate.Record, error) {
			r, _, err := accumulate.Read(ctx, []accumulate.Node{n}, txHash)
			return r, err
		}
	}
	p, err := w.rules(ctx)
	if err != nil {
		return nil, fmt.Errorf("the writer: %w", err)
	}
	if w.OneOperatorNetwork != "" {
		w.Log("NOTE: the writer takes %d node(s) of one operator for two operators, for this is the test network %q", w.need(), w.OneOperatorNetwork)
	}
	w.Log("the writer: key %x on %s, %d.%02d credits, open chains %v", w.own[:4], w.Page, p.credits/100, p.credits%100, w.Chains)
	return &w, nil
}

// Run goes on until ctx ends.
func (w *Writer) Run(ctx context.Context, every time.Duration) {
	for ctx.Err() == nil {
		if err := w.Pass(ctx); err != nil && ctx.Err() == nil {
			w.Log("the writer: %v", err)
		}
		if w.Beat != nil {
			w.Beat()
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// Pass brings every leg as far as it can go now. The error is of the store, or a fault of the program.
func (w *Writer) Pass(ctx context.Context) (err error) {
	defer func() {
		if x := recover(); x != nil {
			err = errors.Join(fmt.Errorf("a fault of this program: %v", x), w.trouble(context.WithoutCancel(ctx), "the writer", "panicked", fmt.Sprint(x)))
		}
	}()
	// First the legs, then the claims: a claim made in between is seen, and its leg is left alone.
	legs, err := w.Store.Unwritten(ctx)
	if err != nil {
		return err
	}
	claims, err := w.Store.WriteBacks(ctx, store.Claimed)
	if err != nil {
		return err
	}
	rulings, err := w.Store.Rulings(ctx)
	if err != nil {
		return err
	}
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	fixes, err := w.Store.Fixes(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)
	due, err := w.due(ctx, legs, claims, rulings, lines)
	if err != nil {
		return err
	}
	fixing := slices.ContainsFunc(fixes, func(c store.WriteBack) bool { return c.State == store.Claimed })
	whole := w.compared.IsZero() || w.Now().Sub(w.compared) >= reconcile
	amends, err := w.amends(ctx, lines, fixes, whole)
	if err != nil {
		return err
	}
	if whole {
		w.forget()
	}
	if len(due) == 0 && len(claims) == 0 && len(amends) == 0 && !fixing && !whole {
		return nil
	}
	v, err := w.see(ctx, due, claims)
	if err != nil || v == nil {
		return err
	}
	if err := w.strangers(ctx, *v, rulings); err != nil {
		return err
	}
	if err := w.settle(ctx, *v, claims, rulings, lines); err != nil {
		return err
	}
	if err := w.settleFixes(ctx, *v, fixes, lines); err != nil {
		return err
	}
	w.mute, w.muteWhy = nil, nil
	made, err := w.claim(ctx, *v, due, rulings)
	if err != nil {
		return err
	}
	corrected, err := w.correct(ctx, *v, amends)
	if err != nil {
		return err
	}
	if err := w.heard(ctx); err != nil {
		return err
	}
	if whole {
		if err := errors.Join(w.reconcile(ctx, *v), w.comparedFixes(ctx, *v, fixes)); err != nil {
			return err
		}
		w.compared = w.Now()
	}
	if !made && !corrected {
		return nil
	}
	// What was claimed now is sent only after the account was read to its end once more.
	if claims, err = w.Store.WriteBacks(ctx, store.Claimed); err != nil {
		return err
	}
	if fixes, err = w.Store.Fixes(ctx); err != nil {
		return err
	}
	if list, err = w.Store.Corrections(ctx); err != nil {
		return err
	}
	lines = store.ByLeg(list)
	if v, err = w.see(ctx, nil, claims); err != nil || v == nil {
		return err
	}
	return errors.Join(w.settle(ctx, *v, claims, rulings, lines), w.settleFixes(ctx, *v, fixes, lines))
}

// task is a leg that the writer is to look at.
type task struct {
	leg   store.Leg
	state store.State
	now   *store.State // the outcome that holds in the place of the leg's own, which nobody has written yet: then the first entry says that one
}

// due are the legs that can go on: with evidence, without an open claim, and not waiting for a person or for the hour of the gate.
func (w *Writer) due(ctx context.Context, legs []store.Leg, claims []store.WriteBack, rulings []store.Ruling, lines map[store.Key][]store.Correction) (out []task, err error) {
	for _, l := range legs {
		if slices.ContainsFunc(claims, func(c store.WriteBack) bool { return c.Key == l.Key }) {
			continue
		}
		s, err := w.Store.State(ctx, l.Key)
		if err != nil {
			return nil, err
		}
		now, is := w.Now(), store.Stand(s, lines[l.Key])
		switch {
		case s.Phase == store.Built || s.Phase == store.Verified || s.Phase == store.Writing:
		case s.Phase != store.Held || s.Evidence == "":
			continue
		case s.Hold == store.Contradictory:
			if strings.HasSuffix(s.Detail, ruledWrong) && !slices.ContainsFunc(rulings, func(r store.Ruling) bool { return r.Key == l.Key && r.Ruling == store.SameOutcome }) {
				continue // it stays so
			}
			if !slices.ContainsFunc(rulings, func(r store.Ruling) bool { return r.Key == l.Key }) {
				if err := w.trouble(ctx, subject(l.Key), s.Hold, s.Detail); err != nil { // once a day, until somebody rules
					return nil, err
				}
				continue
			}
		case !store.OfWriter(s.Hold) && is.Now.Evidence == s.Evidence: // it is the gate's, or the worker's. What they hold is not what is written when another outcome holds
			continue
		}
		if now.Sub(w.asked[l.Key]) < regate { // the gate was asked, and nothing came of it
			continue
		}
		t := task{leg: l, state: s}
		if len(lines[l.Key]) > 0 {
			if !is.Stands { // no entry for what is known to be wrong: the chain has replaced a block, and nobody knows yet what holds
				continue
			}
			if is.Now.File != s.File {
				t.now = &is.Now
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// see reads the account. nil: it cannot be known now. When that lasts, the legs that wait for it say so.
func (w *Writer) see(ctx context.Context, due []task, claims []store.WriteBack) (*view, error) {
	v, err := w.scan(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	about := "the account " + w.Account
	if err == nil {
		w.blind = time.Time{}
		return &v, w.Store.TroubleOver(ctx, about, accountRules)
	}
	w.once(about, err.Error())
	if w.blind.IsZero() {
		w.blind = w.Now()
	}
	if err := w.trouble(ctx, about, noAnswer, err.Error()); err != nil || w.Now().Sub(w.blind) < settled {
		return nil, err
	}
	for _, t := range due {
		if w.open[t.leg.ChainID] && t.state.Hold == "" {
			if err := w.hold(ctx, t.leg, t.state, store.Unsure, err.Error()); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range claims {
		if unix(w.Now()) <= c.Expire {
			continue
		}
		if err := w.holdClaim(ctx, c, err.Error()); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// standing is what stands on the account about a leg.
type standing struct {
	same   *found // the first entry with our bytes, or one that an operator has called the same outcome
	other  *found // the first one of our book that says something else, and is not ruled on
	wrong  *found // one that an operator has called wrong
	unsure *found // one whose writer the nodes do not show
}

func (w *Writer) standing(list []one, k store.Key, mine []byte, sent string, rulings []store.Ruling) (s standing) {
	set := func(p **found, f *found) {
		if *p == nil {
			*p = f
		}
	}
	for _, f := range named(list, k) {
		switch ruling := ruled(rulings, k, f.tx); {
		case f.tx == sent: // its hash holds who signed it, and that was this worker
			set(&s.same, f)
		case f.whose == foreign: // it does not count, and strangers calls a person
		case f.whose == unknown:
			set(&s.unsure, f)
		case mine != nil && bytes.Equal(f.bytes, mine) || ruling == store.SameOutcome && f.said != nil:
			set(&s.same, f)
		case ruling == store.EntryWrong:
			set(&s.wrong, f)
		default:
			set(&s.other, f)
		}
	}
	return s
}

func ruled(rulings []store.Ruling, k store.Key, tx string) string {
	for _, r := range rulings {
		if r.Key == k && r.EntryTx == tx {
			return r.Ruling
		}
	}
	return ""
}

// holds says whether the outcome with this evidence is what holds of a leg now, as far as anybody has seen.
func (w *Writer) holds(ctx context.Context, k store.Key, evidence string, lines []store.Correction) (bool, error) {
	if len(lines) == 0 {
		return true, nil
	}
	own, err := w.Store.State(ctx, k)
	if err != nil {
		return false, err
	}
	now := store.Stand(own, lines)
	return now.Stands && now.Now.Evidence == evidence, nil
}

// settle brings the open claims on: to `written` when the entry is there, to `not_sent` when it never can be, and else the stored bytes are sent again, as long as
// what they say holds. A claim of which it is known that it does not is left to its end, and written down when it was sent before.
func (w *Writer) settle(ctx context.Context, v view, claims []store.WriteBack, rulings []store.Ruling, lines map[store.Key][]store.Correction) error {
	wrongs := slices.DeleteFunc(slices.Clone(rulings), func(r store.Ruling) bool { return r.Ruling != store.EntryWrong })
	for _, c := range claims {
		if c.Account != w.Account {
			w.once(subject(c.Key), "it is claimed for the account "+c.Account)
			continue
		}
		// Here only our own bytes count as the entry. What an operator has said of another one is for claim, when this one has ended.
		if s := w.standing(v.list, c.Key, c.Entry, c.EnvelopeTx, wrongs); s.same != nil {
			if err := w.land(ctx, v, c, s); err != nil {
				return err
			}
			continue
		}
		switch end := c.Expire + uint64(margin/time.Second); {
		case v.at > end && len(v.tail) == 0:
			err := w.with(ctx, c.Key, func(leg store.Leg, s store.State) error {
				s = waits(s, store.SubmitUnknown, fmt.Sprintf("the transaction %s was not executed before its end, and never will be", c.EnvelopeTx))
				news, err := worker.News(ctx, w.Store, leg, s)
				if err != nil {
					return err
				}
				return w.Store.GiveUp(ctx, c.ID, v.at, s, news...)
			})
			if errors.Is(err, store.ErrAbsent) { // the other worker was faster
				err = nil
			}
			if err != nil {
				return err
			}
			w.Log("%s: claim %d has ended without an entry", subject(c.Key), c.ID)
		case v.at > end:
			if err := w.holdClaim(ctx, c, "some nodes show more entries than others, so nobody can say that it was not executed"); err != nil {
				return err
			}
		case v.at <= c.Expire && len(named(v.tail, c.Key)) == 0:
			said, err := entry.Read(c.Entry)
			if err != nil {
				return fmt.Errorf("the claim %d of %s: %w", c.ID, subject(c.Key), err)
			}
			if holds, err := w.holds(ctx, c.Key, said.State.Evidence, lines[c.Key]); err != nil {
				return err
			} else if !holds {
				continue
			}
			if err := w.submit(ctx, subject(c.Key), c.Envelope); err != nil {
				return err
			}
		}
	}
	return nil
}

// submit gives the stored bytes to the first node that takes them. An error is the end of ctx.
func (w *Writer) submit(ctx context.Context, about string, envelope []byte) error {
	var errs []error
	w.turn++ // a node that takes it and does nothing is not asked first again
	for i := range w.Nodes {
		n := w.Nodes[(w.turn+i)%len(w.Nodes)]
		err := n.Submit(ctx, envelope)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
	}
	w.once(about, errors.Join(errs...).Error())
	return nil
}

// land writes down where an entry stands. A different one beside it is a contradiction all the same.
func (w *Writer) land(ctx context.Context, v view, c store.WriteBack, st standing) error {
	hash, err := hex.DecodeString(st.same.tx[2:])
	if err != nil {
		return err
	}
	r, _, err := v.node.Receipt(ctx, w.Account, [32]byte(hash))
	if err != nil {
		w.once(subject(c.Key), "the entry is there, and its receipt is not: "+err.Error())
		return ctx.Err()
	}
	if c.Receipt, err = json.Marshal(r); err != nil {
		return err
	}
	c.Tx, c.Position = st.same.tx, st.same.position
	if c.Envelope == nil {
		c.Entry, c.EntryHash = st.same.bytes, entry.Hash(st.same.bytes)
	}
	err = w.with(ctx, c.Key, func(leg store.Leg, s store.State) error {
		if st.other != nil {
			s = waits(s, store.Contradictory, contradiction(st.other))
		} else {
			s.Phase, s.Hold, s.Detail, s.Retry, s.Refused = store.Written, "", "", 0, ""
			s.EntryHash, s.EntryTx, s.EntryPosition = entry.Hash(st.same.bytes), st.same.tx, st.same.position
		}
		news, err := worker.News(ctx, w.Store, leg, s)
		if err != nil {
			return err
		}
		if err := w.Store.Land(ctx, c, s, news...); errors.Is(err, store.ErrClaimed) {
			return w.landed(ctx, leg, s)
		} else if err != nil {
			return err
		}
		if st.other != nil {
			return w.trouble(ctx, subject(c.Key), s.Hold, s.Detail)
		}
		w.Log("%s: written, entry %d of %s in %s", subject(c.Key), c.Position, w.Account, c.Tx)
		return w.Store.TroubleOver(ctx, subject(c.Key))
	})
	if errors.Is(err, store.ErrDecided) { // the other worker was faster
		return nil
	}
	return err
}

// landed: the entry has its row already. Either the other worker was faster, or the leg was held beside it and is not any more.
func (w *Writer) landed(ctx context.Context, leg store.Leg, s store.State) error {
	rows, err := w.Store.WriteBacks(ctx, store.Landed)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rows, func(c store.WriteBack) bool { return c.Key == leg.Key })
	if i < 0 {
		return nil // a claim is open again: the next pass sees it
	}
	if s.Phase == store.Written {
		s.EntryHash, s.EntryTx, s.EntryPosition = rows[i].EntryHash, rows[i].Tx, rows[i].Position
	}
	news, err := worker.News(ctx, w.Store, leg, s)
	if err != nil {
		return err
	}
	return errors.Join(w.Store.SetState(ctx, leg.Key, s, news...), w.Store.TroubleOver(ctx, subject(leg.Key)))
}

const ruledWrong = "; an operator has ruled that it is wrong"

func contradiction(f *found) string {
	return fmt.Sprintf("entry %d of the account, %s, was written by our own book and says something else", f.position, f.tx)
}

// waits is a hold of the writer. The gate may be asked again at any time, since nothing is wrong with the evidence.
func waits(s store.State, hold, detail string) store.State {
	s.Phase, s.Hold, s.Detail, s.Retry, s.Refused = store.Held, hold, detail, 1, ""
	s.EntryHash, s.EntryTx, s.EntryPosition = "", "", 0
	return s
}

func (w *Writer) with(ctx context.Context, k store.Key, do func(store.Leg, store.State) error) error {
	all, err := w.Store.All(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(l store.Leg) bool { return l.Key == k })
	if i < 0 {
		return store.ErrAbsent
	}
	s, err := w.Store.State(ctx, k)
	if err != nil {
		return err
	}
	return do(all[i], s)
}

func (w *Writer) hold(ctx context.Context, leg store.Leg, was store.State, hold, detail string) error {
	if was.Hold != hold || was.Detail != detail {
		s := waits(was, hold, detail)
		news, err := worker.News(ctx, w.Store, leg, s)
		if err != nil {
			return err
		}
		if err := w.Store.SetState(ctx, leg.Key, s, news...); errors.Is(err, store.ErrDecided) {
			return nil // the other worker was faster
		} else if err != nil {
			return err
		}
		w.Log("%s: held %s: %s", subject(leg.Key), hold, detail)
	}
	return w.trouble(ctx, subject(leg.Key), hold, detail)
}

func (w *Writer) holdClaim(ctx context.Context, c store.WriteBack, detail string) error {
	return w.with(ctx, c.Key, func(leg store.Leg, s store.State) error { return w.hold(ctx, leg, s, store.SubmitUnknown, detail) })
}

// claim takes the legs through the gate and claims those whose entry is not on the account. made: there is something to send.
func (w *Writer) claim(ctx context.Context, v view, due []task, rulings []store.Ruling) (made bool, err error) {
	var p page
	known, count := false, 0
	for _, t := range due {
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		k, open := t.leg.Key, w.open[t.leg.ChainID]
		none := !slices.ContainsFunc(named(v.list, k), func(f *found) bool { return f.whose != foreign })
		if !open && none { // the gate of the worker says `verified` without us
			continue
		}
		if ok, err := w.given(ctx, t.leg); err != nil {
			w.unread(t.leg, err)
			continue
		} else if !ok {
			if err := w.trouble(ctx, subject(k), "too_few_operators", "no entry for a leg that the nodes of two operators have not given"); err != nil {
				return made, err
			}
			continue
		}
		if t.state.Phase == store.Writing { // its claim has ended in the meantime, or its row is lost
			if err := w.hold(ctx, t.leg, t.state, store.SubmitUnknown, "no claim of this leg is open"); err != nil {
				return made, err
			}
			continue
		}
		if len(named(v.tail, k)) > 0 { // some node shows an entry of it: until all do, or none, nothing is claimed
			if since, ok := w.split[k.TxHash]; !ok {
				w.split[k.TxHash] = w.Now()
			} else if w.Now().Sub(since) >= settled {
				if err := w.hold(ctx, t.leg, t.state, store.Unsure, "an entry of this leg stands on some nodes only"); err != nil {
					return made, err
				}
			}
			continue
		}
		delete(w.split, k.TxHash)
		if open && none {
			if count >= batch {
				continue
			}
			if !known {
				if p, err = w.rules(ctx); err != nil {
					return made, w.cannot(ctx, err)
				}
				if err := w.Store.TroubleOver(ctx, "the account "+w.Account); err != nil {
					return made, err
				}
				if err := w.supply(ctx, p); err != nil {
					return made, err
				}
				known = true
			}
			if p.credits < cost(2*1024) { // before the verifier is asked for nothing; the real cost is known below
				if err := w.hold(ctx, t.leg, t.state, store.NoCredits, "the key page "+w.Page+" cannot pay for an entry"); err != nil {
					return made, err
				}
				continue
			}
		}
		w.asked[k] = w.Now()
		// When the leg's own outcome stands on the account already, it is that entry which is taken, and the outcome of now is told by a correction.
		if t.now != nil && !none && !slices.ContainsFunc(named(v.list, k), func(f *found) bool { return f.said != nil && f.said.State.Evidence == t.now.Evidence }) {
			t.now = nil
		}
		var ok *worker.Verified
		if t.now != nil {
			ok, err = w.Recheck(ctx, t.leg, *t.now)
		} else {
			ok, err = w.Gate(ctx, t.leg)
		}
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		if err != nil {
			w.once(subject(k), err.Error())
			continue
		}
		e, err := entry.Of(ok)
		if err != nil {
			w.once(subject(k), err.Error())
			if err := w.trouble(ctx, subject(k), "no_entry", err.Error()); err != nil {
				return made, err
			}
			continue
		}
		_, s, _, err := ok.Open()
		if err != nil {
			return made, err
		}
		if t.now != nil { // the leg's own row stays what it is
			s = t.state
			s.Hold, s.Detail, s.Refused, s.Retry = "", "", "", 0
		}
		switch st := w.standing(v.list, k, e.Bytes(), "", rulings); {
		case st.unsure != nil:
			err = w.hold(ctx, t.leg, s, store.Unsure, "the nodes do not show who wrote entry "+st.unsure.tx)
		case st.other != nil:
			err = w.contradicted(ctx, t.leg, s, st.other)
		case st.same != nil:
			err = w.land(ctx, v, store.WriteBack{Key: k, Account: w.Account, Worker: w.Name}, st)
		case st.wrong != nil: // no second entry, and no alarm any more: a person knows it
			if err = w.hold(ctx, t.leg, s, store.Contradictory, contradiction(st.wrong)+ruledWrong); err == nil {
				err = w.Store.TroubleOver(ctx, subject(k))
			}
		case open:
			var claimed bool
			if claimed, err = w.sign(ctx, v, t.leg, s, e, &p); claimed {
				made = true
				count++
			}
			delete(w.asked, k)
		}
		if err != nil {
			return made, err
		}
	}
	return made, nil
}

// cannot: the account or the key page do not let anything be written now.
func (w *Writer) cannot(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	kind := noAnswer
	if errors.Is(err, errRules) {
		kind = accountRules
	}
	w.once("the account "+w.Account, err.Error())
	return w.trouble(ctx, "the account "+w.Account, kind, err.Error())
}

// sign makes the claim of a leg: the signed envelope with its end, in the store before anybody can send it.
func (w *Writer) sign(ctx context.Context, v view, leg store.Leg, s store.State, e *entry.Entry, p *page) (bool, error) {
	c, enough, err := w.envelope(v, leg.Key, e, *p)
	if err != nil {
		return false, err
	}
	if !enough {
		return false, w.hold(ctx, leg, s, store.NoCredits, "the key page "+w.Page+" cannot pay for an entry")
	}
	s.Phase = store.Writing
	news, err := worker.News(ctx, w.Store, leg, s)
	if err != nil {
		return false, err
	}
	if err := w.Store.Claim(ctx, c, s, news...); errors.Is(err, store.ErrClaimed) || errors.Is(err, store.ErrDecided) {
		return false, nil // the other worker was faster
	} else if err != nil {
		return false, err
	}
	p.credits -= cost(len(c.Entry))
	return true, nil
}

// envelope signs an entry, with its end. enough: the key page can pay for it.
func (w *Writer) envelope(v view, k store.Key, e *entry.Entry, p page) (c store.WriteBack, enough bool, err error) {
	w.stamp = max(uint64(w.Now().UnixMicro()), p.last+1, w.stamp+1)
	c = store.WriteBack{Key: k, Account: w.Account, Worker: w.Name, Entry: e.Bytes(), EntryHash: entry.Hash(e.Bytes()), Expire: v.at + uint64(lasts/time.Second)}
	envelope, hash, err := accumulate.Sign(accumulate.Write{Account: w.Account, Page: w.Page, Version: p.version, Timestamp: w.stamp, Expire: c.Expire, Data: c.Entry}, w.key)
	if err != nil {
		return c, false, err
	}
	c.Envelope, c.EnvelopeTx = envelope, fmt.Sprintf("0x%x", hash)
	return c, p.credits >= cost(len(c.Entry)), nil
}

// cost is never less than what Accumulate takes for an entry of so many bytes, in hundredths of a credit: 10 for each 256 bytes of the transaction,
// begun or not, and what its signature costs.
func cost(size int) uint64 { return 10*uint64((size+512)/256+1) + 10 }

// contradicted: our own book has written something else about this leg. Once the worker reads the chain again; then a person must rule.
func (w *Writer) contradicted(ctx context.Context, leg store.Leg, s store.State, f *found) error {
	again := "the second reading of " + subject(leg.Key)
	all, err := w.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(all, func(t store.InTrouble) bool { return t.Subject == again && t.Kind == f.tx }) {
		return w.hold(ctx, leg, s, store.Contradictory, contradiction(f))
	}
	if err := w.hold(ctx, leg, s, store.Checking, contradiction(f)); err != nil {
		return err
	}
	_, err = w.Store.Trouble(ctx, again, f.tx, w.Now(), 1<<62) // a mark, and never an alarm
	return err
}

// strangers calls a person for the entries that nobody may have written, or nobody can read.
func (w *Writer) strangers(ctx context.Context, v view, rulings []store.Ruling) error {
	for _, x := range v.list {
		f := x.entry
		if f == nil {
			continue
		}
		about, kind := fmt.Sprintf("entry %d of %s, %s", f.position, w.Account, f.tx), ""
		switch {
		case f.whose == foreign:
			kind = foreignEntry
		case f.said == nil && f.fix == nil:
			kind = unreadable
		}
		if kind == "" {
			continue
		}
		var err error
		if f.keyed && ruled(rulings, f.key, f.tx) != "" {
			err = w.Store.TroubleOver(ctx, about)
		} else {
			err = w.trouble(ctx, about, kind, "nobody of our book has written it, or it is in no form that a reader takes; it counts for nothing")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// supply calls a person while there are credits for less than a week.
func (w *Writer) supply(ctx context.Context, p page) error {
	all, err := w.Store.WriteBacks(ctx, store.Landed)
	if err != nil {
		return err
	}
	n := 0
	for _, c := range all {
		if w.Now().Sub(c.Since) < week {
			n++
		}
	}
	if need := uint64(max(n, perWeek)) * usual; p.credits < need {
		return w.trouble(ctx, "the key page "+w.Page, lowCredits, fmt.Sprintf("%d.%02d credits, and a week takes about %d", p.credits/100, p.credits%100, need/100))
	}
	return w.Store.TroubleOver(ctx, "the key page "+w.Page)
}

// reconcile compares the account with the store: at the start, and every ten minutes. What is without an answer the passes find by themselves.
func (w *Writer) reconcile(ctx context.Context, v view) error {
	rows, err := w.Store.WriteBacks(ctx, store.Landed)
	if err != nil {
		return err
	}
	for _, c := range rows {
		about := "the entry of " + subject(c.Key)
		if c.Account != w.Account || uint64(len(v.list)) > c.Position && v.list[c.Position].tx == c.Tx {
			err = w.Store.TroubleOver(ctx, about)
		} else {
			err = w.trouble(ctx, about, entryGone, fmt.Sprintf("the store has it as entry %d, %s, and the nodes do not", c.Position, c.Tx))
		}
		if err != nil {
			return err
		}
	}
	legs, err := w.Store.All(ctx)
	if err != nil {
		return err
	}
	for _, x := range v.list {
		if f := x.entry; f != nil && f.whose == ours && (f.said != nil || f.fix != nil) {
			about := fmt.Sprintf("entry %d of %s, for %s", f.position, w.Account, subject(f.key))
			if slices.ContainsFunc(legs, func(l store.Leg) bool { return l.Key == f.key }) {
				err = w.Store.TroubleOver(ctx, about)
			} else {
				err = w.trouble(ctx, about, entryAlone, "this worker does not know the leg")
			}
			if err != nil {
				return err
			}
		}
	}
	if err := w.differing(ctx, v, legs); err != nil {
		return err
	}
	p, err := w.rules(ctx)
	if err != nil {
		return w.cannot(ctx, err)
	}
	return errors.Join(w.Store.TroubleOver(ctx, "the account "+w.Account), w.supply(ctx, p))
}

// differing calls a person for what our own book has written about a leg after its entry, and what is not what this store holds: another entry, or a correction to
// an outcome that nobody here has found. Before the leg is written, such an entry holds it as store.Contradictory. The entry stays on the account for good, so
// a person ends the alarm, and is not called for it again; it ends by itself when the store comes to hold the same.
func (w *Writer) differing(ctx context.Context, v view, legs []store.Leg) error {
	const of = "entry %d of %s, %s, beside what is written of "
	list, err := w.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	rulings, err := w.Store.Rulings(ctx)
	if err != nil {
		return err
	}
	lines, known, now := store.ByLeg(list), map[store.Key]bool{}, map[string]bool{}
	for _, l := range legs {
		known[l.Key] = true
	}
	for _, x := range v.list {
		f := x.entry
		if f == nil || f.whose != ours || f.said == nil && f.fix == nil || !known[f.key] {
			continue
		}
		s, err := w.Store.State(ctx, f.key)
		if err != nil {
			return err
		}
		detail := ""
		switch {
		case s.Phase != store.Written || f.tx == s.EntryTx || ruled(rulings, f.key, f.tx) != "":
		case f.fix != nil:
			if e := f.fix.State.Evidence; e != s.Evidence && !slices.ContainsFunc(lines[f.key], func(c store.Correction) bool { return c.State != nil && c.State.Evidence == e }) {
				detail = "our own book corrects the leg to an outcome that this worker has not found, with the evidence " + e
			}
		case entry.Hash(f.bytes) != s.EntryHash:
			detail = contradiction(f) + " than the entry of the leg, " + s.EntryTx
		}
		if detail == "" {
			continue
		}
		about := fmt.Sprintf(of, f.position, w.Account, f.tx) + subject(f.key)
		if ended, err := w.Store.Ended(ctx, about); err != nil {
			return err
		} else if ended { // a person has looked at it
			continue
		}
		now[about] = true
		if err := w.trouble(ctx, about, entryDiffers, detail); err != nil {
			return err
		}
	}
	all, err := w.Store.Troubles(ctx)
	if err != nil {
		return err
	}
	for _, x := range all {
		if x.Kind == entryDiffers && !now[x.Subject] && strings.Contains(x.Subject, " of "+w.Account+", ") {
			if err := w.Store.TroubleOver(ctx, x.Subject); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Writer) trouble(ctx context.Context, subject, kind, detail string) error {
	name, _, _ := strings.Cut(kind, ":")
	now, err := w.Store.Trouble(ctx, subject, kind, w.Now(), patience[name])
	if now {
		w.Log("ALARM %s: %s: %s", subject, kind, detail)
	}
	return err
}

// once puts a line into the log when it is another one than the last about this.
func (w *Writer) once(about, line string) {
	if w.said[about] != line {
		w.Log("%s: %s", about, line)
		w.said[about] = line
	}
}

func subject(k store.Key) string { return worker.Subject(k) }
