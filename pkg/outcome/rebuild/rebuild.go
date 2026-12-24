// Package rebuild makes the lifecycle rows of finished legs anew, from what the worker keeps beside them: the signed transaction of each leg, the evidence files, the
// messages to the gateway, the claims and entries of the account, and the lines of corrections. The outcome in a row is not copied from anywhere: the separate
// verifier reads it out of the evidence. It asks no node, and it writes all rows or none.
package rebuild

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Missing is what stands in the way, one line each. Nothing was changed.
type Missing []string

func (m Missing) Error() string {
	return fmt.Sprintf("nothing was changed, for %d things are missing or do not fit:\n  %s", len(m), strings.Join(m, "\n  "))
}

// Result counts the legs: those with a finished outcome, how many of their rows were other ones, and those that the rounds of the worker have still to finish.
type Result struct{ Finished, Changed, Open int }

// finished are the phases that rest on evidence.
var finished = []string{store.Built, store.Verified, store.Writing, store.Written}

type kept struct {
	files   map[string][]string // by the hash of their core, the smallest first: more finality makes a file longer
	claims  map[store.Key]store.WriteBack
	lines   map[store.Key][]store.Correction
	rulings []store.Ruling
}

// Rebuild does it. No worker may run on the store meanwhile. An error of the type Missing says what is not there.
func Rebuild(ctx context.Context, s store.Store, v worker.Verifier) (out Result, err error) {
	k, err := read(ctx, s)
	if err != nil {
		return out, err
	}
	legs, err := s.All(ctx)
	if err != nil {
		return out, err
	}
	w := &worker.Worker{Store: s}
	var missing Missing
	rows := map[store.Key]store.State{}
	for _, l := range legs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		was, err := s.State(ctx, l.Key)
		if err != nil {
			return out, err
		}
		pushes, err := s.Pushes(ctx, l.Key)
		if err != nil {
			return out, err
		}
		is, ok, err := k.row(ctx, w, v, l, was, pushes)
		var not absent
		switch {
		case errors.As(err, &not):
			missing = append(missing, worker.Subject(l.Key)+": "+string(not))
		case err != nil:
			return out, fmt.Errorf("%s: %w", worker.Subject(l.Key), err)
		case !ok:
			out.Open++
		default:
			if out.Finished++; is != was {
				rows[l.Key] = is
			}
		}
	}
	if len(missing) > 0 {
		return Result{}, missing
	}
	if len(rows) > 0 {
		if err := s.PutStates(ctx, rows); err != nil {
			return Result{}, err
		}
	}
	out.Changed = len(rows)
	return out, nil
}

func read(ctx context.Context, s store.Store) (*kept, error) {
	k := &kept{files: map[string][]string{}, claims: map[store.Key]store.WriteBack{}}
	size := map[string]int{}
	err := s.EachFile(ctx, func(hash string, raw []byte) error {
		var f struct{ Core json.RawMessage }
		if json.Unmarshal(raw, &f) == nil && f.Core != nil {
			core := evidence.Hash(f.Core)
			k.files[core], size[hash] = append(k.files[core], hash), len(raw)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, list := range k.files {
		slices.SortFunc(list, func(a, b string) int { return size[a] - size[b] })
	}
	for _, state := range []string{store.Claimed, store.Landed} {
		claims, err := s.WriteBacks(ctx, state)
		if err != nil {
			return nil, err
		}
		for _, c := range claims { // one for a leg at most
			k.claims[c.Key] = c
		}
	}
	lines, err := s.Corrections(ctx)
	if err != nil {
		return nil, err
	}
	k.lines = store.ByLeg(lines)
	k.rulings, err = s.Rulings(ctx)
	return k, err
}

// absent is an error that says what is missing for a leg.
type absent string

func (a absent) Error() string { return string(a) }

// row gives the state of a leg by what is kept. ok is false when nothing says that it was ever finished.
func (k *kept) row(ctx context.Context, w *worker.Worker, v worker.Verifier, l store.Leg, was store.State, pushes []store.Push) (is store.State, ok bool, err error) {
	in, err := accumulate.Open(l.Record.Transaction)
	if err != nil {
		return is, false, absent("its signed transaction cannot be read: " + err.Error())
	}
	if l.Index >= len(in.Legs) || worker.Key(in.Legs[l.Index], in.TxHash) != l.Key {
		return is, false, absent("the signed transaction that is kept has no such leg")
	}
	core, by, stopped := "", "", "" // stopped: the last message says that the leg is held, by this name
	for _, p := range pushes {      // the last message about the leg's own outcome names its evidence
		var m struct{ Phase, EvidenceSHA256, HoldReason string }
		if err := json.Unmarshal(p.Body, &m); err != nil {
			return is, false, absent(fmt.Sprintf("message %d cannot be read: %v", p.ID, err))
		}
		if slices.Contains(finished, m.Phase) && m.EvidenceSHA256 != "" {
			core, by = "0x"+m.EvidenceSHA256, "a message to the gateway"
		}
		if m.Phase != status.Corrected {
			stopped = m.HoldReason
		}
	}
	claim, claimed := k.claims[l.Key]
	if stopped != "" && !claimed && (core == "" || was.Phase == store.Held && was.Evidence != core) { // it is held without that evidence, which is for the worker: the first message does not finish it
		return is, false, nil
	}
	var said entry.Said
	if claimed {
		if said, err = entry.Read(claim.Entry); err != nil || said.Key != l.Key {
			return is, false, absent(fmt.Sprintf("the entry of its write-back %d cannot be read, or is another leg's: %v", claim.ID, err))
		}
		if core == "" && len(k.lines[l.Key]) == 0 {
			core, by = said.State.Evidence, "its entry"
		}
	}
	if core == "" && slices.Contains(finished, was.Phase) && was.Evidence != "" {
		core, by = was.Evidence, "its row"
	}
	switch {
	case core == "" && !claimed && len(k.lines[l.Key]) == 0:
		return is, false, nil
	case core == "":
		return is, false, absent("no message and no row names the evidence of its first outcome")
	case was.Phase == store.Written && !claimed:
		return is, false, absent("its row says that it is written, in " + was.EntryTx + ", and there is no write-back of it")
	}
	files := k.files[core]
	if len(files) == 0 {
		return is, false, absent("there is no file with the evidence " + core + ", which " + by + " names")
	}
	name := files[0]
	if slices.Contains(files, was.File) {
		name = was.File
	}
	if !claimed && was.Evidence == core && was.File == name && (was.Phase == store.Built || was.Phase == store.Held) {
		return was, true, nil // the gate has not let it pass yet, or somebody holds it: that is for the rounds
	}
	raw, err := w.Store.File(ctx, name)
	if err != nil {
		return is, false, err
	}
	is, err = w.Reread(ctx, v, l, raw)
	if errors.Is(err, worker.ErrOther) {
		return is, false, absent("its evidence file " + name + ": " + err.Error())
	} else if err != nil {
		return is, false, err
	}
	is.File, is.Final, is.Phase = name, true, store.Verified
	if !claimed && stopped != "" { // its row was lost
		if is.Phase, is.Hold, is.Detail = store.Held, stopped, "made anew from the messages to the gateway"; store.OfWriter(stopped) {
			is.Retry = 1
		}
		return is, true, nil
	}
	if !claimed {
		return is, true, nil
	}
	if !said.Same(l.Index, is) && !slices.ContainsFunc(k.lines[l.Key], func(c store.Correction) bool { return c.State != nil && said.Same(l.Index, *c.State) }) &&
		!slices.ContainsFunc(k.rulings, func(r store.Ruling) bool { return r.Key == l.Key && r.EntryTx == claim.Tx }) {
		return is, false, absent("its evidence and its entry give two outcomes, and no correction and no ruling explains that")
	}
	is.Phase = store.Writing
	if claim.State == store.Landed {
		is.Phase, is.EntryHash, is.EntryTx, is.EntryPosition = store.Written, claim.EntryHash, claim.Tx, claim.Position
	} else if was.Phase == store.Held && was.Evidence == core {
		return was, true, nil
	}
	return is, true, nil
}
