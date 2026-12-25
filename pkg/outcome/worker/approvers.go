package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// tooLarge is the reason when the names are more than the store keeps. They are given whole or not at all.
const tooLarge = "approvers_too_large"

// approvers takes out of the separate verifier's answer what it says of who approved (ZKEV1.md section 8, C08). It judges nothing. nil: the verifier says nothing of it, as
// every version does that knows no `authority`; those write `not_shown` for every file, and give no reason. checked: the answer is `verified`, and about this leg.
//
// The line is read here a second time and by itself, so that a fault in this part of it is none of the verdict.
func approvers(line []byte, checked bool) (*store.Approvers, error) {
	var a struct {
		Reason    *string         `json:"reason"`
		Approvers json.RawMessage `json:"approvers"`
		Checks    []struct {
			ID     string  `json:"id"`
			Reason *string `json:"reason"`
		} `json:"checks"`
		NotShown []string `json:"notShown"`
	}
	if err := json.Unmarshal(line, &a); err != nil {
		return nil, err
	}
	var said bytes.Buffer
	if len(a.Approvers) > 0 {
		if err := json.Compact(&said, a.Approvers); err != nil {
			return nil, err
		}
	}
	switch text := said.String(); {
	case text == "":
		return nil, nil
	case text == store.NotShown:
		why := ""
		for _, c := range a.Checks {
			if c.ID == "authority" && c.Reason != nil && store.AReason.MatchString(*c.Reason) {
				why = *c.Reason
			}
		}
		for _, x := range a.NotShown {
			if why == "" && strings.HasPrefix(x, "authority_") && store.AReason.MatchString(x) {
				why = x
			}
		}
		if why == "" {
			return nil, nil
		}
		return &store.Approvers{Said: said.Bytes(), Reason: why}, nil
	case text[0] != '{' || !utf8.ValidString(text): // the database takes no other text
		return nil, fmt.Errorf("the approvers are neither names nor not_shown: %.40q", text)
	case len(text) > store.MostSaid:
		return &store.Approvers{Said: json.RawMessage(store.NotShown), Reason: tooLarge}, nil
	}
	is := &store.Approvers{Said: said.Bytes(), Checked: checked}
	if !checked && a.Reason != nil && store.AReason.MatchString(*a.Reason) {
		is.Reason = *a.Reason
	}
	return is, nil
}

// owed is an answer about a file that is not in the store yet.
type owed struct {
	leg    store.Key
	number int64            // of the question; 0: it could not be noted, so nobody knows whether this answer is the newest, and it is never kept
	is     *store.Approvers // nil: nothing is said
	wait   time.Duration
	next   time.Time
}

// How long an answer that could not be kept waits. It waits longer each time.
const (
	soon   = time.Minute
	seldom = time.Hour
)

// moment is how long the store may take for one line about approvers.
const moment = 10 * time.Second

func (w *Worker) tell(format string, args ...any) {
	if w.Log != nil {
		w.Log(format, args...)
	}
}

// ask notes in the store that the verifier is about to be asked about a file, and gives the number of the question, or 0. The leg goes on either way.
func (w *Worker) ask(ctx context.Context, file string, leg store.Key) (number int64) {
	if w.Store == nil {
		return 0
	}
	short, stop := context.WithTimeout(ctx, moment)
	defer stop()
	err := w.safely(func() (err error) { number, err = w.Store.AskApprovers(short, file); return err })
	if err != nil && ctx.Err() == nil {
		w.tell("%s: that the verifier is asked who approved it, by the file %s, is not noted, so its answer to that is not kept: %v", subject(leg), file, err)
	}
	if err != nil {
		return 0
	}
	return number
}

// approved keeps with a file what the separate verifier says of its approvers, in answer to the question with this number (see ask). An answer about another leg or outcome than
// ours is none about these approvers. Whatever goes wrong here is said in the log, and the leg goes on: names in a form that is not read count as nothing said, and what cannot
// be kept now is kept later (see keep).
func (w *Worker) approved(ctx context.Context, file string, number int64, leg store.Leg, s store.State, line []byte, a verdict) {
	checked := a.Verdict == "verified"
	if w.Store == nil || checked && !a.says(leg, s) {
		return
	}
	is, err := approvers(line, checked)
	if err != nil {
		w.tell("%s: who approved it, by the file %s, is not kept, and counts as not said: %v", subject(leg.Key), file, err)
	}
	w.owing.Lock()
	if w.owes == nil {
		w.owes = map[string]*owed{}
	}
	if was := w.owes[file]; was == nil || number == 0 || number > was.number {
		w.owes[file] = &owed{leg: leg.Key, number: number, is: is, next: w.now()} // in place of an older answer
	}
	w.owing.Unlock()
	if w.keeping.TryLock() { // else another answer is being kept, and this one is next: see keep
		defer w.keeping.Unlock()
		w.settle(ctx, file)
	}
}

// settle keeps the newest answer about a file, if it is owed. Under w.keeping, so that no older answer comes after it.
func (w *Worker) settle(ctx context.Context, file string) {
	w.owing.Lock()
	o := w.owes[file]
	w.owing.Unlock()
	if o == nil || o.number == 0 {
		return
	}
	short, stop := context.WithTimeout(ctx, moment)
	defer stop()
	err := w.safely(func() error { return w.Store.SetApprovers(short, file, o.number, w.Build, o.is) })
	w.owing.Lock()
	defer w.owing.Unlock()
	newest := w.owes[file] == o
	switch {
	case err == nil:
		if newest {
			delete(w.owes, file)
		}
		if o.wait > 0 {
			w.tell("%s: who approved it, by the file %s, is kept now, unless somebody has asked again since", subject(o.leg), file)
		}
	case ctx.Err() == nil && newest:
		o.wait = min(max(2*o.wait, soon), seldom)
		o.next = w.now().Add(o.wait)
		w.tell("%s: who approved it, by the file %s, is not kept yet, and is tried again in %s: %v", subject(o.leg), file, o.wait, err)
	}
}

// keep tries the answers again that are owed, until ctx ends, and then each of them a last time. What nobody has in memory any more, after a crash, it finds in the store and asks
// the verifier again: one file a minute at most. It runs beside the gate, so no leg waits for it but for the one file that the verifier has.
func (w *Worker) keep(ctx context.Context, v Verifier, every time.Duration) {
	due := func(all bool) (files []string) {
		w.owing.Lock()
		defer w.owing.Unlock()
		for file, o := range w.owes {
			if all || !w.now().Before(o.next) {
				files = append(files, file)
			}
		}
		return files
	}
	pass := func(ctx context.Context, all bool) {
		for _, file := range due(all) {
			if ctx.Err() != nil {
				return
			}
			w.keeping.Lock()
			w.settle(ctx, file)
			w.keeping.Unlock()
		}
	}
	var asked time.Time
	for ctx.Err() == nil {
		pass(ctx, false)
		if v != nil && w.now().Sub(asked) >= soon && ctx.Err() == nil {
			asked = w.now()
			if err := w.safely(func() error { return w.askAgain(ctx, v) }); err != nil && ctx.Err() == nil {
				w.tell("who approved a payment, asked again: %v", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
	last, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	pass(last, true)
	for _, file := range due(true) {
		w.tell("who approved the payment, by the file %s, is not kept: the worker ends, and the next one asks again", file)
	}
}

// askAgain asks the separate verifier about the file that waits the longest for an answer about its approvers, if there is one. The answer goes the way of every other.
func (w *Worker) askAgain(ctx context.Context, v Verifier) error {
	const some = 100 // of which this worker may hold the answers itself
	files, err := w.Store.UnansweredApprovers(ctx, w.Build, some)
	if err != nil {
		return err
	}
	for _, x := range files {
		w.owing.Lock()
		o := w.owes[x.File]
		w.owing.Unlock()
		if o != nil && o.number != 0 {
			continue // it is here, and only the store has not taken it yet
		}
		number := w.ask(ctx, x.File, x.Key) // first of all, so that a file about which something fails waits longer each time
		if number == 0 {
			return nil // said by ask
		}
		leg, s, err := w.given(ctx, x)
		if err != nil {
			return fmt.Errorf("%s: %w", subject(x.Key), err)
		}
		file, err := w.Store.File(ctx, x.File)
		if err != nil {
			return fmt.Errorf("%s: the file %s: %w", subject(x.Key), x.File, err)
		}
		if _, err := w.rests(ctx, v, file, number, leg, s); err != nil {
			return fmt.Errorf("%s: the file %s: %w", subject(x.Key), x.File, err)
		}
		return nil
	}
	return nil
}

// given is the leg, and that outcome of it, for which a file is given.
func (w *Worker) given(ctx context.Context, x store.Unanswered) (leg store.Leg, s store.State, err error) {
	legs, err := w.Store.All(ctx)
	if err != nil {
		return leg, s, err
	}
	i := slices.IndexFunc(legs, func(l store.Leg) bool { return l.Key == x.Key })
	if i < 0 {
		return leg, s, store.ErrAbsent
	}
	if s, err = w.Store.State(ctx, x.Key); err != nil || s.Evidence == x.Core {
		return legs[i], s, err
	}
	lines, err := w.Store.Corrections(ctx)
	if err != nil {
		return leg, s, err
	}
	for _, c := range slices.Backward(lines) {
		if c.Key == x.Key && c.State != nil && c.State.Evidence == x.Core {
			return legs[i], *c.State, nil
		}
	}
	return leg, s, store.ErrAbsent
}

// Approvers gives what is said of the approvers in a file, for the evidence server. While a newer answer is owed that does not call them checked, that one is given and not the
// one in the store. An answer that does call them checked counts from the moment that it is kept.
func (w *Worker) Approvers(ctx context.Context, file string) (store.Approvers, error) {
	w.owing.Lock()
	o := w.owes[file]
	w.owing.Unlock()
	switch {
	case o == nil || o.is != nil && o.is.Checked:
		return w.Store.Approvers(ctx, file)
	case o.is == nil:
		return store.Approvers{}, store.ErrAbsent
	}
	return *o.is, nil
}
