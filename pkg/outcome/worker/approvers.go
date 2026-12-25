package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	leg  store.Key
	is   *store.Approvers // nil: nothing is said
	wait time.Duration
	next time.Time
}

// How long an answer that could not be kept waits. It waits longer each time.
const (
	soon   = time.Minute
	seldom = time.Hour
)

// approved keeps with a file what the separate verifier says of its approvers. An answer about another leg or outcome than ours is none about these approvers. Whatever goes
// wrong here is said in the log, and the leg goes on: names in a form that is not read count as nothing said, and what cannot be kept now is kept later (see keep).
func (w *Worker) approved(ctx context.Context, file string, leg store.Leg, s store.State, line []byte, a verdict) {
	checked := a.Verdict == "verified"
	if w.Store == nil || checked && !a.says(leg, s) {
		return
	}
	is, err := approvers(line, checked)
	if err != nil {
		w.Log("%s: who approved it, by the file %s, is not kept, and counts as not said: %v", subject(leg.Key), file, err)
	}
	w.owing.Lock()
	if w.owes == nil {
		w.owes = map[string]*owed{}
	}
	w.owes[file] = &owed{leg: leg.Key, is: is, next: w.now()} // in place of an older answer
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
	if o == nil {
		return
	}
	short, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	err := w.safely(func() error { return w.Store.SetApprovers(short, file, o.is) })
	w.owing.Lock()
	defer w.owing.Unlock()
	newest := w.owes[file] == o
	switch {
	case err == nil:
		if newest {
			delete(w.owes, file)
		}
		if o.wait > 0 {
			w.Log("%s: who approved it, by the file %s, is kept now", subject(o.leg), file)
		}
	case ctx.Err() == nil && newest:
		o.wait = min(max(2*o.wait, soon), seldom)
		o.next = w.now().Add(o.wait)
		w.Log("%s: who approved it, by the file %s, is not kept yet, and is tried again in %s: %v", subject(o.leg), file, o.wait, err)
	}
}

// keep tries the answers again that are owed, until ctx ends, and then each of them a last time. It runs beside the gate, so no leg waits for it.
func (w *Worker) keep(ctx context.Context, every time.Duration) {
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
	for ctx.Err() == nil {
		pass(ctx, false)
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
	last, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	pass(last, true)
	for _, file := range due(true) {
		w.Log("who approved the payment, by the file %s, is not kept: the worker ends", file)
	}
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
