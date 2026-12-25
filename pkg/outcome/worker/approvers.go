package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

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
	case text[0] != '{':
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

// approved keeps with a file what the separate verifier says of its approvers. An answer about another leg or outcome than ours is none about these approvers. Whatever goes
// wrong here is said in the log, and the leg goes on.
func (w *Worker) approved(ctx context.Context, file string, leg store.Leg, s store.State, line []byte, a verdict) {
	checked := a.Verdict == "verified"
	if w.Store == nil || checked && !a.says(leg, s) {
		return
	}
	is, err := approvers(line, checked)
	if err == nil {
		short, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		err = w.Store.SetApprovers(short, file, is)
	}
	if err != nil && ctx.Err() == nil {
		w.Log("%s: who approved it, by the file %s, is not kept: %v", subject(leg.Key), file, err)
	}
}
