package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A crash may pass: a file that names approvers is asked about a second time at once, and only then without them. A refusal is an answer, and a verifier that took all its time
// is not given it again.
func TestOneCrashDoesNotCostTheApprovers(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	for name, c := range map[string]struct {
		says       []answering // about the file with approvers, one after the other, and then the honest answer
		with, bare int         // questions
	}{
		"one crash":                     {[]answering{sayings["it crashes"]}, 2, 0},
		"one answer without an end":     {[]answering{sayings["its answer has no end"]}, 2, 0},
		"one answer that is no JSON":    {[]answering{sayings["it says no JSON"]}, 2, 0},
		"two crashes":                   {[]answering{sayings["it crashes"], sayings["it crashes"]}, 2, 1},
		"a crash and a refusal":         {[]answering{sayings["it crashes"], sayings["it refuses"]}, 2, 1},
		"a timeout":                     {[]answering{sayings["it gives no answer"]}, 1, 1},
		"a crash and a timeout":         {[]answering{sayings["it crashes"], sayings["it gives no answer"]}, 2, 1},
		"a refusal":                     {[]answering{sayings["it refuses"]}, 1, 1},
		"another outcome":               {[]answering{sayings["it says another outcome"]}, 1, 1},
		"the honest answer, for itself": {nil, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			x, l := captured(t, w, anApproval)
			st := judge(t, x, l)
			file, err := x.Store.File(ctx, st.File)
			if err != nil || !names(file) {
				t.Fatal("the file names no approver: ", err)
			}
			with, bare := 0, 0
			v := verifier(func(file []byte) ([]byte, error) {
				if !names(file) {
					bare++
				} else if with++; with <= len(c.says) {
					return c.says[with-1]()
				}
				return verifiedAs(l, st, file), nil
			})
			open := func(ok *Verified, err error) (store.State, error) {
				if err != nil {
					return store.State{}, err
				}
				_, s, file, err := ok.Open()
				if evidence.Hash(file) != s.File {
					t.Error("the name is that of other bytes")
				}
				return s, err
			}
			for _, way := range []struct {
				what string
				ask  func() (store.State, error)
			}{
				{"read again", func() (store.State, error) { return x.Reread(ctx, v, l, file) }},
				{"checked again", func() (store.State, error) { return open(x.Recheck(ctx, v, l, st)) }},
				{"the gate", func() (store.State, error) { return open(x.Gate(ctx, v, l)) }},
			} {
				with, bare = 0, 0
				s, err := way.ask()
				if err != nil || with != c.with || bare != c.bare || (s.File == st.File) != (c.bare == 0) {
					t.Errorf("%s: %d questions with approvers and %d without, want %d and %d; the file is the one of before: %v; %v", way.what, with, bare, c.with, c.bare, s.File == st.File, err)
				}
			}
		})
	}
}

// Only the approvers can be lost by a crash. A file that names none is asked about once, and again by whoever waits for it.
func TestAFileWithoutApproversIsAskedAboutOnce(t *testing.T) {
	asked := 0
	if _, _, _, err := Taken(ctx, []byte(`{"additions":[],"core":{},"format":"zkev-file/1","segments":[]}`), func([]byte) (any, error) {
		asked++
		return nil, errors.New("it crashed")
	}); err == nil || asked != 1 {
		t.Fatal(asked, err)
	}
	running, stop := context.WithCancel(ctx)
	asked = 0
	if _, _, _, err := Taken(running, []byte(`{"additions":[{"kind":"authority"}],"core":{},"format":"zkev-file/1","segments":[]}`), func([]byte) (any, error) {
		if asked++; asked == 2 {
			stop()
		}
		return nil, errors.New("it crashed")
	}); err == nil || asked != 2 {
		t.Fatal("asked after the end: ", asked, err)
	}
}

// So does the gate: no second question about a file without approvers, and none after the end.
func TestTheGateAsksASecondTimeOnlyForTheApprovers(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	for name, ends := range map[string]bool{"a file without approvers": false, "the end of the worker": true} {
		x, l := captured(t, w, anApproval)
		st := judge(t, x, l)
		file, err := x.Store.File(ctx, st.File)
		if err != nil {
			t.Fatal(err)
		}
		if !ends {
			file, _ = unapproved(file)
			st.File = evidence.Hash(file)
			if err := x.Store.PutFile(ctx, st.File, file); err != nil {
				t.Fatal(err)
			}
			set(t, x, l, st)
		}
		running, stop := context.WithCancel(ctx)
		asked := 0
		_, err = x.Gate(running, verifier(func([]byte) ([]byte, error) {
			if asked++; ends {
				stop()
			}
			return nil, errors.New("it crashed")
		}), l)
		stop()
		if err == nil || asked != 1 || errors.Is(err, context.Canceled) != ends {
			t.Errorf("%s: asked %d times: %v", name, asked, err)
		}
	}
}
