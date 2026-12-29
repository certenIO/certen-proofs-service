package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const anApproval = `{"accounts":[],"core":"CORE","format":"zkev-add/1","header":{"appHash":"0x00","aunts":[],"height":"1","steps":[]},"kind":"authority","roots":[]}`

// captured is a worker that has read who approved the leg: row is what it kept.
func captured(t *testing.T, w *world, row string) (*Worker, store.Leg) {
	t.Helper()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Capture = func(_ context.Context, want authority.Want, _ []authority.Head) ([]byte, error) {
		return bytes.Replace([]byte(row), []byte("CORE"), []byte(want.Core), 1), nil
	}
	add(t, x, l)
	x.takeApprovers(ctx, l)
	x.captured.Wait()
	return x, l
}

func names(file []byte) bool { return bytes.Contains(file, []byte(`"kind":"authority"`)) }

// verifiedAs is the honest answer about a file with the outcome st of a leg.
func verifiedAs(l store.Leg, st store.State, file []byte) []byte {
	var f struct{ Core json.RawMessage }
	_ = json.Unmarshal(file, &f)
	out, _ := json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
		"blocks":    []any{map[string]any{"role": "r", "number": "1", "hash": st.BlockHash, "basis": "caller", "level": 1}},
		"actionKey": map[string]any{"chainId": "84532", "kernel": l.Kernel, "kind": 1, "legIndex": l.Index, "txHash": l.TxHash},
		"outcome": map[string]any{"status": st.Status, "reason": nil, "leaf": st.Leaf, "authorization": st.Authorization, "transaction": st.Tx,
			"block": map[string]any{"hash": st.BlockHash, "number": fmt.Sprint(st.Block), "timestamp": fmt.Sprint(st.Time)}},
		"effects": map[string]any{"declaration": nil, "verdict": st.Effect, "which": []int{}, "why": nil}})
	return out
}

type answering func() ([]byte, error)

func words(s string) answering { return func() ([]byte, error) { return []byte(s), nil } }

// sayings is everything that a verifier may do about a file for its approvers.
var sayings = map[string]answering{
	"it refuses":              words(`{"verdict":"refused","reason":"authority_header"}`),
	"it cannot say":           words(`{"verdict":"unverifiable","reason":"authority_state"}`),
	"it crashes":              func() ([]byte, error) { return nil, errors.New("it ended with 134") },
	"it gives no answer":      func() ([]byte, error) { return nil, fmt.Errorf("no answer in 5m0s: %w", context.DeadlineExceeded) },
	"its answer has no end":   func() ([]byte, error) { return nil, errors.New("the verifier's answer has no end") },
	"it says no JSON":         words(`Segmentation fault`),
	"it says a name twice":    words(`{"verdict":"verified","Verdict":"refused"}`),
	"it says another outcome": words(`{"verdict":"verified","reason":null,"evidenceHash":"0x00"}`),
}

// Who approved holds nothing that asks about a file: not the gate, not the write-back of a corrected outcome, and not what reads an outcome out of a kept file (a rebuild, a
// recall, a person's ruling). What goes on is the file without them, under its own hash, and it is in the store.
func TestTheApproversHoldNothing(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	for name, no := range sayings {
		t.Run(name, func(t *testing.T) {
			x, l := captured(t, w, anApproval)
			st := judge(t, x, l)
			with, err := x.Store.File(ctx, st.File)
			if err != nil || !names(with) {
				t.Fatal("the file names no approver: ", err)
			}
			v := verifier(func(file []byte) ([]byte, error) {
				if names(file) {
					return no()
				}
				return verifiedAs(l, st, file), nil
			})
			goesOn := func(what string, s store.State, file []byte, err error) {
				t.Helper()
				if err != nil {
					t.Errorf("%s is held by the approvers: %v", what, err)
					return
				}
				kept, err := x.Store.File(ctx, s.File)
				if err != nil || names(kept) || evidence.Hash(kept) != s.File || file != nil && !bytes.Equal(file, kept) || s.Evidence != st.Evidence {
					t.Errorf("%s: the file %s with %s: %v", what, s.File, kept, err)
				}
			}
			s, err := x.Reread(ctx, v, l, with)
			goesOn("a rebuild, a recall and a ruling", s, nil, err)
			ok, err := x.Recheck(ctx, v, l, st)
			var file []byte
			if err == nil {
				_, s, file, err = ok.Open()
			}
			goesOn("a correction", s, file, err)
			ok, err = x.Gate(ctx, v, l)
			if err == nil {
				_, s, file, err = ok.Open()
			}
			goesOn("the payment", s, file, err)

			// a verifier that takes the approvers gets them
			v = func(file []byte) ([]byte, error) { return verifiedAs(l, st, file), nil }
			if s, err := x.Reread(ctx, v, l, with); err != nil || s.File != st.File {
				t.Errorf("read again as %s: %v", s.File, err)
			}
			if ok, err = x.Recheck(ctx, v, l, st); err != nil {
				t.Fatal(err)
			}
			if _, s, file, _ := ok.Open(); s.File != st.File || !bytes.Equal(file, with) {
				t.Errorf("checked again as %s", s.File)
			}
		})
	}
}

// When the file without the approvers is not taken either, what the verifier says of that one is reported: no answer stays no answer, which is asked for again, and is
// never called a refusal; and a refusal is one.
func TestTheFileWithoutApproversDecidesWhatIsReported(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := captured(t, w, anApproval)
	st := judge(t, x, l)
	with, err := x.Store.File(ctx, st.File)
	if err != nil {
		t.Fatal(err)
	}
	refuses, crashes := words(`{"verdict":"refused","reason":"core"}`), func() ([]byte, error) { return nil, errors.New("crash of the bare file") }
	for name, c := range map[string]struct {
		with, bare answering
		other      bool
		says       string
		asked      int // for one answer: after a crash over the approvers it is asked about them twice
	}{
		"refused, then a crash": {sayings["it refuses"], crashes, false, "crash of the bare file", 2},
		"a crash, then refused": {sayings["it crashes"], refuses, true, `"core"`, 3},
		"two crashes":           {sayings["it crashes"], crashes, false, "crash of the bare file", 3},
	} {
		asked := 0
		v := verifier(func(file []byte) ([]byte, error) {
			if asked++; names(file) {
				return c.with()
			}
			return c.bare()
		})
		_, reread := x.Reread(ctx, v, l, with)
		_, recheck := x.Recheck(ctx, v, l, st)
		for what, err := range map[string]error{"read again": reread, "checked again": recheck} {
			if err == nil || errors.Is(err, ErrOther) != c.other || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
		if asked != 2*c.asked {
			t.Errorf("%s: %d questions for two answers", name, asked)
		}
		if _, err := x.Gate(ctx, v, l); err == nil {
			t.Error(name, ": the gate lets it pass")
		}
		if s, _ := x.Store.State(ctx, l.Key); (s.Hold == crashed) == c.other {
			t.Errorf("%s: held for %s", name, s.Hold)
		}
		set(t, x, l, st)
	}
}

// When the worker ends while the verifier runs, nothing more is asked, and nothing is said of the approvers.
func TestNobodyIsAskedAfterTheEnd(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := captured(t, w, anApproval)
	st := judge(t, x, l)
	with, _ := x.Store.File(ctx, st.File)
	for name, ask := range map[string]func(context.Context, Verifier) error{
		"read again":    func(ctx context.Context, v Verifier) error { _, err := x.Reread(ctx, v, l, with); return err },
		"checked again": func(ctx context.Context, v Verifier) error { _, err := x.Recheck(ctx, v, l, st); return err },
	} {
		running, stop := context.WithCancel(ctx)
		asked := 0
		err := ask(running, verifier(func(file []byte) ([]byte, error) {
			asked++
			stop()
			return nil, errors.New("killed")
		}))
		if err == nil || asked != 1 {
			t.Errorf("%s: %d questions, %v", name, asked, err)
		}
	}
}

// A row that lost the outcome which was told gets it back with the file that the verifier takes.
func TestARecallNamesTheFileThatWasTaken(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := captured(t, w, anApproval)
	st := judge(t, x, l)
	with, err := x.Store.File(ctx, st.File)
	if err != nil {
		t.Fatal(err)
	}
	bare, _ := unapproved(with)
	v := verifier(func(file []byte) ([]byte, error) {
		if names(file) {
			return nil, errors.New("it crashed")
		}
		return verifiedAs(l, st, file), nil
	})
	if _, err := x.Gate(ctx, v, l); err != nil { // so that it was told
		t.Fatal(err)
	}
	m := store.NewMemory() // of which nobody has asked, so only the file with approvers is there
	said, err := x.Store.Pushes(ctx, l.Key)
	if err != nil {
		t.Fatal(err)
	}
	var bodies [][]byte
	for _, p := range said {
		bodies = append(bodies, p.Body)
	}
	lost := store.State{Phase: store.Held, Hold: "log_gap"}
	if err := errors.Join(m.AddLeg(ctx, l), m.PutFile(ctx, st.File, with), m.SetState(ctx, l.Key, lost, bodies...)); err != nil {
		t.Fatal(err)
	}
	x.Store = m
	if err := x.recall(ctx, v, l, lost); err != nil {
		t.Fatal(err)
	}
	is, _ := m.State(ctx, l.Key)
	if file, err := m.File(ctx, is.File); err != nil || is.Evidence != st.Evidence || is.Hold != "log_gap" || !bytes.Equal(file, bare) {
		t.Fatalf("%+v %v", is, err)
	}
}

// What is taken is what was asked about, to the byte, whatever is done with the bytes that were given to the verifier.
func TestTheVerifierGetsBytesOfItsOwn(t *testing.T) {
	const file, bare = `{"additions":[{"kind":"authority"}],"core":{},"format":"zkev-file/1","segments":[]}`, `{"additions":[],"core":{},"format":"zkev-file/1","segments":[]}`
	for want, no := range map[string]error{file: nil, bare: errors.New("it crashed")} {
		given := []byte(file)
		taken, _, _, err := Taken(ctx, given, func(b []byte) (any, error) {
			with := names(b)
			clear(b)
			if with {
				return nil, no
			}
			return nil, nil
		})
		if err != nil || string(taken) != want || string(given) != file {
			t.Errorf("%s: %v", taken, err)
		}
	}
}

// The gate keeps no file that the verifier has not confirmed for this leg: the hash of a kept file is enough to be given it.
func TestTheGateKeepsNoFileOfAnotherOutcome(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := captured(t, w, anApproval)
	st := judge(t, x, l)
	with, err := x.Store.File(ctx, st.File)
	if err != nil {
		t.Fatal(err)
	}
	other := st
	other.Tx = "0x" + strings.Repeat("07", 32)
	if _, err := x.Gate(ctx, verifier(func(file []byte) ([]byte, error) { return verifiedAs(l, other, file), nil }), l); err == nil {
		t.Fatal("another outcome passes")
	}
	bare, _ := unapproved(with)
	if _, err := x.Store.File(ctx, evidence.Hash(bare)); !errors.Is(err, store.ErrAbsent) {
		t.Fatal("it is kept: ", err)
	}
}
