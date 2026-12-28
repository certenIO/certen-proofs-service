package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// text gives what the report says of a kind of alarm, for a person.
func text(t *testing.T, w *Worker, kind string) string {
	t.Helper()
	raw, err := w.Report(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var r struct{ Alarms map[string][3]string }
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	for name, x := range r.Alarms {
		if strings.HasSuffix(name, ": "+kind) {
			return x[1]
		}
	}
	return ""
}

// calls counts how often somebody is called for a kind.
func calls(w *Worker, kind string) *int {
	n := new(int)
	w.Log = func(f string, a ...any) {
		if x := fmt.Sprintf(f, a...); strings.HasPrefix(x, "ALARM") && strings.Contains(x, ": "+kind) {
			*n++
		}
	}
	return n
}

func round(t *testing.T, x *Worker) {
	t.Helper()
	if err := x.round(ctx, x.Chains[base], budget); err != nil {
		t.Fatal(err)
	}
}

// By its real cause: the chain has decided the leg and nobody writes. The alarm says what a person needs, is one for the leg, does not call again after a
// restart, and ends when the entry is there, also while the chain says nothing.
func TestOutcomeLateInTheRound(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Ends = map[uint64]string{base: store.Written}
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	said := calls(x, outcomeLate)
	round(t, x)
	s, _ := x.Store.State(ctx, l.Key)
	if s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	later(x, 9*time.Minute)
	if round(t, x); text(t, x, outcomeLate) != "" {
		t.Fatal("after nine minutes")
	}
	later(x, 3*time.Minute)
	round(t, x)
	is := text(t, x, outcomeLate)
	for _, want := range []string{l.TxHash, "chain 84532", fmt.Sprintf("block %d decides it", s.Block), fmt.Sprintf("the final block is %d", x.Chains[base].final), "12 minutes"} {
		if !strings.Contains(is, want) {
			t.Errorf("%q does not say %q", is, want)
		}
	}
	if round(t, x); *said != 1 {
		t.Fatalf("%d calls", *said)
	}

	// Another program on the same store, at first with nodes that say nothing.
	y := w.worker(x.Store)
	y.Ends, y.Now = x.Ends, x.Now
	again := calls(y, outcomeLate)
	w.set(down(""))
	round(t, y)
	if level(t, y, outcomeLate) != "urgent" {
		t.Error("the alarm is gone, and nobody has written the entry")
	}
	w.set(nil)
	round(t, y)
	later(y, time.Hour)
	if round(t, y); level(t, y, outcomeLate) != "urgent" || *again != 0 {
		t.Errorf("%q, and %d calls after a restart", level(t, y, outcomeLate), *again)
	}
	w.set(down(""))
	s.Phase, s.EntryTx, s.EntryHash = store.Written, "0x03", "0x04"
	set(t, y, l, s)
	if round(t, y); level(t, y, outcomeLate) != "" {
		t.Error("the entry is written, and the alarm stays while the chain is silent")
	}
}

// Before the first answer of a chain nobody knows its final block, so nothing is over.
func TestOutcomeLateBeforeTheChainAnswers(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	set(t, w, l, store.State{Phase: store.Built, Status: "executed", Block: 100, Evidence: "0x01", File: "0x02"})
	c.final = 100
	said := calls(w, outcomeLate)
	for range 2 {
		if err := w.late(ctx, c); err != nil {
			t.Fatal(err)
		}
		later(w, 11*time.Minute)
	}
	for _, final := range []uint64{0, 101, 102} {
		c.final = final
		if err := w.late(ctx, c); err != nil {
			t.Fatal(err)
		}
		if level(t, w, outcomeLate) != "urgent" || *said != 1 {
			t.Errorf("final block %d: %q, %d calls", final, level(t, w, outcomeLate), *said)
		}
		later(w, 11*time.Minute)
	}
}

// Only its own alarm ends when the entry comes. That the outcome was corrected is for a person to end.
func TestOutcomeLateEndsNoOtherAlarm(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	s := store.State{Phase: store.Built, Status: "executed", Block: 100, Evidence: "0x01", File: "0x02"}
	set(t, w, l, s)
	c.final = 100
	for range 2 {
		if err := errors.Join(w.late(ctx, c), w.trouble(ctx, Outcome(l.Key), Corrected, "x"), w.trouble(ctx, subject(l.Key), "some_hold", "x")); err != nil {
			t.Fatal(err)
		}
		later(w, 11*time.Minute)
	}
	if level(t, w, outcomeLate) != "urgent" {
		t.Fatal("no alarm")
	}
	s.Phase, s.EntryTx, s.EntryHash = store.Written, "0x03", "0x04"
	set(t, w, l, s)
	if err := w.late(ctx, c); err != nil {
		t.Fatal(err)
	}
	if a, b, c := level(t, w, outcomeLate), level(t, w, Corrected), level(t, w, "some_hold"); a != "" || b != "urgent" || c != "urgent" {
		t.Errorf("%q %q %q", a, b, c)
	}
}

// Two legs in one block are two alarms, and each ends for itself.
func TestOutcomeLateOfTwoLegsInABlock(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	two := l
	two.TxHash = "0x" + strings.Repeat("cd", 32)
	if err := w.Store.AddLeg(ctx, two); err != nil {
		t.Fatal(err)
	}
	s := store.State{Phase: store.Built, Status: "executed", Block: 100, Evidence: "0x01", File: "0x02"}
	set(t, w, l, s)
	set(t, w, two, s)
	c.final = 100
	count := func(want int) {
		t.Helper()
		if err := w.late(ctx, c); err != nil {
			t.Fatal(err)
		}
		if all, _ := w.Store.Alarms(ctx); len(all) != want {
			t.Fatalf("%d alarms, not %d: %+v", len(all), want, all)
		}
	}
	count(0)
	later(w, 11*time.Minute)
	count(2)
	s.Phase, s.EntryTx, s.EntryHash = store.Written, "0x03", "0x04"
	set(t, w, l, s)
	count(1)
}

// Another program does not call again for an old leg, and the leg that nobody can say anything about hides no other.
func TestFinalityOverdueForAPerson(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	began := w.now()
	two := l
	two.TxHash = "0x" + strings.Repeat("cd", 32)
	if err := w.Store.AddLeg(ctx, two); err != nil {
		t.Fatal(err)
	}
	for _, x := range []store.Leg{l, two} {
		set(t, w, x, store.State{Phase: store.Written, Status: "executed", Block: 100, Time: uint64(began.Unix()), EntryTx: "0x03", EntryHash: "0x04", Evidence: "0x01", File: "0x02"})
	}
	c.FinalityWithin = 10 * time.Hour
	broken := errors.New("this row cannot be read")
	w.Level3 = func(_ context.Context, x store.Leg, _ store.State) (bool, error) {
		if x.Key == l.Key {
			return false, broken
		}
		return false, nil
	}
	said := calls(w, finalityOverdue)
	later(w, 11*time.Hour)
	if err := w.finality(ctx, c); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	is := text(t, w, finalityOverdue)
	for _, want := range []string{"finality_overdue:84532", two.TxHash, "11h", "10h"} {
		if !strings.Contains(is, want) {
			t.Errorf("%q does not say %q", is, want)
		}
	}
	w.Level3 = func(_ context.Context, x store.Leg, _ store.State) (bool, error) {
		if x.Key == l.Key {
			return false, broken
		}
		return true, nil
	}
	later(w, time.Hour)
	if err := w.finality(ctx, c); !errors.Is(err, broken) || level(t, w, finalityOverdue) != "warn" {
		t.Error("the alarm ended while nobody knows of one leg", err)
	}
	c.watched, w.Level3 = time.Time{}, nil // a restart
	if err := w.finality(ctx, c); err != nil || *said != 1 {
		t.Error(*said, err)
	}
}

// A corrected outcome has its own evidence, and its time begins when it was found.
func TestFinalityOfACorrectedOutcome(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	began := time.Now() // the store has the time of a line from the true clock
	w.Now = func() time.Time { return began }
	old := store.State{Phase: store.Written, Status: "executed", Block: 100, BlockHash: "0xa1", Time: uint64(began.Add(-30 * time.Hour).Unix()), EntryTx: "0x03", EntryHash: "0x04", Evidence: "0x01", File: "0x02"}
	set(t, w, l, old)
	now := store.State{Phase: store.Verified, Status: "not_executed", Block: 100, BlockHash: "0xa2", Time: old.Time, Evidence: "0x05", File: "0x06"}
	if err := errors.Join(w.Store.PutFile(ctx, now.File, []byte("x")), w.Store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: 100, Hash: "0xa1", Found: "0xa2"}),
		w.Store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: 100, Hash: "0xa2", State: &now})); err != nil {
		t.Fatal(err)
	}
	c.FinalityWithin = 10 * time.Hour
	for _, x := range []struct {
		after time.Duration
		want  string
	}{{time.Hour, ""}, {11 * time.Hour, "warn"}, {21 * time.Hour, "urgent"}} {
		at := began.Add(x.after)
		w.Now = func() time.Time { return at }
		if err := w.finality(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got := level(t, w, finalityOverdue); got != x.want {
			t.Errorf("%s after the correction: %q, not %q", x.after, got, x.want)
		}
	}
}

// The alarm names block, hash and evidence, so that a person ends this contradiction and no other one.
func TestAPersonEndsThisContradiction(t *testing.T) {
	t.Parallel()
	w, _, l := alone(t)
	state := func(phase, evidence, block string) store.State {
		return store.State{Phase: phase, Evidence: evidence, Block: 7, BlockHash: block}
	}
	step := func(evidence, block, other, want string) {
		t.Helper()
		if _, err := w.weigh(ctx, l, state(store.Held, evidence, block), state(store.Built, other, block)); err != nil {
			t.Fatal(err)
		}
		if got := level(t, w, contradiction); got != want {
			t.Errorf("%s and %s by %s: %q, not %q", evidence, other, block, got, want)
		}
	}
	end := func() {
		t.Helper()
		about, _, _ := strings.Cut(text(t, w, contradiction), ": ")
		if err := w.Store.CloseAlarm(ctx, about, "a", "seen", false); err != nil {
			t.Fatal(err)
		}
	}
	step("0x01", "0xa1", "0x03", "urgent")
	is := text(t, w, contradiction)
	for _, want := range []string{l.TxHash, "contradiction:84532:7", "0x01", "0x03", "0xa1", "evidence_holds"} {
		if !strings.Contains(is, want) {
			t.Errorf("%q does not say %q", is, want)
		}
	}
	said := calls(w, contradiction)
	step("0x01", "0xa1", "0x03", "urgent")
	if *said != 0 {
		t.Error("called twice for one contradiction")
	}
	end()
	step("0x01", "0xa1", "0x03", "") // the same builds do not call again
	step("0x01", "0xa1", "0x04", "urgent")
	end()
	step("0x01", "0xa2", "0x03", "urgent") // the chain has another block 7 now
}

// By its real cause: the separate verifier refuses the file of a leg (ALERTS.md section 6, "Evidence verification failed").
func TestARefusedFileIsUrgentInTheReport(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	judge(t, x, l)
	if level(t, x, "evidence_refused") != "" {
		t.Fatal("before anybody refused it")
	}
	if _, err := x.Gate(ctx, verifier(func([]byte) ([]byte, error) { return []byte(`{"verdict":"refused","reason":"addition_unused"}`), nil }), l); err == nil {
		t.Fatal("it is not refused")
	}
	raw, err := x.Report(ctx)
	if err != nil || !strings.Contains(string(raw), `"`+Subject(l.Key)+`: evidence_refused":["urgent","`+Subject(l.Key)+`: evidence_refused:addition_unused, since `) {
		t.Fatal(string(raw), err)
	}
}
