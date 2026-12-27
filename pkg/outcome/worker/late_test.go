package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// level gives what the report says of a kind of alarm: its level, or "" when there is none.
func level(t *testing.T, w *Worker, kind string) string {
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
			return x[0]
		}
	}
	return ""
}

// anIntent is a transaction with one leg, for tests that need no chain.
func anIntent() []byte {
	g := derivation.Leg{ChainID: big.NewInt(base), Kernel: [20]byte{0xab}, Kind: 1, PayloadHash: [32]byte{1}, Epoch: [32]byte{5}, NotBefore: 1797990000, NotAfter: 1797999000}
	add := func(to []byte, n byte, b []byte) []byte {
		return append(binary.AppendUvarint(append(to, n), uint64(len(b))), b...)
	}
	head := append(append(add(nil, 1, []byte("acc://p.acme/intents")), 2), bytes.Repeat([]byte{7}, 32)...)
	body := add([]byte{1, 5}, 2, add(add([]byte{1, 3}, 2, derivation.EncodeIndex([]derivation.Leg{g})), 2, []byte("payload")))
	return add(add(nil, 1, head), 2, body)
}

func alone(t *testing.T) (*Worker, *Chain, store.Leg) {
	t.Helper()
	at := time.Unix(1797300000, 0)
	w := &Worker{Store: store.NewMemory(), Now: func() time.Time { return at }, Log: t.Logf, Ends: map[uint64]string{base: store.Written}}
	c := &Chain{Chain: &chain.Chain{ID: base}}
	w.Chains = map[uint64]*Chain{base: c}
	l := legOf(t, anIntent(), cfdcTime, nil)
	if err := w.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	return w, c, l
}

func set(t *testing.T, w *Worker, l store.Leg, s store.State) {
	t.Helper()
	if err := w.Store.SetState(ctx, l.Key, s); err != nil {
		t.Fatal(err)
	}
}

func TestOutcomeLate(t *testing.T) {
	t.Parallel()
	built := store.State{Phase: store.Built, Status: "executed", Block: 100, Time: 5, Evidence: "0x01", File: "0x02"}
	with := func(edit func(*store.State)) store.State { s := built; edit(&s); return s }
	for name, x := range map[string]struct {
		is    store.State
		ends  string
		final uint64
		over  bool // the leg's window, on the chain
		want  string
	}{
		"built, and no entry":               {built, store.Written, 100, false, "urgent"},
		"its block is not final":            {built, store.Written, 99, false, ""},
		"built, and no more is to come":     {built, "", 100, false, ""},
		"verified, writing is closed":       {with(func(s *store.State) { s.Phase = store.Verified }), store.Verified, 100, false, ""},
		"verified, writing is open":         {with(func(s *store.State) { s.Phase = store.Verified }), store.Written, 100, false, "urgent"},
		"held for something else":           {with(func(s *store.State) { s.Phase, s.Hold = store.Held, "verifier_crashed" }), store.Verified, 100, false, "urgent"},
		"it waits for the committee":        {with(func(s *store.State) { s.Phase, s.Hold = store.Held, "awaiting_committee" }), store.Written, 100, false, ""},
		"open in its window":                {store.State{}, store.Written, 100, false, ""},
		"open, and its window is over":      {store.State{}, store.Written, 100, true, "urgent"},
		"a stranger's leg, and window over": {store.State{Phase: store.Held, Hold: "kernel_not_deployed"}, store.Written, 100, true, ""},
	} {
		w, c, l := alone(t)
		set(t, w, l, x.is)
		w.Ends[base], c.final = x.ends, x.final
		if x.over {
			c.finalTime = 1 << 40
		}
		look := func() {
			t.Helper()
			if err := w.late(ctx, c); err != nil {
				t.Fatal(name, err)
			}
		}
		look()
		later(w, 9*time.Minute)
		if look(); level(t, w, outcomeLate) != "" {
			t.Errorf("%s: an alarm after nine minutes", name)
		}
		later(w, 2*time.Minute)
		if look(); level(t, w, outcomeLate) != x.want {
			t.Errorf("%s: %q", name, level(t, w, outcomeLate))
		}
		// it comes, and the alarm ends
		set(t, w, l, with(func(s *store.State) { s.Phase, s.EntryTx, s.EntryHash = store.Written, "0x03", "0x04" }))
		if look(); level(t, w, outcomeLate) != "" {
			t.Errorf("%s: an alarm for a written leg", name)
		}
	}
}

func TestFinalityOverdue(t *testing.T) {
	t.Parallel()
	w, c, l := alone(t)
	has := false
	w.Level3 = func(context.Context, store.Leg, store.State) (bool, error) { return has, nil }
	began := w.now()
	set(t, w, l, store.State{Phase: store.Written, Status: "executed", Block: 100, Time: uint64(began.Unix()), EntryTx: "0x03", EntryHash: "0x04", Evidence: "0x01", File: "0x02"})
	look := func(after time.Duration, want string) {
		t.Helper()
		at := began.Add(after)
		w.Now = func() time.Time { return at }
		if err := w.finality(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got := level(t, w, finalityOverdue); got != want {
			t.Errorf("after %s: %q, not %q", after, got, want)
		}
	}
	look(1000*time.Hour, "") // nobody asked for it
	c.FinalityWithin = 10 * time.Hour
	look(9*time.Hour, "")
	look(11*time.Hour, "warn")
	look(21*time.Hour, "urgent")
	has = true
	look(22*time.Hour, "")
	has = false
	look(23*time.Hour, "urgent")
	w.Level3 = nil
	look(24*time.Hour, "urgent")
}

func TestPins(t *testing.T) {
	t.Parallel()
	w, _, _ := alone(t)
	var missing []string
	var fails error
	began := w.now()
	look := func(after time.Duration, want, unread string) {
		t.Helper()
		at := began.Add(after)
		w.Now = func() time.Time { return at }
		if err := w.pins(ctx, base, func(context.Context, uint64) ([]string, error) { return missing, fails }); err != nil {
			t.Fatal(err)
		}
		if a, b := level(t, w, notPinned), level(t, w, pinsUnread); a != want || b != unread {
			t.Errorf("after %s: %q and %q, not %q and %q", after, a, b, want, unread)
		}
	}
	look(0, "", "")
	missing = []string{"game_impl 0x01"}
	look(time.Hour, "warn", "")
	missing, fails = nil, errors.New("no node answers")
	look(2*time.Hour, "warn", "") // an error is not the end of it
	look(27*time.Hour, "warn", "warn")
	missing, fails = []string{"game_impl 0x01"}, nil
	look(28*time.Hour, "warn", "")
	missing = nil
	look(29*time.Hour, "", "")
}

func TestContradiction(t *testing.T) {
	t.Parallel()
	state := func(phase, evidence string) store.State {
		return store.State{Phase: phase, Evidence: evidence, Block: 7}
	}
	w, _, l := alone(t)
	step := func(was, is store.State, want string) store.State {
		t.Helper()
		out, err := w.weigh(ctx, l, was, is)
		if err != nil {
			t.Fatal(err)
		}
		if got := level(t, w, contradiction); got != want {
			t.Errorf("%+v to %+v: %q, not %q", was, is, got, want)
		}
		return out
	}
	step(store.State{}, state(store.Built, "0x01"), "")
	step(state(store.Held, "0x01"), state(store.Built, "0x01"), "")
	refused := state(store.Held, "0x09")
	refused.Refused = "an older version"
	if is := step(refused, state(store.Built, "0x01"), ""); is != state(store.Built, "0x01") {
		t.Errorf("what was refused is not built otherwise: %+v", is)
	}
	is := step(state(store.Held, "0x01"), state(store.Held, ""), "") // a look without an outcome takes nothing away
	if is != state(store.Held, "0x01") {
		t.Errorf("%+v", is)
	}
	is = step(state(store.Held, "0x01"), state(store.Open, ""), "") // nor does one by which the leg is open
	if is.Phase != store.Held || is.Hold != "log_gap" || is.Evidence != "0x01" {
		t.Errorf("%+v", is)
	}
	step(is, state(store.Built, "0x01"), "")
	if is = step(is, state(store.Built, "0x02"), "urgent"); is != state(store.Built, "0x01") {
		t.Errorf("the outcome told first does not stand: %+v", is)
	}
	if all, _ := w.Store.Alarms(ctx); len(all) != 1 || all[0].Kind != "contradiction:84532:7" {
		t.Errorf("%+v", all)
	}
}

// The round itself finds it: a leg that is built anew and comes out otherwise.
func TestContradictionInTheRound(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	s := judge(t, x, l)
	s.Phase, s.Hold, s.Retry = store.Held, store.Checking, 1
	set(t, x, l, s)
	if look(t, x, l); level(t, x, contradiction) != "" {
		t.Error("the same evidence is called another")
	}
	s.Evidence = common.Hash{9}.Hex()
	set(t, x, l, s)
	if look(t, x, l); level(t, x, contradiction) != "urgent" {
		t.Error("nobody hears of another evidence")
	}
}

type waits struct {
	store.Store
	pool  int64
	locks int
}

func (w *waits) Waits(context.Context) (int64, int, error) { return w.pool, w.locks, nil }

func TestDatabaseWaits(t *testing.T) {
	t.Parallel()
	w, _, _ := alone(t)
	s := &waits{Store: w.Store}
	w.Store = s
	look := func(pool, locks string) {
		t.Helper()
		if err := w.database(ctx); err != nil {
			t.Fatal(err)
		}
		if a, b := level(t, w, poolWaits), level(t, w, lockWaits); a != pool || b != locks {
			t.Errorf("%q %q, not %q %q", a, b, pool, locks)
		}
		later(w, time.Minute)
	}
	look("", "")
	for range 5 { // all the time, for less than five minutes
		s.pool, s.locks = s.pool+1, 2
		look("", "")
	}
	s.locks = 0 // the locks are free for a moment; for connections one still waits
	s.pool++
	look("urgent", "")
	s.locks = 1
	look("", "") // no more than before waited for a connection
	for range 4 {
		look("", "")
	}
	look("", "urgent")
}

// What the verifier refuses is in the report at once, and is urgent (ALERTS.md, "Evidence verification failed").
func TestRefusedEvidenceIsUrgent(t *testing.T) {
	t.Parallel()
	w, _, l := alone(t)
	if err := w.trouble(ctx, subject(l.Key), "evidence_refused:certificate", "x"); err != nil {
		t.Fatal(err)
	}
	if got := level(t, w, "evidence_refused"); got != "urgent" {
		t.Error(got)
	}
}
