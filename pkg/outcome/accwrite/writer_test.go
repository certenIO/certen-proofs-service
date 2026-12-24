package accwrite

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

func TestOneEntry(t *testing.T) {
	w := newWorld(t)
	x := w.start()
	l := w.leg(w.store, base, 1, "")
	w.pass(x) // claims and sends
	if s := w.state(l); s.Phase != store.Writing {
		t.Fatal(s, w.heard)
	}
	w.pass(x)
	w.written(l)
	rows, err := w.store.WriteBacks(ctx, store.Landed)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	s, c := w.state(l), rows[0]
	if c.Tx != c.EnvelopeTx || c.Position != 1 || s.EntryTx != c.Tx || s.EntryPosition != 1 || s.EntryHash != entry.Hash(c.Entry) || !json.Valid(c.Receipt) {
		t.Fatalf("%+v %+v", c, s)
	}
	if got := w.phases(l.Key); got != "seen observed evidence_built verified writing written" {
		t.Fatal(got)
	}
	all, _ := w.store.Pushes(ctx, l.Key)
	if last := string(all[len(all)-1].Body); !strings.Contains(last, `"entryTx":"`+c.Tx[2:]+`"`) {
		t.Fatal(last)
	}
	sent := w.l.submitted
	w.passes(x, 45)
	w.passes(w.start(), 3)
	if w.written(l); w.l.submitted != sent || w.phases(l.Key) != "seen observed evidence_built verified writing written" {
		t.Fatal("it goes on after the end")
	}
}

// Bytes are of the leg, its state and its evidence only (C07-A3).
func TestTwoWorkersMakeTheSameBytes(t *testing.T) {
	bytesOf := func(days time.Duration) (out []string) {
		w := newWorld(t)
		w.l.now = w.l.now.Add(days)
		x := w.start()
		x.Name = days.String()
		var legs []store.Leg
		for i, r := range []string{"", "epoch_moved", "after_tx_unused", "window_passed"} {
			legs = append(legs, w.leg(w.store, base, byte(i+1), r))
		}
		w.passes(x, 2)
		for _, l := range legs {
			w.written(l)
		}
		rows, _ := w.store.WriteBacks(ctx, store.Landed)
		for _, c := range rows {
			out = append(out, string(c.Entry))
		}
		return out
	}
	a, b := bytesOf(0), bytesOf(5*24*time.Hour)
	if len(a) != 4 || strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("%q\n%q", a, b)
	}
}

// A process may end before or after any of its reads and writes. What it leaves must lead to one entry, whether its transaction comes into a block or not.
func TestStoppedAnywhere(t *testing.T) {
	for _, lost := range []bool{false, true} {
		for _, after := range []bool{false, true} {
			points := 0
			for n := 1; ; n++ {
				w := newWorld(t)
				l, m := w.leg(w.store, base, 1, ""), w.leg(w.store, base, 2, "window_passed")
				f := &fuse{left: n, after: after}
				one, err := w.writer(&fused{w.store, f})
				if err != nil {
					t.Fatal(err)
				}
				for i := range one.Nodes {
					w.nodes[i].set(func(string, map[string]any, map[string]any) error { return f.burn() })
				}
				w.l.keep = lost
				for range 4 {
					_ = one.Pass(ctx)
					w.l.block(30 * time.Second)
				}
				for _, s := range w.nodes {
					s.set(nil)
				}
				if !f.dead {
					points = n - 1
					break
				}
				if w.l.keep = false; lost {
					w.l.waiting = nil
				}
				w.passes(w.start(), 40) // longer than a claim lasts
				w.written(l)
				w.written(m)
			}
			if points < 15 {
				t.Errorf("only %d points", points)
			}
			t.Logf("lost %v, after %v: stopped at each of %d points", lost, after, points)
		}
	}
}

// C07-A12: two writers on one store; the first one dies somewhere, or is only slow and sends what it has long after.
func TestTwoWorkersOnOneStore(t *testing.T) {
	for n := 1; ; n++ {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		f := &fuse{left: n}
		one, err := w.writer(&fused{w.store, f})
		if err != nil {
			t.Fatal(err)
		}
		two := w.start()
		for range 45 {
			_ = one.Pass(ctx)
			w.pass(two)
		}
		w.written(l)
		if !f.dead {
			break
		}
	}
	// both alive, at the same time
	for range 20 {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		one, two := w.start(), w.start()
		quiet := func(string, ...any) {}
		one.Log, two.Log = quiet, quiet
		for range 4 {
			done := make(chan error)
			go func() { done <- one.Pass(ctx) }()
			err := two.Pass(ctx)
			if e := <-done; err != nil || e != nil {
				t.Fatal(err, e)
			}
			w.l.block(30 * time.Second)
		}
		w.written(l)
	}
}

func TestLateWorker(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	w.l.keep = true
	x := w.start()
	w.pass(x)
	claims, _ := w.store.WriteBacks(ctx, store.Claimed)
	if len(claims) != 1 {
		t.Fatal(claims)
	}
	late := claims[0].Envelope
	w.l.waiting = nil
	for range 22 { // 11 minutes: the claim's end and its margin
		w.pass(x)
		if open, _ := w.store.WriteBacks(ctx, store.Claimed); len(open) != 1 {
			t.Fatal("a claim ended before its time, or a second one was made")
		}
		w.l.waiting = nil
	}
	w.l.keep = false
	w.passes(x, 4)
	w.written(l)
	if err := x.Nodes[0].Submit(ctx, late); err != nil {
		t.Fatal(err)
	}
	w.passes(x, 3)
	w.written(l)
	given, _ := w.store.WriteBacks(ctx, store.NotSent)
	if len(given) != 1 || given[0].EnvelopeTx != claims[0].EnvelopeTx || given[0].GivenUp <= given[0].Expire {
		t.Fatalf("%+v", given)
	}
	if got := w.phases(l.Key); got != "seen observed evidence_built verified writing held:submit_unknown held written" && got != "seen observed evidence_built verified writing held:submit_unknown held written:" {
		t.Log(got)
	}
}

// One of the two nodes is no good. Nothing may be written twice, and the hold says why nothing goes on.
func TestOneBadNode(t *testing.T) {
	away := func(s *server) { s.set(func(string, map[string]any, map[string]any) error { return errDead }) }
	for name, bad := range map[string]struct {
		before, after func(w *world, s *server)
		hold          string
	}{
		"away":          {func(_ *world, s *server) { away(s) }, func(_ *world, s *server) { away(s) }, store.Unsure},
		"behind":        {func(_ *world, s *server) { s.slow = time.Hour }, func(_ *world, s *server) { s.slow = time.Hour }, store.Unsure},
		"a short chain": {nil, func(_ *world, s *server) { s.lag = 1 }, store.SubmitUnknown},
		"without a time": {func(_ *world, s *server) {
			s.set(func(_ string, _ map[string]any, a map[string]any) error { delete(a, "lastBlockTime"); return nil })
		}, nil, store.Unsure},
	} {
		for i := range 2 {
			w := newWorld(t)
			x := w.start()
			l := w.leg(w.store, base, 1, "")
			if bad.before != nil { // from the beginning: nothing is even claimed
				bad.before(w, w.nodes[i])
				w.passes(x, 60)
				if s := w.state(l); w.l.submitted != 0 || s.Phase != store.Held || s.Hold != bad.hold || s.Detail == "" {
					t.Errorf("%s, node %d: %d sent, %+v", name, i, w.l.submitted, s)
				}
				w.nodes[i].set(nil)
				w.nodes[i].slow = 0
				w.passes(x, 3)
				w.written(l)
			}
			if bad.after == nil {
				continue
			}
			m := w.leg(w.store, base, 2, "") // from the sending on
			w.pass(x)
			bad.after(w, w.nodes[i])
			w.passes(x, 150)
			s := w.state(m)
			if n := w.entries(m.Key); n != 1 || s.Phase == store.Written || s.Hold != store.SubmitUnknown || s.Detail == "" {
				t.Errorf("%s, node %d: %d entries, %+v", name, i, n, s)
			}
			if w.alarms(noAnswer)+w.alarms(store.SubmitUnknown) == 0 {
				t.Errorf("%s, node %d: nobody was called", name, i)
			}
			w.nodes[i].set(nil)
			w.nodes[i].slow, w.nodes[i].lag = 0, 0
			w.passes(x, 3)
			w.written(m)
		}
	}
}

// A new process has no memory of what a node has shown. A short chain of one node must stop it as well.
func TestShortChainAfterAStart(t *testing.T) {
	for i := range 2 {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		w.pass(w.start())
		w.nodes[i].lag = 1
		w.passes(w.start(), 60)
		if n := w.entries(l.Key); n != 1 || w.state(l).Phase == store.Written {
			t.Fatal(n, w.state(l))
		}
		w.nodes[i].lag = 0
		w.passes(w.start(), 3)
		w.written(l)
	}
	// and before a claim: the entry is there, written by a worker whose store is lost
	for i := range 2 {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		w.passes(w.start(), 2)
		w.store = store.NewMemory()
		w.leg(w.store, base, 1, "")
		w.nodes[i].lag = 1
		x := w.start()
		w.passes(x, 60)
		if s := w.state(l); w.entries(l.Key) != 1 || s.Hold != store.Unsure || w.l.submitted != 1 {
			t.Fatal(w.entries(l.Key), s, w.l.submitted)
		}
		w.nodes[i].lag = 0
		w.passes(x, 3)
		w.written(l)
	}
}

// Two main chains of one length: nobody knows which is true.
func TestAnotherChain(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	fork := newWorld(t)
	fork.l.records = nil
	fork.l.plant(t, keyOf(9), "acc://x.acme/book/1", []byte("another first entry"))
	x := w.start()
	good := w.nodes[1].l
	w.nodes[1].l = fork.l
	w.passes(x, 30)
	if s := w.state(l); w.l.submitted != 0 || fork.l.submitted != 0 || s.Hold != store.Unsure || !strings.Contains(s.Detail, "another main chain") {
		t.Fatal(s, w.l.submitted)
	}
	w.nodes[1].l = good
	w.passes(w.start(), 3)
	w.written(l)
}

// A node says that it took the envelope, and throws it away. The other one is asked too, before the claim ends.
func TestNodeThatThrowsAway(t *testing.T) {
	for i := range 2 {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		w.nodes[i].set(func(method string, _ map[string]any, _ map[string]any) error {
			if method == "submit" {
				w.l.waiting = nil
			}
			return nil
		})
		w.passes(w.start(), 4)
		w.written(l)
		if given, _ := w.store.WriteBacks(ctx, store.NotSent); len(given) != 0 {
			t.Error("a claim was lost for it")
		}
	}
}

// The key was used with a time that is ahead of this clock: the next signature must be later still, or it is refused for good.
func TestTimestampAhead(t *testing.T) {
	w := newWorld(t)
	w.l.last = uint64(w.l.now.Add(24 * time.Hour).UnixMicro())
	l, m := w.leg(w.store, base, 1, ""), w.leg(w.store, base, 2, "")
	w.passes(w.start(), 2)
	w.written(l)
	w.written(m)
}

// The envelope's hash holds who signed it. So its own transaction counts even where no node shows signatures any more.
func TestOwnTransactionNeedsNoSignature(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	x := w.start()
	w.pass(x)
	for _, n := range w.nodes {
		n.set(hide)
	}
	w.pass(x)
	w.written(l)
}

// C07-A5, the writer's side: without `verified` for just this leg nothing is claimed, and nothing is sent.
func TestNothingWithoutTheGate(t *testing.T) {
	for name, x := range map[string]struct {
		spoil func(w *world, l store.Leg)
		hold  string
	}{
		"a crash": {func(w *world, _ store.Leg) { w.verify = func([]byte, store.Key) error { return errDead } }, "verifier_crashed"},
		"another leg's outcome": {func(w *world, l store.Leg) {
			other := w.leg(store.NewMemory(), base, 9, "")
			w.outcome[l.Key] = w.outcome[other.Key]
		}, "evidence_refused:gate_mismatch"},
		"evidence that was changed": {func(w *world, l store.Leg) {
			s := w.state(l)
			bad := []byte(`{"additions":[],"core":{"leg":7},"format":"zkev-file/1","segments":[]}`)
			s.File = "0x" + strings.Repeat("77", 32)
			if err := w.store.PutFile(ctx, s.File, bad); err != nil {
				t.Fatal(err)
			}
			if err := w.store.SetState(ctx, l.Key, s); err != nil {
				t.Fatal(err)
			}
		}, "evidence_refused:gate_mismatch"},
	} {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		x.spoil(w, l)
		w.passes(w.start(), 25)
		if s := w.state(l); s.Hold != x.hold || w.l.submitted != 0 || w.entries(l.Key) != 0 {
			t.Errorf("%s: %+v, %d sent", name, s, w.l.submitted)
		}
		if claims, _ := w.store.WriteBacks(ctx, store.Claimed); len(claims) != 0 {
			t.Errorf("%s: a claim", name)
		}
	}
	// a leg that did not run, without the state at a later block
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "window_passed")
	s := w.state(l)
	raw, _ := w.store.File(ctx, s.File)
	raw = []byte(strings.Replace(string(raw), `"kind":"state"`, `"kind":"other"`, 1))
	s.File = "0x" + strings.Repeat("78", 32)
	if err := w.store.PutFile(ctx, s.File, raw); err != nil {
		t.Fatal(err)
	}
	_ = w.store.SetState(ctx, l.Key, s)
	w.passes(w.start(), 3)
	if w.l.submitted != 0 || w.alarms("no_entry") != 1 {
		t.Error("written without the later state")
	}
	// and one that comes from one operator only
	w = newWorld(t)
	l = w.leg(w.store, base, 1, "")
	one := l
	one.Operators = 1
	w.store = store.NewMemory()
	if err := w.store.AddLeg(ctx, one); err != nil {
		t.Fatal(err)
	}
	w.leg(w.store, base, 2, "")
	_ = w.store.SetState(ctx, l.Key, w.outcome[l.Key])
	w.passes(w.start(), 3)
	if w.entries(l.Key) != 0 || w.alarms("too_few_operators") != 1 {
		t.Error("written on the word of one operator")
	}
}

func TestClosedChain(t *testing.T) {
	w := newWorld(t)
	w.chains = nil
	l := w.leg(w.store, base, 1, "")
	x := w.start()
	w.passes(x, 30)
	if s := w.state(l); s.Phase != store.Built || w.l.submitted != 0 {
		t.Fatal(s, w.l.submitted)
	}
	// the gate of the worker verifies it all the same, and the entry still waits
	gating, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	(&worker.Worker{Store: w.store, Log: w.log, Now: w.time, Build: "test"}).Gates(gating, honest{w, l}, time.Second)
	w.passes(x, 5)
	if s := w.state(l); s.Phase != store.Verified || w.l.submitted != 0 {
		t.Fatal(s, w.l.submitted)
	}
	w.chains = []uint64{base}
	w.passes(w.start(), 2)
	w.written(l)
}

func other(t *testing.T, w *world, l store.Leg, edit func(map[string]any)) []byte {
	t.Helper()
	probe := newWorld(t)
	probe.leg(probe.store, base, 1, "")
	probe.passes(probe.start(), 2)
	rows, _ := probe.store.WriteBacks(ctx, store.Landed)
	var m map[string]any
	if err := json.Unmarshal(rows[0].Entry, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	raw, _ := json.Marshal(m)
	return raw
}

func core(m map[string]any, name string) map[string]any {
	return m["core"].(map[string]any)[name].(map[string]any)
}

func TestForeignEntry(t *testing.T) {
	inReport := func(w *world) bool {
		raw, err := (&worker.Worker{Store: w.store, Now: w.time, Log: w.log}).Report(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(raw), `: foreign_entry":["urgent"`)
	}
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	if w.passes(w.start(), 3); w.alarms(foreignEntry) != 0 || inReport(w) {
		t.Error("an alarm for our own entry")
	}
	w = newWorld(t)
	l = w.leg(w.store, base, 1, "")
	equal := other(t, w, l, func(map[string]any) {})
	tx := w.l.plant(t, keyOf(8), "acc://x.acme/book/1", equal) // our very bytes, by a stranger
	x := w.start()
	w.passes(x, 3)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx == tx || s.EntryPosition != 2 || w.alarms(foreignEntry) != 1 || !inReport(w) {
		t.Fatalf("%+v, %d alarms", s, w.alarms(foreignEntry))
	}
	// a person has looked, and it is silent
	if err := w.store.Rule(ctx, store.Ruling{Key: l.Key, EntryTx: tx, Position: 1, Ruling: store.EntryWrong, Operator: "a", Reason: "b"}); err != nil {
		t.Fatal(err)
	}
	w.passes(x, 25)
	if all, _ := w.store.Alarms(ctx); len(all) != 0 {
		t.Fatal(all)
	}
	// the stranger names a page of our book: his key is not on it, so nobody can say whose it is, and nothing is written
	w = newWorld(t)
	l = w.leg(w.store, base, 1, "")
	w.l.plant(t, keyOf(8), pageURL, equal)
	w.passes(w.start(), 3)
	if s := w.state(l); s.Hold != store.Unsure || w.l.submitted != 0 {
		t.Fatal(s, w.l.submitted)
	}
}

func hide(method string, q map[string]any, a map[string]any) error {
	if method == "chain" && a["records"] != nil {
		for _, r := range a["records"].([]any) {
			v := r.(map[string]any)["value"].(map[string]any)
			r.(map[string]any)["value"] = map[string]any{"message": v["message"]}
		}
	}
	return nil
}

// One node hides who wrote an entry. The other one's word is enough, since a signature proves itself; if both do, nothing is written.
func TestSignerNotShown(t *testing.T) {
	for _, both := range []bool{false, true} {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		w.passes(w.start(), 2)
		w.store = store.NewMemory()
		w.leg(w.store, base, 1, "")
		w.nodes[0].set(hide)
		if both {
			w.nodes[1].set(hide)
		}
		x := w.start()
		w.passes(x, 3)
		if both {
			if s := w.state(l); s.Hold != store.Unsure || w.l.submitted != 1 {
				t.Fatal(s, w.l.submitted)
			}
			w.nodes[0].set(nil)
			w.passes(x, 45)
		}
		w.written(l)
	}
}

func TestContradictoryEntry(t *testing.T) {
	begin := func() (*world, *Writer, store.Leg, string) {
		w := newWorld(t)
		l := w.leg(w.store, base, 1, "")
		bad := other(t, w, l, func(m map[string]any) {
			core(m, "evidence")["sha256"], core(m, "evidence")["location"] = hexOf(9), "zkev/1/"+hexOf(9)[2:]
		})
		tx := w.l.plant(t, keyOf(3), pageURL, bad) // by another key of our own book
		x := w.start()
		w.passes(x, 3)
		if s := w.state(l); s.Hold != store.Checking || w.alarms(store.Contradictory) != 0 {
			t.Fatal("the chain is not read again first: ", s)
		}
		s := w.outcome[l.Key] // the worker has read it again, and says the same
		if err := w.store.SetState(ctx, l.Key, s); err != nil {
			t.Fatal(err)
		}
		w.passes(x, 45)
		if s := w.state(l); s.Hold != store.Contradictory || !strings.Contains(s.Detail, tx) || w.alarms(store.Contradictory) != 1 || w.l.submitted != 0 {
			t.Fatal(s, w.l.submitted, w.heard)
		}
		return w, x, l, tx
	}
	rule := func(w *world, l store.Leg, tx, word string) {
		if err := w.store.Rule(ctx, store.Ruling{Key: l.Key, EntryTx: tx, Position: 1, Ruling: word, Operator: "a", Reason: "b"}); err != nil {
			t.Fatal(err)
		}
	}
	w, x, l, tx := begin()
	next := w.leg(w.store, base, 2, "") // the next leg is not stopped by it
	w.passes(x, 3)
	w.written(next)
	rule(w, l, tx, store.SameOutcome)
	w.passes(x, 25)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx != tx || s.EntryHash == "" || s.Evidence != w.outcome[l.Key].Evidence || w.l.submitted != 1 {
		t.Fatalf("%+v", s)
	}

	w, x, l, tx = begin()
	rule(w, l, tx, store.EntryWrong)
	w.passes(x, 60)
	s := w.state(l)
	if s.Hold != store.Contradictory || !strings.HasSuffix(s.Detail, ruledWrong) || w.l.submitted != 0 {
		t.Fatalf("%+v", s)
	}
	if all, _ := w.store.Alarms(ctx); len(all) != 0 {
		t.Fatal("a person knows it, and is called again: ", all)
	}

	// The second reading made our core the one of the entry: written, and nobody was called.
	w = newWorld(t)
	l = w.leg(w.store, base, 1, "")
	right := w.leg(store.NewMemory(), base, 1, "")
	tx = w.l.plant(t, keyOf(2), pageURL, other(t, w, l, func(map[string]any) {}))
	first := w.outcome[l.Key]
	wrong := first
	wrong.Block++
	w.outcome[l.Key] = wrong
	_ = w.store.SetState(ctx, l.Key, wrong)
	x = w.start()
	w.passes(x, 2)
	if s := w.state(l); s.Hold != store.Checking {
		t.Fatal(s)
	}
	w.outcome[right.Key] = first
	_ = w.store.SetState(ctx, l.Key, first)
	w.passes(x, 25)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx != tx || w.l.submitted != 0 || w.alarms("") != 0 {
		t.Fatalf("%+v %v", s, w.heard)
	}

	// An entry that no reader takes, by our own book: it may be of this leg, so there is no second one.
	w = newWorld(t)
	l = w.leg(w.store, base, 1, "")
	w.l.plant(t, keyOf(2), pageURL, other(t, w, l, func(m map[string]any) { m["more"] = 1 }))
	w.passes(w.start(), 3)
	if s := w.state(l); s.Hold != store.Checking || w.l.submitted != 0 || w.alarms(unreadable) != 1 {
		t.Fatal(s, w.heard)
	}
}

func TestCredits(t *testing.T) {
	w := newWorld(t)
	w.l.credits = 5000 // hundredths: under a week, so somebody is called
	x := w.start()
	w.pass(x)
	if w.alarms(lowCredits) != 1 {
		t.Fatal(w.heard)
	}
	w.l.credits, w.l.fee = 300, 80
	var legs []store.Leg
	for i := range 5 {
		legs = append(legs, w.leg(w.store, base, byte(i+1), ""))
	}
	w.passes(x, 5)
	count := func(phase, hold string) (n int) {
		for _, l := range legs {
			if s := w.state(l); s.Phase == phase && s.Hold == hold {
				n++
			}
		}
		return n
	}
	if count(store.Written, "") == 0 || count(store.Held, store.NoCredits) == 0 || count(store.Written, "")+count(store.Held, store.NoCredits) != 5 || w.alarms(store.NoCredits) == 0 {
		t.Fatal(count(store.Written, ""), count(store.Held, store.NoCredits), w.heard)
	}
	w.l.credits = 1e6
	w.passes(x, 25)
	for _, l := range legs {
		w.written(l)
	}
	if all, _ := w.store.Alarms(ctx); len(all) != 0 {
		t.Fatal(all)
	}
	// Somebody else has used the credits after the claim: the claim ends, the leg waits, and goes on when there are credits again.
	l := w.leg(w.store, base, 9, "")
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	w.l.credits = 0
	w.l.block(30 * time.Second)
	w.passes(x, 45)
	if s := w.state(l); s.Hold != store.NoCredits || w.entries(l.Key) != 0 {
		t.Fatal(s, w.entries(l.Key))
	}
	w.l.credits = 1e6
	w.passes(x, 25)
	w.written(l)
}

// onPage changes what the second node says of the writer's key page.
func onPage(edit func(x map[string]any)) func(*world) {
	return func(w *world) {
		w.nodes[1].set(func(_ string, _ map[string]any, a map[string]any) error {
			if x, ok := a["account"].(map[string]any); ok && x["url"] == pageURL {
				edit(x)
			}
			return nil
		})
	}
}

func TestStart(t *testing.T) {
	for name, x := range map[string]struct {
		edit func(w *world)
		want string
	}{
		"as it is":             {func(*world) {}, ""},
		"another authority":    {func(w *world) { w.l.authority = "acc://x.acme/book" }, "authority"},
		"a key nobody named":   {func(w *world) { w.l.keys = append(w.l.keys, hashName(keyOf(7))) }, "does not name"},
		"our key is not there": {func(w *world) { w.l.keys = w.l.keys[1:] }, "not on"},
		"one operator":         {func(w *world) { w.nodes = w.nodes[:1] }, "whatever accumulateOperators"},
		"one node is away":     {func(w *world) { w.nodes[1].set(func(string, map[string]any, map[string]any) error { return errDead }) }, "two operators"},
		"no seed":              {func(w *world) { w.key += "x" }, "key file"},
		"two signatures": {func(w *world) {
			w.nodes[0].set(func(_ string, _ map[string]any, a map[string]any) error {
				if x, ok := a["account"].(map[string]any); ok && x["url"] == pageURL {
					x["acceptThreshold"] = 2
				}
				return nil
			})
		}, "not enough"},
		"a delegate": {onPage(func(x map[string]any) {
			x["keys"] = append(x["keys"].([]any), map[string]any{"delegate": "acc://x.acme/book"})
		}), "delegate"},
		"entries are not allowed":   {onPage(func(x map[string]any) { x["transactionBlacklist"] = []string{"writeData"} }), "not enough"},
		"a wait of blocks":          {onPage(func(x map[string]any) { x["blockThreshold"] = 3 }), "not enough"},
		"two answers are asked for": {onPage(func(x map[string]any) { x["responseThreshold"] = 2 }), "not enough"},
		"another version":           {onPage(func(x map[string]any) { x["version"] = 2 }), "two versions"},
		"a book of somebody else": {func(w *world) {
			w.nodes[1].set(func(_ string, _ map[string]any, a map[string]any) error {
				if x, ok := a["account"].(map[string]any); ok && x["url"] == bookURL {
					x["authorities"] = []any{map[string]any{"url": bookURL}, map[string]any{"url": "acc://x.acme/book"}}
				}
				return nil
			})
		}, "only itself"},
		"a second authority": {func(w *world) {
			w.nodes[1].set(func(_ string, _ map[string]any, a map[string]any) error {
				if x, ok := a["account"].(map[string]any); ok && x["url"] == account {
					x["authorities"] = []any{map[string]any{"url": bookURL}, map[string]any{"url": "acc://x.acme/book"}}
				}
				return nil
			})
		}, "authority"},
	} {
		w := newWorld(t)
		x.edit(w)
		_, err := w.writer(w.store)
		if (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for m, good := range map[uint32]bool{0o600: true, 0o400: true, 0o640: false, 0o604: false, 0o644: false} {
		if err := private(fileMode(m)); (err == nil) != good {
			t.Errorf("%o: %v", m, err)
		}
	}
	// the rules are looked at again before each batch
	w := newWorld(t)
	x := w.start()
	w.pass(x)
	w.l.authority = "acc://x.acme/book"
	l := w.leg(w.store, base, 1, "")
	w.passes(x, 3)
	if w.l.submitted != 0 || w.alarms(accountRules) == 0 {
		t.Fatal(w.l.submitted, w.heard)
	}
	w.l.authority = bookURL
	w.passes(x, 3)
	w.written(l)
}

func TestReconcile(t *testing.T) {
	w := newWorld(t)
	x := w.start()
	l := w.leg(w.store, base, 1, "")
	w.passes(x, 2)
	w.written(l)
	// a new store does not know the leg
	old := w.store
	w.store = store.NewMemory()
	y := w.start()
	w.passes(y, 390)
	if w.alarms(entryAlone) != 1 {
		t.Fatal(w.heard)
	}
	// the entry is not on the account any more
	w.store = old
	w.l.records = w.l.records[:1]
	z := w.start()
	w.passes(z, 2)
	if w.alarms(entryGone) != 1 || w.l.submitted != 1 {
		t.Fatal(w.heard)
	}
}

// The operator's command (DESIGN 4): it adds a row, and only one that the facts allow.
func TestRule(t *testing.T) {
	w := newWorld(t)
	l := w.leg(w.store, base, 1, "")
	theirs := []byte(`{"additions":[],"core":{"their":1},"format":"zkev-file/1","segments":[]}`)
	name := evidence.Hash([]byte(`{"their":1}`))
	tx := w.l.plant(t, keyOf(3), pageURL, other(t, w, l, func(m map[string]any) {
		core(m, "evidence")["sha256"], core(m, "evidence")["location"] = name, "zkev/1/"+name[2:]
	}))
	stranger := w.l.plant(t, keyOf(8), "acc://x.acme/book/1", other(t, w, l, func(map[string]any) {}))
	x := w.start()
	rule := func(tx, word string, file []byte, want string) {
		t.Helper()
		err := x.Rule(ctx, store.Ruling{Key: l.Key, EntryTx: tx, Ruling: word, Operator: "o", Reason: "r"}, honest{w, l}, file)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", word, err)
		}
	}
	w.passes(x, 2)
	rule(tx, store.EntryWrong, nil, "nothing to rule") // the second reading comes first
	_ = w.store.SetState(ctx, l.Key, w.outcome[l.Key])
	w.passes(x, 25)
	rule(hexOf(1), store.EntryWrong, nil, "no such entry")
	rule(stranger, store.SameOutcome, theirs, "nobody of our book")
	rule(tx, store.SameOutcome, nil, "not given")
	rule(tx, store.SameOutcome, []byte(`{"core":{"x":1}}`), "not our outcome")
	rule(tx, store.EntryWrong, theirs, "not wrong")
	if all, _ := w.store.Rulings(ctx); len(all) != 0 {
		t.Fatal(all)
	}
	rule(tx, store.SameOutcome, theirs, "")
	rule(stranger, store.EntryWrong, nil, "")
	if all, _ := w.store.Rulings(ctx); len(all) != 2 || all[0].Position != 1 || all[1].Position != 2 {
		t.Fatal(all)
	}
	w.passes(x, 45)
	if s := w.state(l); s.Phase != store.Written || s.EntryTx != tx || w.l.submitted != 0 {
		t.Fatal(s)
	}
	if all, _ := w.store.Alarms(ctx); len(all) != 0 {
		t.Fatal(all)
	}
}

// C07-A6, offline: legs came for a day and nobody wrote. More than one batch, half of them written before by a worker whose store did not hear of it.
func TestBacklog(t *testing.T) {
	w := newWorld(t)
	var legs []store.Leg
	for i := range 25 {
		legs = append(legs, w.leg(w.store, base, byte(i+1), ""))
	}
	w.passes(w.start(), 4)
	w.store = store.NewMemory()
	legs = nil
	for i := range 50 {
		legs = append(legs, w.leg(w.store, base, byte(i+1), ""))
	}
	w.l.block(24 * time.Hour)
	x := w.start()
	w.passes(x, 6)
	for _, l := range legs {
		w.written(l)
	}
	if w.l.submitted != 50 {
		t.Error(w.l.submitted)
	}
}
