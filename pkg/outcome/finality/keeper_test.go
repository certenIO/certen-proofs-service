package finality

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// world is a chain of empty blocks, a library whose proofs are words, and a separate verifier that reads them.
type world struct {
	clock  sync.Mutex // of now
	mu     sync.Mutex
	t      *testing.T
	store  *store.Memory
	now    time.Time
	levels []lift.Level
	open   map[lift.Level]bool // what the chain allows by now
	eta    time.Time
	made   map[string]int
	asked  int
	blocks []uint64
	refuse bool   // the separate verifier does not believe the proofs
	reason string // of a wait
	broken error  // Make gives it
	leg    store.Leg
	is     store.State
	own    []byte
	row    *store.State // of the leg, when is and own are those of a corrected outcome
}

func header(n uint64) *types.Header {
	return &types.Header{Number: new(big.Int).SetUint64(n), Difficulty: new(big.Int)}
}

func word(b lift.BlockRef, l lift.Level) []byte {
	return fmt.Appendf(nil, "%d %x %d", b.Number, b.Hash, l)
}

func (w *world) Levels(uint64) []lift.Level { return w.levels }
func (w *world) Judge(b lift.BlockRef, l lift.Level, raw []byte) error {
	if !bytes.Equal(raw, word(b, l)) {
		return errors.New("it proves another thing")
	}
	return nil
}
func (w *world) Make(_ context.Context, h *types.Header, b lift.BlockRef, l lift.Level) ([]byte, *lift.PendingState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.made[fmt.Sprint(b.Number, "/", uint8(l))]++
	if h.Hash() != b.Hash || len(b.HeaderRLP) == 0 {
		w.t.Error("a block without its header")
	}
	if w.broken != nil {
		return nil, nil, w.broken
	}
	if !w.open[l] {
		return nil, &lift.PendingState{Chain: b.Chain, NextLevel: l, Reason: cmp.Or(w.reason, "not_yet"), ETA: w.eta}, nil
	}
	return word(b, l), nil, nil
}

func (w *world) rests(_ context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
	w.asked++
	_, _, final, err := open(file, s.Evidence)
	if err != nil || l.Key != w.leg.Key {
		w.t.Fatal(err, l)
	}
	var out []worker.Rests
	for _, n := range w.blocks {
		r := worker.Rests{Role: "a block", Number: fmt.Sprint(n), Hash: header(n).Hash().Hex(), Basis: "caller", Level: 1}
		for _, a := range final {
			if a.Block == r.Hash && !w.refuse {
				r.Basis, r.Level = "finality", max(r.Level, a.Level)
			}
		}
		out = append(out, r)
	}
	for _, a := range final {
		if !slices.ContainsFunc(out, func(r worker.Rests) bool { return r.Hash == a.Block }) {
			return nil, fmt.Errorf("%w: finality_invalid", worker.ErrOther)
		}
	}
	return out, nil
}

func begin(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, store: store.NewMemory(), now: time.Unix(1797990000, 0), levels: []lift.Level{2, 3}, open: map[lift.Level]bool{}, made: map[string]int{}, blocks: []uint64{9, 5}}
	core := []byte(`{"a":1}`)
	w.own = []byte(`{"additions":[{"event":null,"format":"zkev-add/1","kind":"control"},{"format":"zkev-add/1","from":"1","kind":"hop","steps":[],"to":"2"}],"core":` + string(core) +
		`,"format":"zkev-file/1","segments":[]}`)
	w.leg = store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0xab", Kind: 1, TxHash: "0xcd"}}
	w.is = store.State{Phase: store.Verified, Status: "executed", Block: 9, Evidence: evidence.Hash(core), File: evidence.Hash(w.own)}
	for _, err := range []error{w.store.AddLeg(ctx, w.leg), w.store.PutFile(ctx, w.is.File, w.own), w.store.SetState(ctx, w.leg.Key, w.is)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// time is for the keeper, which asks in several goroutines.
func (w *world) time() time.Time {
	w.clock.Lock()
	defer w.clock.Unlock()
	return w.now
}

func (w *world) keeper(build string) *Keeper {
	return &Keeper{Store: w.store, Maker: w, Rests: w.rests, Build: build, Builders: 2, Log: w.t.Logf, Now: w.time,
		Replaced: (&worker.Worker{Store: w.store, Log: w.t.Logf, Now: w.time}).Replaced,
		Header:   func(_ context.Context, _, n uint64) (*types.Header, error) { return header(n), nil }}
}

func (w *world) pass(k *Keeper) {
	w.t.Helper()
	if err := k.Pass(ctx); err != nil {
		w.t.Fatal(err)
	}
}

// has checks the level of the row, and that the served file has it, holds the same core, and has its additions in order.
func (w *world) has(level uint8) store.Finality {
	w.t.Helper()
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != level {
		w.t.Fatalf("level %d, want %d; %+v %v", row.Level, level, row, err)
	}
	hash, err := w.store.Whole(ctx, w.is.Evidence)
	if err != nil {
		w.t.Fatal(err)
	}
	file, err := w.store.File(ctx, hash)
	if err != nil {
		w.t.Fatal(err)
	}
	if level == 1 {
		if !bytes.Equal(file, w.own) {
			w.t.Fatal("the leg's own file is not served")
		}
		return row
	}
	f, others, final, err := open(file, w.is.Evidence)
	if err != nil || len(others) != 2 || len(f.Additions) != len(others)+len(final) {
		w.t.Fatal(err, len(others), len(final))
	}
	var order []string
	for _, a := range f.Additions {
		var x struct {
			Kind, Block string
			Level       int
		}
		if err := json.Unmarshal(a, &x); err != nil {
			w.t.Fatal(err)
		}
		order = append(order, fmt.Sprint(x.Kind, x.Block, x.Level))
	}
	if !slices.IsSorted(order) || order[0] != "control0" || !strings.HasPrefix(order[len(order)-1], "hop") {
		w.t.Fatalf("the order of the additions: %v", order)
	}
	rests, _ := w.rests(ctx, file, w.leg, w.is)
	if err := short(rests, level); err != nil {
		w.t.Fatal(err)
	}
	want := w.is
	if w.row != nil {
		want = *w.row
	}
	if is, _ := w.store.State(ctx, w.leg.Key); is != want {
		w.t.Fatal("the leg's state has changed")
	}
	return row
}

func TestRisesWithTheChain(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	w.eta = w.now.Add(20 * time.Minute)
	w.pass(k)
	if row := w.has(1); !strings.Contains(row.Waits, "not_yet") {
		t.Fatalf("nobody says for what it waits: %+v", row)
	}
	for range 10 { // it does not ask before the time that the chain needs
		w.now = w.now.Add(time.Minute)
		w.pass(k)
	}
	if w.made["9/2"] != 1 || w.made["9/3"] != 1 || w.asked != 1 {
		t.Fatalf("asked too often: %v, the verifier %d times", w.made, w.asked)
	}
	w.open[2], w.now = true, w.now.Add(11*time.Minute)
	w.pass(k)
	w.has(2)
	w.open[3], w.now = true, w.now.Add(6*time.Minute)
	w.pass(k)
	if row := w.has(3); row.Waits != "" || row.By != "one" {
		t.Fatalf("%+v", row)
	}
	made, asked := len(w.made), w.asked
	w.now = w.now.Add(time.Hour)
	w.pass(k)
	if len(w.made) != made || w.asked != asked {
		t.Fatal("a finished leg is worked on")
	}
	if ok, err := Level3(w.store)(ctx, w.leg, w.is); !ok || err != nil {
		t.Fatal(ok, err)
	}
}

// After a start the row of a leg that waits said nothing after "level 3: " until its block had its turn, 10 to 25 minutes later (T-513).
func TestARestartKeepsTheReason(t *testing.T) {
	w := begin(t)
	w.eta = w.now.Add(20 * time.Minute)
	w.pass(w.keeper("one"))
	was := w.has(1).Waits
	if !strings.Contains(was, "not_yet") {
		t.Fatal(was)
	}
	idle := func() *Keeper { // it has no time to try anything
		k := w.keeper("one")
		k.units, k.files = map[unit]*progress{}, map[string]*progress{}
		row := w.has(1)
		if err := k.rise(ctx, &want{leg: w.leg, is: w.is, row: row, top: 3}); err != nil {
			t.Fatal(err)
		}
		return k
	}
	idle()
	if now := w.has(1).Waits; now != was {
		t.Fatalf("%q in place of %q", now, was)
	}
	about, _, _ := strings.Cut(was, "level 3: ")
	for _, before := range []string{"", about + "level 3: ", about + "level 2: something", "the separate verifier does not answer",
		"block 7 (other), level 3: something (waits at least since 2026-01-01T00:00:00Z)"} {
		row := w.has(1)
		row.Waits = before
		if err := w.store.SetFinality(ctx, row); err != nil {
			t.Fatal(err)
		}
		idle()
		if now := w.has(1).Waits; now != about+"level 3: not tried yet since the start" {
			t.Fatalf("after %q: %q", before, now)
		}
	}
	w.now = w.now.Add(21 * time.Minute)
	w.pass(w.keeper("one"))
	if now := w.has(1).Waits; !strings.Contains(now, "not_yet") {
		t.Fatal(now)
	}
}

// A leg waited for five hours for a time that was over, and its reason stayed the same, so the log said nothing at all (T-521, T-523).
func TestAWaitThatStaysTheSameIsToldOnceADay(t *testing.T) {
	w := begin(t)
	w.blocks, w.levels, w.reason = []uint64{9}, []lift.Level{3}, "not_yet"
	k := w.keeper("one")
	var said []string
	k.Log = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	hours := func(n int) []string {
		t.Helper()
		said = nil
		for range n * 4 {
			w.pass(k)
			w.now = w.now.Add(15 * time.Minute)
		}
		return said
	}
	start := w.now
	w.eta = start.Add(30 * time.Hour)
	if got := hours(23); len(got) != 1 || !strings.Contains(got[0], "not_yet") || strings.Contains(got[0], "past") {
		t.Fatalf("the first day: %q", got)
	}
	since := "waits at least since " + start.UTC().Format(time.RFC3339)
	if got := hours(24); len(got) != 1 || !strings.Contains(got[0], since) || strings.Contains(got[0], "past") {
		t.Fatalf("the second day: %q", got)
	}
	if got := hours(24); len(got) != 1 || !strings.Contains(got[0], since) || !strings.Contains(got[0], "that eta is past") {
		t.Fatalf("the third day: %q", got)
	}
	if row := w.has(1); !strings.Contains(row.Waits, "that eta is past") {
		t.Fatalf("the row does not say it: %q", row.Waits)
	}
	w.reason = "for_another" // it is told at once, although it stands behind the eta in the text
	if got := hours(1); len(got) != 1 || !strings.Contains(got[0], "for_another") || strings.Contains(got[0], "since") {
		t.Fatalf("another reason: %q", got)
	}
	w.broken = errors.New("no node answers")
	if got := hours(23); len(got) != 1 {
		t.Fatalf("a fault: %q", got)
	}
	if got := hours(25); len(got) != 1 || !strings.Contains(got[0], since) || !strings.Contains(got[0], "no node answers") {
		t.Fatalf("a fault that stays: %q", got)
	}
}

// A leg that goes back and forth between two reasons wrote a line at every try, and none of them said since when it waits (T-523, L12).
func TestAWaitThatGoesBackAndForthIsToldOnceADay(t *testing.T) {
	w := begin(t)
	w.blocks, w.levels = []uint64{9}, []lift.Level{3}
	k := w.keeper("one")
	var said []string
	k.Log = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	tries := 0
	hours := func(n int) []string {
		t.Helper()
		said = nil
		for range n * 4 {
			w.reason, w.broken = "not_yet", nil
			if tries++; tries%2 == 0 {
				w.broken = errors.New("no node answers")
			}
			w.pass(k)
			w.now = w.now.Add(time.Hour / 4)
		}
		return said
	}
	since := "waits at least since " + w.now.UTC().Format(time.RFC3339)
	if got := hours(23); len(got) != 2 || !strings.Contains(got[0], "not_yet") || !strings.Contains(got[1], "no node answers") {
		t.Fatalf("the first day: %q", got)
	}
	for range 2 {
		if got := hours(24); len(got) != 1 || !strings.Contains(got[0], since) {
			t.Fatalf("a day: %q", got)
		}
	}
	w.open[3] = true // the wait is over
	hours(1)
	if row := w.has(3); row.Waits != "" {
		t.Fatalf("it still waits: %q", row.Waits)
	}
}

// A restart is no new beginning of a wait: the row keeps when it began (T-523, L30).
func TestARestartKeepsSinceWhenALegWaits(t *testing.T) {
	w := begin(t)
	w.blocks, w.levels = []uint64{9}, []lift.Level{2, 3}
	since := "waits at least since " + w.now.UTC().Format(time.RFC3339)
	var said []string
	for _, build := range []string{"one", "one", "two"} { // the same build again, and an update
		k := w.keeper(build)
		k.Builders = 1 // for said
		k.Log = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
		for range 30 * 4 {
			w.pass(k)
			w.now = w.now.Add(time.Hour / 4)
		}
		var daily []string
		for _, l := range said {
			if strings.Contains(l, "waits at least since") {
				daily = append(daily, l)
			}
		}
		if len(daily) != 2 || !strings.Contains(daily[0], since) || !strings.Contains(daily[1], since) {
			t.Fatalf("%s: %q", build, said)
		}
		if row := w.has(1); !strings.Contains(row.Waits, since) || strings.Count(row.Waits, "since") != 1 {
			t.Fatalf("%s: the row says %q", build, row.Waits)
		}
		said = nil
	}
	w.open[2] = true
	k := w.keeper("two")
	w.pass(k)
	w.now = w.now.Add(time.Hour)
	w.pass(k)
	if row := w.has(2); !strings.Contains(row.Waits, "level 3") || !strings.Contains(row.Waits, since) { // level 3 has waited as long
		t.Fatalf("the row says %q", row.Waits)
	}
	w.open[3] = true
	w.now = w.now.Add(time.Hour)
	w.pass(k)
	if row := w.has(3); row.Waits != "" {
		t.Fatalf("the row says %q", row.Waits)
	}
}

func TestOneBlockShortIsNoLevel(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	k := w.keeper("one")
	was := k.Header
	k.Header = func(c context.Context, id, n uint64) (*types.Header, error) {
		if n == 5 {
			return header(6), nil // the chain has another block there
		}
		return was(c, id, n)
	}
	w.pass(k)
	w.has(1)
	if ok, _ := Level3(w.store)(ctx, w.leg, w.is); ok {
		t.Fatal("a level that one block does not have")
	}
}

// A look counts when nothing of the chain failed, also while a proof is waited for. What failed counts until it is made.
func TestALookWithoutAFault(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	var seen []uint64
	k.Chains, k.Looked = []uint64{84532, 421614}, func(id uint64) { seen = append(seen, id) }
	look := func(name string, after time.Duration, want ...uint64) {
		t.Helper()
		seen, w.now = nil, w.now.Add(after)
		w.pass(k)
		if !slices.Equal(seen, want) {
			t.Errorf("%s: %v, want %v", name, seen, want)
		}
	}
	w.eta = w.now.Add(time.Minute)
	look("it waits for the chain", 0, 84532, 421614)
	was := k.Header
	k.Header = func(context.Context, uint64, uint64) (*types.Header, error) { return nil, errors.New("away") }
	look("the chain is away", 10*time.Minute, 421614)
	look("and nothing is due", time.Second, 421614)
	k.Header, w.open[2], w.open[3] = was, true, true
	rests := k.Rests
	k.Rests = func(context.Context, []byte, store.Leg, store.State) ([]worker.Rests, error) {
		return nil, errors.New("away")
	}
	look("the verifier is away", 10*time.Minute, 421614)
	look("and nothing is asked", time.Second, 421614)
	k.Rests, w.refuse = rests, true
	look("the verifier refuses the file", 10*time.Minute, 421614)
	look("and is not asked again yet", time.Second, 421614)
	w.refuse = false
	look("it is made", 10*time.Minute, 84532, 421614)
	w.has(3)
}

func TestOnlyWhatTheSeparateVerifierConfirms(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3], w.refuse = true, true, true
	k := w.keeper("one")
	w.pass(k)
	w.has(1)
	if w.refuse = false; w.now.IsZero() {
		t.Fatal()
	}
	w.pass(k)
	w.has(1) // it is not asked again at once
	w.now = w.now.Add(2 * time.Minute)
	w.pass(k)
	w.has(3)
}

func TestFoundAgainAfterACrash(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	w.pass(w.keeper("one"))
	w.has(2)
	w.open[3] = true
	w.pass(w.keeper("one")) // nothing but the store is left
	w.has(3)
	if w.made["9/2"] != 1 {
		t.Fatalf("a kept proof was made again: %v", w.made)
	}
}

func TestWrongRowsAreFound(t *testing.T) {
	for name, spoil := range map[string]func(w *world, row *store.Finality){
		"level 3 without a file with it": func(w *world, r *store.Finality) { r.File = w.is.File },
		"a file that is not there":       func(w *world, r *store.Finality) { r.File = evidence.Hash([]byte("no")) },
		"another leg's file": func(w *world, r *store.Finality) {
			f := []byte(`{"additions":[],"core":{},"format":"zkev-file/1","segments":[]}`)
			_ = w.store.PutFile(ctx, evidence.Hash(f), f)
			r.File = evidence.Hash(f)
		},
		"a list without blocks": func(w *world, r *store.Finality) { r.Blocks = nil },
		"a level too high": func(w *world, r *store.Finality) {
			own := bytes.Clone(w.own)
			b := lift.BlockRef{Number: 9, Hash: header(9).Hash()}
			f, _ := with(own, w.is.Evidence, []proof{{header(9).Hash().Hex(), 3, word(b, 3)}})
			_ = w.store.PutFile(ctx, evidence.Hash(f), f)
			r.File = evidence.Hash(f)
		},
		"a wrong list": func(w *world, r *store.Finality) {
			*r = store.Finality{Core: r.Core, Level: 1, Blocks: []store.Block{{Hash: header(4).Hash().Hex(), Number: "4"}}}
		},
	} {
		w := begin(t)
		w.open[2], w.open[3] = true, true
		w.pass(w.keeper("one"))
		row := w.has(3)
		spoil(w, &row)
		if err := w.store.SetFinality(ctx, row); err != nil {
			t.Fatal(name, err)
		}
		k := w.keeper("one")
		for range 3 {
			w.pass(k)
			w.now = w.now.Add(3 * time.Minute)
		}
		t.Log(name)
		w.has(3)
	}
}

func TestAWrongKeptProofIsMadeAgain(t *testing.T) {
	w := begin(t)
	w.open[3], w.levels = true, []lift.Level{3}
	if err := w.store.PutAddition(ctx, 84532, 9, header(9).Hash().Hex(), 3, []byte("nonsense")); err != nil {
		t.Fatal(err)
	}
	w.pass(w.keeper("one"))
	w.has(3)
	if raw, _ := w.store.Addition(ctx, 84532, header(9).Hash().Hex(), 3); string(raw) == "nonsense" || w.made["9/3"] != 1 {
		t.Fatal("a proof that does not hold was kept")
	}
}

func TestAnotherBuildAsksAgain(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	w.pass(w.keeper("one"))
	asked := w.asked
	k := w.keeper("two")
	w.pass(k)
	row := w.has(3)
	if w.asked <= asked || row.By != "two" {
		t.Fatalf("%+v", row)
	}
	w.refuse = true
	if _, err := w.store.Accepted(ctx, row.File); err != nil {
		t.Fatal(err)
	}
	k = w.keeper("three")
	w.pass(k)
	w.refuse = false
	w.has(1)
	if _, err := w.store.Accepted(ctx, row.File); !errors.Is(err, store.ErrAbsent) {
		t.Fatalf("a file that the separate verifier refuses is given: %v", err)
	}
}

// T-330: after an update every kept file is asked about again, and old proofs that cannot be made take their time in each pass. A payment that ends
// meanwhile waits for neither.
func TestANewLegDoesNotWaitForTheOldOnes(t *testing.T) {
	w := begin(t)
	w.open[3], w.levels = true, []lift.Level{3}
	w.pass(w.keeper("one"))
	w.has(3)
	core := []byte(`{"a":2}`)
	own := bytes.Replace(w.own, []byte(`{"a":1}`), core, 1)
	young := store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0xab", Kind: 1, TxHash: "0xce"}}
	is := store.State{Phase: store.Verified, Status: "executed", Block: 9, Evidence: evidence.Hash(core), File: evidence.Hash(own)}
	if err := errors.Join(w.store.AddLeg(ctx, young), w.store.PutFile(ctx, is.File, own), w.store.SetState(ctx, young.Key, is)); err != nil {
		t.Fatal(err)
	}
	k := w.keeper("two")
	k.Rests = func(c context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
		if l.Key == w.leg.Key { // the look at one old file takes all the time that such looks have
			w.now = w.now.Add(asking + time.Second)
		}
		old := w.leg.Key
		w.leg.Key = l.Key
		defer func() { w.leg.Key = old }()
		return w.rests(c, file, l, s)
	}
	w.pass(k)
	if row, err := w.store.Finality(ctx, is.Evidence); err != nil || row.Level != 3 {
		t.Fatalf("the new leg has %+v, %v", row, err)
	}
}

func TestAPassEndsBeforeTheOldProofsDo(t *testing.T) {
	w := begin(t)
	w.levels = []lift.Level{3}
	w.blocks = []uint64{9, 5, 11, 12, 13, 14}
	k := w.keeper("one")
	k.Builders = 1
	k.Header = func(_ context.Context, _, n uint64) (*types.Header, error) {
		w.clock.Lock()
		defer w.clock.Unlock()
		w.now = w.now.Add(making/2 + time.Second)
		return header(n), nil
	}
	w.pass(k)
	if len(w.made) > 3 {
		t.Fatalf("%d proofs were tried in one pass, each of more than five minutes", len(w.made))
	}
	for range 3 { // those that had no turn come first in the next one
		w.now = w.now.Add(later)
		w.pass(k)
	}
	if len(w.made) != len(w.blocks) {
		t.Fatalf("some have never had a turn: %v", w.made)
	}
}

func TestUnfinishedLegsAreLeftAlone(t *testing.T) {
	w := begin(t)
	other := w.leg
	other.TxHash = "0xee"
	if err := errors.Join(w.store.AddLeg(ctx, other), w.store.SetState(ctx, other.Key, store.State{Phase: store.Built, Evidence: "0x1", File: "0x2"})); err != nil {
		t.Fatal(err)
	}
	w.pass(w.keeper("one"))
	if _, err := w.store.Finality(ctx, "0x1"); !errors.Is(err, store.ErrAbsent) {
		t.Fatal("evidence that nobody has verified")
	}
}

func TestTooLargeLeavesTheLowerLevelOut(t *testing.T) {
	w := begin(t)
	big := make([]byte, 16<<20)
	if _, err := with(w.own, w.is.Evidence, []proof{{"0x01", 2, big}, {"0x01", 3, big}}); !errors.Is(err, errLarge) {
		t.Fatal(err)
	}
}
