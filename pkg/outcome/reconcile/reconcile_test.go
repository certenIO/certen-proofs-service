package reconcile

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// world is a chain that can replace its blocks, a written leg on it, and a separate verifier.
type world struct {
	t      *testing.T
	store  *store.Memory
	now    time.Time
	branch map[uint64]string // what makes the block at a number another one
	away   error
	asked  []uint64
	leg    store.Leg
	own    store.State
	again  func() (store.State, []byte, error)
	rests  error
	files  map[string][]worker.Rests                      // the blocks of some files, by hash
	anew   func(file []byte) (store.State, []byte, error) // what the chain gives for a core that is to stay
	more   []uint64                                       // later blocks that the evidence rests on too
	log    []string
	news   []string // for the gateway
}

func (w *world) header(n uint64) *types.Header {
	return &types.Header{Number: new(big.Int).SetUint64(n), Difficulty: new(big.Int), Extra: []byte(w.branch[n])}
}

func (w *world) hash(n uint64) string { return w.header(n).Hash().Hex() }

// file is evidence of an outcome that block n decides, as the chain is now.
func (w *world) file(status string, n uint64) (store.State, []byte) {
	raw := fmt.Appendf(nil, "%s by %s", status, w.hash(n))
	return store.State{Phase: store.Built, Status: status, Block: n, Time: uint64(w.now.Unix()), BlockHash: w.hash(n), Evidence: evidence.Hash(append([]byte("core of "), raw...)), Size: 3,
		File: evidence.Hash(raw), Final: true}, raw
}

var ctx = context.Background()

func begin(t *testing.T) *world {
	return with(t, func(s *store.State) { s.Phase, s.EntryHash, s.EntryTx = store.Written, "0x01", "0x02" })
}

// with is a leg in the state that edit makes of a finished one.
func with(t *testing.T, edit func(*store.State)) *world {
	w := &world{t: t, store: store.NewMemory(), now: time.Unix(1797990000, 0), branch: map[uint64]string{}}
	w.leg = store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0xab", Kind: 1, TxHash: "0xcd"}}
	s, raw := w.file("executed", 9)
	edit(&s)
	w.own = s
	if err := errors.Join(w.store.AddLeg(ctx, w.leg), w.store.PutFile(ctx, s.File, raw), w.store.SetState(ctx, w.leg.Key, s),
		w.store.SetFinality(ctx, store.Finality{Core: s.Evidence, Level: 1, Blocks: []store.Block{{Hash: w.hash(5), Number: "5"}, {Hash: w.hash(9), Number: "9"}}})); err != nil {
		t.Fatal(err)
	}
	w.again = func() (store.State, []byte, error) { t.Fatal("judged again"); return store.State{}, nil, nil }
	return w
}

func (w *world) reconciler() *Reconciler {
	by := &worker.Worker{Store: w.store, Now: func() time.Time { return w.now }, Log: func(f string, a ...any) { w.log = append(w.log, fmt.Sprintf(f, a...)) }}
	return &Reconciler{Store: w.store, Serves: map[uint64]bool{84532: true}, Log: by.Log, Now: by.Now, Replaced: by.Replaced, Trouble: by.Trouble,
		Header: func(_ context.Context, chain, n uint64) (*types.Header, error) {
			if w.asked = append(w.asked, n); w.away != nil {
				return nil, w.away
			}
			return w.header(n), nil
		},
		News: func(l store.Leg, was store.State, now store.Change, number int) ([][]byte, error) {
			body := fmt.Sprintf("%d: %s by %d to %s by %d, for %d is %.6s and not %.6s", number, was.Status, was.Block, now.State.Status, now.State.Block, now.Number, now.Found, now.Hash)
			w.news = append(w.news, body)
			return [][]byte{[]byte(body)}, nil
		},
		Again: func(_ context.Context, _ store.Leg, keep []byte) (store.State, []byte, error) {
			if keep != nil {
				return w.anew(keep)
			}
			return w.again()
		},
		Rests: func(_ context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
			if out := w.files[evidence.Hash(file)]; out != nil {
				return out, w.rests
			}
			out := []worker.Rests{{Number: fmt.Sprint(s.Block), Hash: s.BlockHash, Role: "the deciding block"}}
			for _, n := range w.more {
				out = append(out, worker.Rests{Number: fmt.Sprint(n), Hash: w.hash(n), Role: "a later block"})
			}
			return out, w.rests
		}}
}

// pass looks once, ten minutes after the last time, and says how many legs are to be judged again.
func (w *world) pass(r *Reconciler, due int) []Leg {
	w.t.Helper()
	w.now = w.now.Add(Every)
	list, err := r.Pass(ctx)
	if err != nil || len(list) != due {
		w.t.Fatalf("%d legs are due, and not %d: %v", len(list), due, err)
	}
	if is, _ := w.store.State(ctx, w.leg.Key); is != w.own {
		w.t.Fatalf("the leg has changed: %+v", is)
	}
	return list
}

func (w *world) alarms(want ...string) {
	w.t.Helper()
	list, err := w.store.Alarms(ctx)
	got := []string{}
	for _, a := range list {
		got = append(got, a.Subject+" "+a.Kind)
	}
	if err != nil || strings.Join(got, "; ") != strings.Join(want, "; ") {
		w.t.Fatalf("%q %v, want %q", got, err, want)
	}
}

func (w *world) lines(want ...string) []store.Correction {
	w.t.Helper()
	list, err := w.store.Corrections(ctx)
	got := []string{}
	for _, c := range list {
		got = append(got, fmt.Sprint(c.About, " ", c.Number))
	}
	if err != nil || strings.Join(got, ", ") != strings.Join(want, ", ") {
		w.t.Fatalf("%q %v, want %q", got, err, want)
	}
	return list
}

// The chain replaces the block of a leg that is written. A person is called at once, and another outcome is added; the leg, its evidence and its entry stay.
func TestAReplacedBlockOfAWrittenLeg(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	w.pass(r, 0)
	w.alarms()
	w.lines()

	was := w.hash(9)
	w.branch[9], w.branch[11] = "b", "b"
	w.pass(r, 1)
	alarm := worker.Block(84532, 9, was) + " block_replaced:84532"
	w.alarms(alarm)
	x9 := w.hash(9)
	if x := w.lines("block_replaced 9")[0]; x.Hash != was || x.Found != w.hash(9) || x.Key != w.leg.Key {
		t.Fatalf("%+v", x)
	}
	// While there is no other outcome it is due again and again, and nothing is written twice.
	due := w.pass(r, 1)
	w.lines("block_replaced 9")

	// What the separate verifier does not confirm is no outcome, and neither is a leg without evidence.
	is, raw := w.file("not_executed", 11)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	w.rests = worker.ErrOther
	if err := r.Judge(ctx, due[0]); err == nil {
		t.Fatal("an outcome that nobody confirms")
	}
	w.rests = nil
	w.again = func() (store.State, []byte, error) { return store.State{Phase: store.Held}, nil, nil }
	if err := r.Judge(ctx, due[0]); err == nil {
		t.Fatal("an outcome without evidence")
	}
	w.again = func() (store.State, []byte, error) { return is, append(raw, 'x'), nil }
	if err := r.Judge(ctx, due[0]); err == nil {
		t.Fatal("an outcome with another file")
	}
	w.lines("block_replaced 9")

	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	x := w.lines("block_replaced 9", "outcome 11")[1]
	if x.State == nil || x.State.Status != "not_executed" || x.State.Phase != store.Verified || len(x.Blocks) != 1 {
		t.Fatalf("%+v", x)
	}
	if got, err := w.store.Accepted(ctx, is.File); err != nil || string(got) != string(raw) {
		t.Fatal(string(got), err)
	}
	if _, err := w.store.Accepted(ctx, w.own.File); err != nil {
		t.Fatal("the evidence that was written is gone: ", err)
	}
	// It is settled, and the alarm stays until a person ends it; then nobody is called for it again.
	w.pass(r, 0)
	corrected := worker.Outcome(w.leg.Key) + " corrected_outcome"
	w.alarms(alarm, corrected)
	if err := errors.Join(w.store.CloseAlarm(ctx, worker.Block(84532, 9, was), "me", "seen", false), w.store.CloseAlarm(ctx, worker.Outcome(w.leg.Key), "me", "seen", false)); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		w.pass(r, 0)
	}
	w.alarms()

	// The block of the new outcome is replaced as well: the same again.
	w.branch[11] = "c"
	w.pass(r, 1)
	w.lines("block_replaced 9", "outcome 11", "block_replaced 11")
	w.alarms(worker.Block(84532, 11, is.BlockHash) + " block_replaced:84532")
	// And the chain goes back to what it was at first.
	w.branch = map[uint64]string{}
	w.pass(r, 0)
	w.lines("block_replaced 9", "outcome 11", "block_replaced 11", "block_restored 9")
	// The gateway hears of both changes, in the same write as the line.
	want := []string{fmt.Sprintf("1: executed by 9 to not_executed by 11, for 9 is %.6s and not %.6s", x9, was), fmt.Sprintf("2: not_executed by 11 to executed by 9, for 9 is %.6s and not %.6s", was, x9)}
	said, err := w.store.Pushes(ctx, w.leg.Key)
	if err != nil || len(said) != 2 || string(said[0].Body) != want[0] || string(said[1].Body) != want[1] || len(w.news) != 2 {
		t.Fatalf("%q %v, want %q", w.news, err, want)
	}
}

// A later block than the one that decides is replaced, on which the file rests too. The outcome is the same, and its new file counts: nobody is told of a correction.
func TestTheSameOutcomeByAnotherFile(t *testing.T) {
	w := begin(t)
	row, _ := w.store.Finality(ctx, w.own.Evidence)
	row.Blocks = append(row.Blocks, store.Block{Hash: w.hash(20), Number: "20"})
	if err := w.store.SetFinality(ctx, row); err != nil {
		t.Fatal(err)
	}
	w.branch[20] = "b"
	r := w.reconciler()
	due := w.pass(r, 1)
	is, raw := w.own, []byte("the same core, and another later block")
	is.Phase, is.EntryHash, is.EntryTx, is.File = store.Built, "", "", evidence.Hash(raw)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	w.lines("block_replaced 20", "outcome 9")
	w.pass(r, 0)
	if len(w.news) != 0 {
		t.Fatal(w.news)
	}
	if list, _ := w.store.Alarms(ctx); len(list) != 1 {
		t.Fatal(list)
	}
}

// A start later knows what was found, and a leg that is judged while the chain comes back gets no second outcome.
func TestTheChainComesBack(t *testing.T) {
	w := begin(t)
	was := w.hash(9)
	w.branch[9] = "b"
	due := w.pass(w.reconciler(), 1)
	w.branch = map[uint64]string{}
	is, raw := w.file("executed", 9)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	r := w.reconciler()
	if err := r.Judge(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	w.lines("block_replaced 9")
	w.pass(r, 0)
	w.lines("block_replaced 9", "block_restored 9")
	w.alarms()
	w.branch[9] = "c"
	w.pass(r, 1)
	w.lines("block_replaced 9", "block_restored 9", "block_replaced 9")
	w.alarms(worker.Block(84532, 9, was) + " block_replaced:84532")
}

// What cannot be read is not taken for a change, nor for the same; and it is said when it lasts.
func TestABlockThatCannotBeRead(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	w.away = errors.New("away")
	for range 17 {
		w.pass(r, 0)
	}
	w.alarms()
	for range 3 {
		w.pass(r, 0)
	}
	w.alarms("the blocks of finished legs on chain 84532 recheck_unanswered")
	w.lines()
	w.away = nil
	w.pass(r, 0)
	w.alarms()
}

// Finality level 3 ends the looks, and old legs are looked at less often. A leg that is not finished, or of a chain that is not in the config, is not looked at.
func TestWhoIsLookedAt(t *testing.T) {
	w := begin(t)
	r := w.reconciler()
	looks := func(passes int) int {
		w.asked = nil
		for range passes {
			w.pass(r, 0)
		}
		return len(w.asked)
	}
	if n := looks(6); n != 12 {
		t.Errorf("a young leg: %d blocks were read", n)
	}
	w.now = w.now.Add(30 * 24 * time.Hour)
	if n := looks(6 * 24); n < 4 || n > 10 {
		t.Errorf("an old leg: %d blocks were read in a day", n)
	}
	row, _ := w.store.Finality(ctx, w.own.Evidence)
	row.Level, row.File, row.By = 3, w.own.File, "x"
	if err := w.store.SetFinality(ctx, row); err != nil {
		t.Fatal(err)
	}
	r = w.reconciler()
	if n := looks(300); n != 0 {
		t.Errorf("level 3: %d", n)
	}
	row.Level, row.File, row.By = 1, "", ""
	other := store.Leg{Key: store.Key{ChainID: 1, Kernel: "0xab", Kind: 1, TxHash: "0xce"}}
	open := store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0xab", Kind: 1, TxHash: "0xcf"}}
	s := w.own
	s.Phase, s.EntryHash, s.EntryTx = store.Verified, "", ""
	if err := errors.Join(w.store.SetFinality(ctx, row), w.store.AddLeg(ctx, other), w.store.AddLeg(ctx, open), w.store.SetState(ctx, other.Key, s),
		w.store.SetState(ctx, open.Key, store.State{Phase: store.Observed, Status: "executed", Block: 77, BlockHash: "0x"})); err != nil {
		t.Fatal(err)
	}
	r = w.reconciler()
	w.now = time.Unix(int64(w.own.Time), 0)
	if n := looks(1); n != 2 {
		t.Errorf("%v", w.asked)
	}
}

// Run does both, the look and the judgement, until it is stopped.
func TestRun(t *testing.T) {
	w := begin(t)
	w.branch[9], w.branch[11] = "b", "b"
	is, raw := w.file("not_executed", 11)
	w.again = func() (store.State, []byte, error) { return is, raw, nil }
	r := w.reconciler()
	r.Now = nil
	running, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	ended := make(chan struct{})
	go func() { defer close(ended); r.Run(running) }()
	for running.Err() == nil {
		if list, _ := w.store.Corrections(ctx); len(list) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-ended
	w.lines("block_replaced 9", "outcome 11")
}
