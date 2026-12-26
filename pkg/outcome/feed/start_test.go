package feed

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// alarms are the subjects that somebody was called for and that are not over.
func (r *rig) alarms(t *testing.T) (out []string) {
	t.Helper()
	all, err := r.m.Alarms(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		out = append(out, a.Subject)
	}
	return out
}

// An alarm of a payment ends when the payment is taken and in no other way: not when the lists drop its name, in a running worker or over a start, not
// when it cannot be read, and not when a node that is behind says that it still waits for signatures.
func TestAnAlarmEndsOnlyWhenThePaymentIsTaken(t *testing.T) {
	for _, start := range []bool{false, true} {
		for name, x := range map[string]struct {
			chains []int64
			fails  error
		}{
			"an EVM leg that nobody serves": {[]int64{84532, 421614}, nil},
			"nothing but such a leg":        {[]int64{421614}, nil},
			"it cannot be read":             {[]int64{84532}, errors.New("not found")},
		} {
			t.Run(fmt.Sprint(name, ", start ", start), func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "l.json")
				r := newRig(List{Name: "file", From: file})
				tx := r.p.add(t, x.chains...)
				if x.fails != nil {
					r.fails[tx] = x.fails
				}
				write(t, file, tx)
				r.rounds(t, 30, time.Hour)
				want := []string{"payment " + tx}
				stays := func(when string) {
					t.Helper()
					if got := r.alarms(t); !slices.Equal(got, want) {
						t.Fatalf("%s: %v", when, got)
					}
				}
				stays("before")
				again := func() {
					if start {
						r.Feed = r.feed(r.Lists...)
					}
				}
				write(t, file)
				again()
				r.rounds(t, 3, 7*time.Hour)
				stays("no list names it")
				asked := r.asked[tx]
				r.fails[tx] = errors.New("no answer")
				again()
				r.rounds(t, 3, 7*time.Hour)
				stays("no node answers")
				if r.asked[tx] == asked {
					t.Error("it is not asked about any more")
				}
				r.fails[tx] = accumulate.ErrPending
				again()
				r.rounds(t, 3, 7*time.Hour)
				stays("a node says that it waits")
				delete(r.fails, tx)
				r.Serves[421614] = true
				if r.rounds(t, 2, 7*time.Hour); len(r.alarms(t)) != 0 || r.legs(t) != len(x.chains) || !r.done[tx] {
					t.Fatalf("it is taken: %d legs, %v", r.legs(t), r.alarms(t))
				}
			})
		}
	}
}

// A payment was read and refused, and no list names it before a day is over. Somebody is called all the same, also when the worker was started in
// between. A name that nobody can read, that the lists have dropped and that nobody was called for is forgotten, with its trouble.
func TestDroppedBeforeTheAlarm(t *testing.T) {
	for _, start := range []bool{false, true} {
		file := filepath.Join(t.TempDir(), "l.json")
		r := newRig(List{Name: "file", From: file})
		tx, wrong := r.p.add(t, 421614), strings.Repeat("ab", 32)
		r.fails[wrong] = errors.New("not found")
		write(t, file, tx, wrong)
		r.rounds(t, 10, time.Hour)
		write(t, file)
		if start {
			r.Feed = r.feed(r.Lists...)
		}
		r.rounds(t, 24, time.Hour)
		if got := r.alarms(t); !slices.Equal(got, []string{"payment " + tx}) {
			t.Errorf("start %v: %v", start, got)
		}
		if left, err := r.m.Troubles(context.Background()); err != nil || len(left) != 1 || r.again[wrong] != nil {
			t.Errorf("start %v: %v, %v", start, left, err)
		}
	}
}

// The alarm that a complete list leaves a payment out is of the list. It stays over a start, although the payment itself is taken, and ends when the
// list names it.
func TestNotNamedStaysOverAStart(t *testing.T) {
	dir := t.TempDir()
	all, part := filepath.Join(dir, "all.json"), filepath.Join(dir, "part.json")
	r := newRig(List{Name: "all", From: all, Complete: true}, List{Name: "part", From: part})
	tx := r.p.add(t, 84532)
	write(t, all)
	write(t, part, tx)
	r.rounds(t, 26, time.Hour)
	want := []string{"payment " + tx + " in the list all"}
	for range 2 {
		if got := r.alarms(t); !slices.Equal(got, want) {
			t.Fatalf("%v", got)
		}
		r.Feed = r.feed(r.Lists...)
		r.rounds(t, 1, time.Minute)
	}
	write(t, all, tx)
	r.Feed = r.feed(r.Lists...)
	if r.rounds(t, 1, time.Minute); len(r.alarms(t)) != 0 {
		t.Fatalf("it is named: %v", r.alarms(t))
	}
}

// The report of the last run says which payments with legs of another writer there were. They are read again and stay in the report, also when no list
// names them; and what the report says of a leg is not believed: the config of now, and Accumulate, decide.
func TestTheReportKeepsWhatNoListNames(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	a, b, c := r.p.add(t, 6436001), r.p.add(t, 84532, 6436001), r.p.add(t, 6436099)
	write(t, file, a, b, c)
	r.rounds(t, 1, time.Minute)
	last := r.Others()
	if len(last) != 3 {
		t.Fatal(last)
	}
	write(t, file)
	for range 2 {
		before := r.Others()
		r.Feed = r.feed(r.Lists...)
		r.Before = before
		if got := r.Others(); !reflect.DeepEqual(got, last) { // else a report written now would lose them
			t.Fatalf("before the store is read: %v", got)
		}
		if r.rounds(t, 2, time.Hour); !reflect.DeepEqual(r.Others(), last) || r.said("ALARM") != 0 || r.legs(t) != 1 {
			t.Fatalf("%v\n%v", r.Others(), r.log)
		}
	}
	if r.asked[a] != 3 || r.asked[b] != 1 {
		t.Errorf("asked %v", r.asked)
	}
	// One that cannot be read now stays named. When it can, it is what the config says of it: here one is this worker's, and one is nobody's.
	r.elsewhere = map[uint64]string{6436001: MidnightWriter}
	r.Feed = r.feed(r.Lists...)
	r.Serves[6436099], r.Before = true, last
	r.fails[a], r.fails[c] = errors.New("no answer"), errors.New("no answer")
	if r.rounds(t, 1, time.Hour); !reflect.DeepEqual(r.Others(), last) {
		t.Fatalf("not read: %v", r.Others())
	}
	r.fails = map[string]error{}
	r.rounds(t, 1, time.Hour)
	if got := r.Others(); len(got) != 2 || slices.ContainsFunc(got, func(e store.Elsewhere) bool { return e.Tx == c }) || r.legs(t) != 2 {
		t.Fatalf("%v, %d legs", got, r.legs(t))
	}
	r.elsewhere = nil
	r.Feed = r.feed(r.Lists...)
	r.Before = last
	if r.rounds(t, 30, time.Hour); len(r.Others()) != 0 || len(r.alarms(t)) != 3 {
		t.Fatalf("the config gives them to nobody: %v, %v", r.Others(), r.alarms(t))
	}
}

// The legs of another writer in a payment that is refused for a third leg are known after a start before the payment can be read again.
func TestPartlyRefusedIsNamedAtAStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	tx := r.p.add(t, 84532, 6436001, 1)
	write(t, file, tx)
	r.rounds(t, 1, time.Hour)
	r.Feed = r.feed(r.Lists...)
	r.fails[tx] = errors.New("no answer")
	r.rounds(t, 1, time.Hour)
	if got := r.Others(); !reflect.DeepEqual(got, []store.Elsewhere{{Tx: tx, Leg: 1, ChainID: 6436001, By: MidnightWriter}}) {
		t.Fatalf("%v", got)
	}
}

func TestOthersAreInOrder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	var txs []string
	for range 12 {
		txs = append(txs, r.p.add(t, 6436001, 84532, 6436099))
	}
	write(t, file, txs...)
	r.rounds(t, 1, time.Hour)
	slices.Sort(txs)
	got := r.Others()
	if len(got) != 24 {
		t.Fatal(len(got))
	}
	for i, e := range got {
		if e.Tx != txs[i/2] || e.Leg != i%2*2 {
			t.Fatalf("%d: %+v", i, e)
		}
	}
}

// failing is a store of which one kind of call fails, or the writes about one subject, and that counts the writes.
type failing struct {
	store.Store
	troubles bool
	subject  string
	writes   []string
}

var errAway = errors.New("away")

func (f *failing) Troubles(c context.Context) ([]store.InTrouble, error) {
	if f.troubles {
		return nil, errAway
	}
	return f.Store.Troubles(c)
}

func (f *failing) AddLeg(c context.Context, l store.Leg) error {
	f.writes = append(f.writes, "leg "+l.TxHash)
	return f.Store.AddLeg(c, l)
}

func (f *failing) Trouble(c context.Context, s, kind string, now time.Time, d time.Duration) (bool, error) {
	f.writes = append(f.writes, s)
	return f.Store.Trouble(c, s, kind, now, d)
}

func (f *failing) TroubleOver(c context.Context, s string, but ...string) error {
	f.writes = append(f.writes, s)
	if s == f.subject {
		return errAway
	}
	return f.Store.TroubleOver(c, s, but...)
}

// The troubles cannot be read at a start. Nothing is taken for known, and the next round begins again.
func TestTroublesThatCannotBeRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	tx := r.p.add(t, 421614)
	write(t, file, tx)
	r.rounds(t, 30, time.Hour)
	write(t, file)
	r.Feed = r.feed(r.Lists...)
	s := &failing{Store: r.m, troubles: true}
	r.Feed.Store = s
	if err := r.round(context.Background()); !errors.Is(err, errAway) || r.done != nil || r.Others() != nil {
		t.Fatalf("%v, %v, %v", err, r.done, r.Others())
	}
	s.troubles = false
	r.Serves[421614] = true
	if r.rounds(t, 1, time.Hour); len(r.alarms(t)) != 0 || r.legs(t) != 1 {
		t.Fatalf("%v, %d legs", r.alarms(t), r.legs(t))
	}
}

// A start writes nothing for the payments that are as they were. And when the end of one trouble cannot be written, whichever it is, new payments are
// taken in the same round, and the trouble ends once it can be.
func TestAStartWritesOnlyWhatChanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	lists := []List{{Name: "file", From: file, Complete: true}}
	r := newRig(lists...)
	var txs []string
	for range 60 {
		txs = append(txs, r.p.add(t, 84532, 6436001))
	}
	write(t, file, txs...)
	r.rounds(t, 3, time.Minute)
	if len(r.done) != 60 {
		t.Fatal(len(r.done))
	}
	r.Feed = r.feed(lists...)
	s := &failing{Store: r.m}
	r.Feed.Store = s
	if r.rounds(t, 3, time.Minute); len(s.writes) != 0 {
		t.Fatalf("%d writes: %v", len(s.writes), s.writes[:min(3, len(s.writes))])
	}
	for _, subject := range []string{"payment " + txs[0], "the list file", "payment " + txs[1] + " in the list file"} {
		kind := map[bool]string{true: refused, false: "other"}[subject == "payment "+txs[0]]
		if _, err := r.m.Trouble(context.Background(), subject, kind, r.now, 0); err != nil {
			t.Fatal(err)
		}
		r.Feed = r.feed(lists...)
		s := &failing{Store: r.m, subject: subject}
		r.Feed.Store = s
		for range 3 {
			tx := r.p.add(t, 84532)
			txs = append(txs, tx)
			write(t, file, txs...)
			if err := r.round(context.Background()); !errors.Is(err, errAway) || !r.done[tx] {
				t.Fatalf("%s: %v, taken %v", subject, err, r.done[tx])
			}
			r.now = r.now.Add(2 * time.Minute)
		}
		if got := r.alarms(t); !slices.Equal(got, []string{subject}) {
			t.Fatalf("%s: %v", subject, got)
		}
		s.subject = ""
		if r.rounds(t, 1, time.Minute); len(r.alarms(t)) != 0 {
			t.Fatalf("%s: %v", subject, r.alarms(t))
		}
	}
}

// The config of now gives a leg to nobody, and the store shows it by the leg beside it. Somebody is called, although no list names the payment.
func TestRefusedByTheConfigOfNow(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	tx := r.p.add(t, 84532, 6436001)
	write(t, file, tx)
	r.rounds(t, 1, time.Hour)
	write(t, file)
	r.elsewhere = nil
	r.Feed = r.feed(r.Lists...)
	if r.rounds(t, 30, time.Hour); !slices.Equal(r.alarms(t), []string{"payment " + tx}) {
		t.Fatalf("%v", r.alarms(t))
	}
}

// More payments are in trouble at a start than one round asks about. None is forgotten before its turn.
func TestManyInTroubleAtAStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	var txs, want []string
	for range 50 {
		tx := r.p.add(t, 421614)
		txs, want = append(txs, tx), append(want, "payment "+tx)
	}
	write(t, file, txs...)
	r.rounds(t, 5, time.Minute)
	write(t, file)
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 40, time.Hour)
	got := r.alarms(t)
	slices.Sort(got)
	if slices.Sort(want); !slices.Equal(got, want) {
		t.Fatalf("%d of %d", len(got), len(want))
	}
}
