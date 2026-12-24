package feed

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"slices"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// oneRow is a store that takes n rows and then none.
type oneRow struct {
	store.Store
	n int
}

func (o *oneRow) AddLeg(c context.Context, l store.Leg) error {
	if o.n--; o.n < 0 {
		return errAway
	}
	return o.Store.AddLeg(c, l)
}

// A payment of two legs of which no row, or one, could be written, and that no list names any more. Its nodes are silent at first. No leg is lost,
// with a start in between or not.
func TestNoLegIsLostWhenTheListsDropIt(t *testing.T) {
	for _, x := range []struct {
		rows  int
		start bool
	}{{0, false}, {1, false}, {1, true}} {
		file := filepath.Join(t.TempDir(), "l.json")
		r := newRig(List{Name: "file", From: file})
		r.Serves[2] = true
		tx := r.p.add(t, 84532, 2)
		write(t, file, tx)
		r.Feed.Store = &oneRow{r.m, x.rows}
		if err := r.round(context.Background()); !errors.Is(err, errAway) || r.legs(t) != x.rows {
			t.Fatalf("%+v: %v, %d legs", x, err, r.legs(t))
		}
		if x.start {
			r.Feed = r.feed(r.Lists...)
			r.Serves[2] = true
		}
		r.Feed.Store = r.m
		write(t, file)
		r.now = r.now.Add(time.Hour)
		r.fails[tx] = errors.New("no answer")
		r.rounds(t, 30, time.Hour)
		if got := r.alarms(t); !slices.Equal(got, []string{"payment " + tx}) {
			t.Errorf("%+v: %v", x, got)
		}
		delete(r.fails, tx)
		if r.rounds(t, 8, time.Hour); r.legs(t) != 2 || len(r.alarms(t)) != 0 {
			t.Errorf("%+v: %d legs, %v", x, r.legs(t), r.alarms(t))
		}
	}
}

// Refused for less than a day, dropped by the lists, a start, and the first read gets no answer (T-136).
func TestRefusedDroppedAndStarted(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	tx := r.p.add(t, 421614)
	write(t, file, tx)
	r.rounds(t, 3, time.Hour)
	write(t, file)
	r.Feed = r.feed(r.Lists...)
	r.fails[tx] = errors.New("no answer")
	r.rounds(t, 4, time.Hour)
	delete(r.fails, tx)
	r.rounds(t, 30, time.Hour)
	if got := r.alarms(t); !slices.Equal(got, []string{"payment " + tx}) {
		t.Fatalf("%v", got)
	}
}

// A chain is taken out of the config. Its payments whose evidence is finished need nobody; one that is not finished does.
func TestAChainIsTakenOut(t *testing.T) {
	for phase, calls := range map[string]bool{store.Open: true, store.Observed: true, store.Held: true, store.Built: false, store.Verified: false, "writing": false, "written": false} {
		file := filepath.Join(t.TempDir(), "l.json")
		r := newRig(List{Name: "file", From: file})
		tx := r.p.add(t, 84532)
		write(t, file, tx)
		r.rounds(t, 1, time.Hour)
		legs, err := r.m.All(context.Background())
		if err != nil || len(legs) != 1 {
			t.Fatal(legs, err)
		}
		if phase != store.Open {
			is := store.State{Phase: phase}
			if phase == store.Written { // no store takes one whose entry is not known
				is.EntryTx, is.EntryHash = "0x"+strings.Repeat("ab", 32), "0x"+strings.Repeat("cd", 32)
			}
			if err := r.m.SetState(context.Background(), legs[0].Key, is); err != nil {
				t.Fatal(phase, err)
			}
		}
		write(t, file)
		r.Feed = r.feed(r.Lists...)
		delete(r.Serves, 84532)
		if r.rounds(t, 30, time.Hour); len(r.alarms(t)) == 1 != calls {
			t.Errorf("%q: %v", phase, r.alarms(t))
		}
	}
}

// The alarm that a list does not answer ends when it answers, without a start.
func TestAListIsBack(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	if r.rounds(t, 3, 10*time.Minute); !slices.Equal(r.alarms(t), []string{"the list file"}) {
		t.Fatalf("%v", r.alarms(t))
	}
	write(t, file)
	if r.rounds(t, 1, time.Minute); len(r.alarms(t)) != 0 {
		t.Fatalf("%v", r.alarms(t))
	}
}
