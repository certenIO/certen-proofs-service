package finality

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// slotsOf is an addition with one slot of this number.
func slotsOf(t *testing.T, core string, slot int) []byte {
	t.Helper()
	raw, err := evidence.Bytes(&evidence.Slots{Accounts: []evidence.SlotAccount{{Address: "0x" + strings.Repeat("a1", 20), Slots: []string{fmt.Sprintf("0x%064x", slot)}}}, Core: core, Nodes: []string{"0x01"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// holds gives the slots addition of the file that is served, or nothing, and requires its additions in the order of ZKEV1 with this level.
func (w *world) holds(level uint8) string {
	w.t.Helper()
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != level {
		w.t.Fatalf("%+v %v, want level %d", row, err, level)
	}
	name, err := w.store.Whole(ctx, w.is.Evidence)
	if err != nil || name != row.File {
		w.t.Fatal(name, err)
	}
	raw, err := w.store.Accepted(ctx, name)
	if err != nil {
		w.t.Fatal(err)
	}
	f, others, final, err := open(raw, w.is.Evidence)
	if err != nil || len(final) < 2 {
		w.t.Fatal(err, len(final))
	}
	var order []string
	for _, a := range f.Additions {
		var x struct{ Kind string }
		if err := json.Unmarshal(a, &x); err != nil {
			w.t.Fatal(err)
		}
		order = append(order, x.Kind)
	}
	if !slices.IsSorted(order) || len(slices.Compact(slices.Clone(order))) < 3 {
		w.t.Fatal(order)
	}
	found := ""
	for _, o := range others {
		if o.kind == "slots" {
			if found != "" {
				w.t.Fatal("two of them")
			}
			found = string(o.raw)
		}
	}
	return found
}

func (w *world) put(slot int) string {
	w.t.Helper()
	raw := slotsOf(w.t, w.is.Evidence, slot)
	was := ""
	if old, err := w.store.SlotProof(ctx, w.is.Evidence); err == nil {
		was = evidence.Hash(old)
	}
	if err := w.store.PutSlotProof(ctx, w.is.Evidence, was, raw); err != nil {
		w.t.Fatal(err)
	}
	return string(raw)
}

func TestStorageSlotsAreInTheFileThatIsMade(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	one := w.put(1)
	w.open[2] = true
	w.pass(k)
	if w.holds(2) != one {
		t.Fatal("the file has not the slots")
	}
	w.open[3], w.now = true, w.now.Add(6*time.Minute)
	w.pass(k)
	if w.holds(3) != one {
		t.Fatal("they are lost when the file rises")
	}
}

func TestStorageSlotsThatAreAskedLaterComeIntoAFinishedFile(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	k := w.keeper("one")
	w.pass(k)
	w.pass(k)
	if w.holds(3) != "" {
		t.Fatal("slots that nobody asked for")
	}
	before, _ := w.store.Finality(ctx, w.is.Evidence)
	for slot := range 2 { // then further ones, which take the place of the first
		want := w.put(slot)
		w.now = w.now.Add(time.Minute)
		w.pass(k)
		if w.holds(3) != want {
			t.Fatal("the file has not the newest slots")
		}
	}
	if _, err := w.store.Accepted(ctx, before.File); err != nil {
		t.Fatal("the file of before is not given any more: ", err)
	}
	asked := w.asked
	for range 3 {
		w.now = w.now.Add(time.Minute)
		w.pass(k)
	}
	if w.asked != asked {
		t.Fatal("a finished file is made again and again")
	}
	next := w.keeper("one") // nothing but the store is left
	w.pass(next)
	w.pass(next)
	if w.asked != asked || w.holds(3) == "" {
		t.Fatal("after a start the file is made anew, although it has them")
	}
}

// The separate verifier may be older than this addition. Finality never waits for it.
func TestAVerifierThatDoesNotKnowStorageSlots(t *testing.T) {
	for name, late := range map[string]bool{"before the file is made": false, "after it": true} {
		t.Run(name, func(t *testing.T) {
			w := begin(t)
			w.open[2] = true
			old := func(k *Keeper) *Keeper {
				k.Rests = func(c context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
					if strings.Contains(string(file), `"kind":"slots"`) {
						w.asked++
						return nil, fmt.Errorf("%w: addition_unknown", worker.ErrOther)
					}
					return w.rests(c, file, l, s)
				}
				return k
			}
			k := old(w.keeper("one"))
			if late {
				w.pass(k)
			}
			want := w.put(1)
			w.pass(k)
			if w.holds(2) != "" {
				t.Fatal("a file that was refused is given")
			}
			asked := w.asked
			for range 3 {
				w.now = w.now.Add(time.Minute)
				w.pass(k)
			}
			if w.asked != asked {
				t.Fatal("the same refusal is asked for again")
			}
			w.open[3], w.now = true, w.now.Add(6*time.Minute)
			w.pass(k)
			if w.holds(3) != "" {
				t.Fatal("a file that was refused is given")
			}
			// a newer verifier takes them, and when it is taken back the file goes without them again
			n := w.keeper("two")
			w.pass(n)
			w.pass(n)
			if w.holds(3) != want {
				t.Fatal("the newer verifier is not asked")
			}
			back := old(w.keeper("one"))
			w.pass(back)
			w.pass(back)
			if w.holds(3) != "" {
				t.Fatal("the older verifier refuses the file, and it is still given")
			}
		})
	}
}

func TestAVerifierThatDoesNotAnswerIsAskedAgain(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	k := w.keeper("one")
	w.pass(k)
	want := w.put(1)
	was, tried := k.Rests, 0
	k.Rests = func(context.Context, []byte, store.Leg, store.State) ([]worker.Rests, error) {
		tried++
		return nil, errors.New("no answer")
	}
	w.now = w.now.Add(time.Minute)
	w.pass(k)
	if w.holds(3) != "" {
		t.Fatal("not confirmed")
	}
	if w.pass(k); tried != 1 {
		t.Fatalf("asked %d times without a pause", tried)
	}
	k.Rests, w.now = was, w.now.Add(2*time.Minute)
	w.pass(k)
	if w.holds(3) != want {
		t.Fatal("it was not tried again")
	}
}

func TestSlotsStandBesideTheirOwnCoreOnly(t *testing.T) {
	w := begin(t)
	if _, err := evidence.WithSlots(w.own, slotsOf(t, "0x"+strings.Repeat("11", 32), 1)); err == nil {
		t.Fatal("slots of another core")
	}
	raw, err := evidence.WithSlots(w.own, slotsOf(t, w.is.Evidence, 1))
	if err != nil {
		t.Fatal(err)
	}
	if again, err := evidence.WithSlots(raw, slotsOf(t, w.is.Evidence, 1)); err != nil || string(again) != string(raw) {
		t.Fatal("a second time it is another file", err)
	}
	if !strings.HasSuffix(strings.Split(string(raw), `],"core":{"a":1}`)[0], string(slotsOf(t, w.is.Evidence, 1))) {
		t.Fatal(string(raw))
	}
}
