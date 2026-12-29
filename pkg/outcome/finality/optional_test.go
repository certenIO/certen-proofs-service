package finality

import (
	"bytes"
	"context"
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

// sick is a separate verifier that does something else than answer over a file with an addition of a kind, for as long as it is ill.
type sick struct {
	w     *world
	kind  string
	ill   bool
	does  func() ([]worker.Rests, error)
	asked int // over such files
}

func (s *sick) rests(ctx context.Context, file []byte, l store.Leg, is store.State) ([]worker.Rests, error) {
	if bytes.Contains(file, []byte(`"kind":"`+s.kind+`"`)) {
		if s.asked++; s.ill {
			return s.does()
		}
	}
	return s.w.rests(ctx, file, l, is)
}

func crash() ([]worker.Rests, error) { return nil, errors.New("the verifier ended with 134") }

func (w *world) sick(k *Keeper, kind string) *sick {
	s := &sick{w: w, kind: kind, ill: true, does: crash}
	k.Rests = s.rests
	return s
}

// minutes goes through so many passes, one a minute.
func (w *world) minutes(k *Keeper, n int) {
	w.t.Helper()
	for range n {
		w.pass(k)
		w.now = w.now.Add(time.Minute)
	}
}

// says requires the level of the row and the kinds of the additions of the file that is served.
func (w *world) says(level uint8, kinds ...string) store.Finality {
	w.t.Helper()
	row, err := w.store.Finality(ctx, w.is.Evidence)
	if err != nil || row.Level != level {
		w.t.Fatalf("level %d, want %d: %+v %v", row.Level, level, row, err)
	}
	file := w.served()
	_, others, final, err := open(file, w.is.Evidence)
	if err != nil || evidence.Hash(file) != row.File || len(final) == 0 {
		w.t.Fatalf("%s: %d proofs %v", row.File, len(final), err)
	}
	var is []string
	for _, a := range others {
		is = append(is, a.kind)
	}
	if !slices.Equal(is, kinds) {
		w.t.Fatalf("the file has %v, want %v", is, kinds)
	}
	return row
}

// The verifier gives no answer over storage slots, whatever happens to it. The file has its level at once, without them, and gets them when the verifier is well.
func TestNoAnswerAboutStorageSlotsDoesNotStopFinality(t *testing.T) {
	for name, does := range map[string]func() ([]worker.Rests, error){
		"it crashes": crash,
		"it hangs": func() ([]worker.Rests, error) {
			return nil, fmt.Errorf("no answer in 5m0s: %w", context.DeadlineExceeded)
		},
		"its client": func() ([]worker.Rests, error) { panic("nil pointer") },
	} {
		t.Run(name, func(t *testing.T) {
			w := begin(t)
			w.open[2], w.open[3] = true, true
			w.put(1)
			k := w.keeper("one")
			s := w.sick(k, "slots")
			s.does = does
			w.minutes(k, 1)
			w.says(3, "control", "hop")
			w.minutes(k, 30*24*60)
			w.says(3, "control", "hop")
			if s.asked < 10 || s.asked > 45 {
				t.Fatalf("asked %d times in 30 days", s.asked)
			}
			s.ill = false
			w.minutes(k, 24*60+1)
			w.says(3, "control", "hop", "slots")
			asked := w.asked
			w.minutes(k, 60)
			if w.asked != asked {
				t.Fatal("a finished file is asked about again")
			}
		})
	}
}

// Slots that come after level 2, and over which there is no answer, do not keep the file from level 3.
func TestSlotsWithoutAnAnswerBetweenTwoLevels(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	k := w.keeper("one")
	s := w.sick(k, "slots")
	w.minutes(k, 2)
	w.put(1)
	w.minutes(k, 60)
	w.says(2, "control", "hop")
	if s.asked > 8 {
		t.Fatalf("asked %d times in an hour", s.asked)
	}
	for asked := s.asked; s.asked == asked; {
		w.minutes(k, 1)
	}
	asked := s.asked // just now, so there is a long pause
	w.open[3] = true
	w.minutes(k, 7)
	if w.says(3, "control", "hop"); s.asked != asked {
		t.Fatal("the pause does not hold when the file rises")
	}
	s.ill = false
	w.minutes(k, 3*60)
	w.says(3, "control", "hop", "slots")
}

// The file of level 2 has the slots already. It rises without them when the verifier crashes over them now, and they are not forgotten.
func TestSlotsThatAFileHadComeBack(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	k := w.keeper("one")
	s := w.sick(k, "slots")
	s.ill = false
	w.put(1)
	w.minutes(k, 1)
	w.says(2, "control", "hop", "slots")
	s.ill, w.open[3] = true, true
	w.minutes(k, 7)
	w.says(3, "control", "hop")
	s.ill = false
	w.minutes(k, 10)
	w.says(3, "control", "hop", "slots")
}

// After an update every kept file is asked about again. One over whose slots the new verifier gives no answer keeps its level without them, and rises.
func TestAKeptFileOverWhoseSlotsThereIsNoAnswerRises(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	w.put(1)
	w.minutes(w.keeper("one"), 1)
	was := w.says(2, "control", "hop", "slots")
	k := w.keeper("two")
	s := w.sick(k, "slots")
	w.minutes(k, 1)
	if row := w.says(2, "control", "hop"); row.By != "two" || s.asked != 1 {
		t.Fatalf("%+v, asked %d times at once", row, s.asked)
	}
	if _, err := w.store.Accepted(ctx, was.File); err != nil {
		t.Fatal("nobody has refused the file of before: ", err)
	}
	w.open[3] = true
	w.minutes(k, 7)
	w.says(3, "control", "hop")
	s.ill = false
	w.minutes(k, 20)
	w.says(3, "control", "hop", "slots")
}

// Slots that are owed are a fault of the chain's finality, for as long as they are, so that a person hears of it.
func TestSlotsWithoutAnAnswerAreAFault(t *testing.T) {
	for _, top := range []uint8{2, 3} { // a file that still waits for a level, and a finished one
		w := begin(t)
		w.open[2], w.open[3] = true, top == 3
		w.put(1)
		k := w.keeper("one")
		s := w.sick(k, "slots")
		looked := 0
		k.Chains, k.Looked = []uint64{84532}, func(uint64) { looked++ }
		w.minutes(k, 5)
		if w.says(top, "control", "hop"); looked != 0 {
			t.Fatal("a look without a fault")
		}
		s.ill = false
		w.minutes(k, 10)
		if w.says(top, "control", "hop", "slots"); looked == 0 {
			t.Fatal("the fault stays")
		}
	}
}

// One crash that passes costs a file its approvers for a moment only, also when this program ends in between.
func TestApproversComeBackAfterACrash(t *testing.T) {
	for name, next := range map[string]bool{"the same program": false, "after a new start": true} {
		t.Run(name, func(t *testing.T) {
			w := named(t)
			w.put(1)
			k := w.keeper("one")
			s := w.sick(k, "authority")
			w.minutes(k, 2)
			was := w.says(3, "control", "hop", "slots")
			s.ill = false
			if next {
				k = w.keeper("one")
				k.Rests = s.rests
			}
			w.minutes(k, 4)
			row := w.says(3, "authority", "control", "hop", "slots")
			if _, err := w.store.Accepted(ctx, was.File); err != nil {
				t.Fatal("whoever kept the hash of the file without them does not get it any more: ", err)
			}
			if row.By != "one" || row.Waits != was.Waits || !slices.Equal(row.Blocks, was.Blocks) {
				t.Fatalf("%+v, and it was %+v", row, was)
			}
			asked := w.asked
			w.minutes(k, 3*24*60)
			if w.asked != asked {
				t.Fatal("a finished file is asked about again")
			}
		})
	}
}

// The approvers come back also to a file that still waits for a higher level.
func TestApproversComeBackBeforeTheNextLevel(t *testing.T) {
	w := named(t)
	w.open[3] = false
	k := w.keeper("one")
	s := w.sick(k, "authority")
	w.minutes(k, 1)
	w.says(2, "control", "hop")
	s.ill = false
	w.minutes(k, 3)
	w.says(2, "authority", "control", "hop")
}

// A verifier that crashes over them each time is asked less and less, and the file keeps its level.
func TestApproversOverWhichItAlwaysCrashes(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	s := w.sick(k, "authority")
	looked := 0
	k.Chains, k.Looked = []uint64{84532}, func(uint64) { looked++ }
	for range 30 {
		w.minutes(k, 24*60)
		w.says(3, "control", "hop")
	}
	if s.asked < 10 || s.asked > 45 || looked < 30*24*60-60 {
		t.Fatalf("asked %d times in 30 days, and %d looks without a fault", s.asked, looked)
	}
}

// Approvers that are refused, or for which there is no room, are asked about once by one program, and a newer verifier is asked again.
func TestRefusedApproversAreNotAskedAboutAgain(t *testing.T) {
	refuses := func() ([]worker.Rests, error) {
		return nil, fmt.Errorf("%w: refused authority_header", worker.ErrOther)
	}
	weak := func(w *world) func() ([]worker.Rests, error) { // it believes no proof of a file that names an approver
		return func() ([]worker.Rests, error) {
			return []worker.Rests{{Role: "a block", Number: "9", Hash: header(9).Hash().Hex(), Basis: "caller", Level: 1}}, nil
		}
	}
	for name, then := range map[string]func(*world) func() ([]worker.Rests, error){
		"refused": func(*world) func() ([]worker.Rests, error) { return refuses }, "without the level": weak,
	} {
		t.Run(name, func(t *testing.T) {
			w := named(t)
			k := w.keeper("one")
			s := w.sick(k, "authority")
			w.minutes(k, 1)
			s.does = then(w)
			w.minutes(k, 5)
			asked := s.asked
			w.minutes(k, 3*24*60)
			if w.says(3, "control", "hop"); s.asked != asked {
				t.Fatalf("asked %d times more", s.asked-asked)
			}
			k = w.keeper("two")
			w.minutes(k, 2)
			w.says(3, "authority", "control", "hop")
		})
	}
}

func TestApproversWithoutRoomAreNotAskedAbout(t *testing.T) {
	w := named(t)
	k := w.keeper("one")
	s := w.sick(k, "authority")
	w.minutes(k, 1)
	was := w.says(3, "control", "hop")
	big := `{"format":"zkev-add/1","kind":"authority","x":"` + strings.Repeat("a", most) + `"},`
	w.own = bytes.Replace(w.own, []byte(approval), []byte(big), 1)
	w.is.File = evidence.Hash(w.own)
	if err := errors.Join(w.store.PutFile(ctx, w.is.File, w.own), w.store.SetState(ctx, w.leg.Key, w.is)); err != nil {
		t.Fatal(err)
	}
	asked := s.asked
	s.ill = false
	w.minutes(k, 5)
	if row := w.says(3, "control", "hop"); row.File != was.File || s.asked != asked {
		t.Fatalf("%+v, asked %d times more", row, s.asked-asked)
	}
}

// Its level is what the separate verifier gives each block by a proof, and not what the file or its row says of itself.
func TestTheLevelIsTheVerifiersWord(t *testing.T) {
	low := func(w *world, basis string, level uint8) func(context.Context, []byte, store.Leg, store.State) ([]worker.Rests, error) {
		return func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error) {
			rests, err := w.rests(ctx, file, l, s)
			if err == nil && bytes.Contains(file, []byte(`"kind":"finality"`)) {
				rests[len(rests)-1].Basis, rests[len(rests)-1].Level = basis, level
			}
			return rests, err
		}
	}
	for _, by := range []struct {
		basis string
		level uint8
	}{{"finality", 2}, {"finality", 1}, {"caller", 3}} {
		w := begin(t)
		w.open[2], w.open[3] = true, true
		k := w.keeper("one")
		k.Rests = low(w, by.basis, by.level)
		w.minutes(k, 3)
		if row, err := w.store.Finality(ctx, w.is.Evidence); err != nil || row.Level != 1 || row.File != "" {
			t.Fatalf("%v: a new file is kept as %+v %v", by, row, err)
		}
		k.Rests = w.rests
		w.minutes(k, 10)
		was := w.says(3, "control", "hop")
		k = w.keeper("two")
		k.Rests = low(w, by.basis, by.level)
		w.minutes(k, 1)
		if row, err := w.store.Finality(ctx, w.is.Evidence); err != nil || row.Level != 1 {
			t.Fatalf("%v: a kept file stays %+v %v", by, row, err)
		}
		if _, err := w.store.Accepted(ctx, was.File); !errors.Is(err, store.ErrAbsent) {
			t.Fatalf("%v: it is still given: %v", by, err)
		}
	}
}

// A crash over the approvers of a kept file after an update: they are asked about a second time at once, as a crash may pass, and
// then after a pause, when they come back.
func TestApproversOfAKeptFileComeBack(t *testing.T) {
	w := named(t)
	w.minutes(w.keeper("one"), 2)
	was := w.says(3, "authority", "control", "hop")
	k := w.keeper("two")
	s := w.sick(k, "authority")
	w.pass(k)
	if w.says(3, "control", "hop"); s.asked != 2 {
		t.Fatalf("asked %d times at once", s.asked)
	}
	s.ill, w.now = false, w.now.Add(time.Minute)
	w.pass(k)
	if row := w.says(3, "authority", "control", "hop"); row.File != was.File {
		t.Fatalf("it is another file than before: %+v", row)
	}
}
