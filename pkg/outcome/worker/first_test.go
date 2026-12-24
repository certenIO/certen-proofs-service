package worker

import (
	"context"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// told gives a leg whose outcome was told already, by a build that differs from what the chain gives, and both states.
func told(t *testing.T, edit func(*store.State)) (x *Worker, l store.Leg, first, now store.State) {
	t.Helper()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l = w.leg(cfdc, cfdcTime)
	now = judge(t, w.worker(nil), l)
	x = w.worker(nil)
	first = now
	core := []byte(`{"the":"first"}`)
	first.Evidence, first.Size = evidence.Hash(core), len(core)
	file := []byte(`{"additions":[],"core":{"the":"first"},"format":"zkev-file/1","segments":[]}`)
	first.File = evidence.Hash(file)
	edit(&first)
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := x.Store.PutFile(ctx, first.File, file); err != nil {
		t.Fatal(err)
	}
	if err := x.note(ctx, l, first); err != nil {
		t.Fatal(err)
	}
	return x, l, first, now
}

func heard(t *testing.T, x *Worker, l store.Leg) string {
	t.Helper()
	all, err := x.Store.Pushes(ctx, l.Key)
	if err != nil {
		t.Fatal(err)
	}
	out := ""
	for _, p := range all {
		out += string(p.Body) + "\n"
	}
	return out
}

// The round reads the chain a second time for a leg whose outcome was told, and the same deciding block gives something else. One of the two is wrong, and nobody
// knows which: what was told first stands, the gateway hears nothing of the other, both files are kept, and a person is called.
func TestTheOutcomeToldFirstStands(t *testing.T) {
	for name, edit := range map[string]func(*store.State){
		"another outcome":     func(s *store.State) { s.Status, s.Reason, s.Tx = "not_executed", "window_passed", "" },
		"another transaction": func(s *store.State) { s.Tx = common.Hash{7}.Hex() },
		"only another core":   func(*store.State) {},
	} {
		x, l, first, now := told(t, edit)
		again := first
		again.Phase, again.Hold, again.Retry = store.Held, store.Checking, 1
		set(t, x, l, again)
		said := calls(x, contradiction)
		round(t, x)
		if is, _ := x.Store.State(ctx, l.Key); is != first {
			t.Errorf("%s: the first outcome does not stand:\n%+v\n%+v", name, is, first)
		}
		if h := heard(t, x, l); strings.Contains(h, now.Evidence[2:]) || !strings.Contains(h, first.Evidence[2:]) {
			t.Errorf("%s: the gateway hears of the second: %s", name, h)
		}
		if _, err := x.Store.File(ctx, now.File); err != nil {
			t.Errorf("%s: the second file is not kept: %v", name, err)
		}
		if _, err := x.Store.File(ctx, first.File); err != nil {
			t.Errorf("%s: the first file is not kept: %v", name, err)
		}
		round(t, x)
		if level(t, x, contradiction) != "urgent" || *said != 1 {
			t.Errorf("%s: %q, %d calls", name, level(t, x, contradiction), *said)
		}
	}
}

// Another block decides now: the second reading has closed a gap, or the chain has replaced the block (DESIGN 4). The leg goes on with what the chain says.
func TestASecondReadingByAnotherBlock(t *testing.T) {
	x, l, first, now := told(t, func(s *store.State) { s.Block, s.BlockHash = s.Block-1, common.Hash{7}.Hex() })
	first.Phase, first.Hold, first.Retry = store.Held, store.Checking, 1
	set(t, x, l, first)
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != now || level(t, x, contradiction) != "" {
		t.Errorf("%+v, %q", is, level(t, x, contradiction))
	}
}

// keeping counts what is kept.
type keeping struct {
	store.Store
	n int
}

func (f *keeping) PutFile(ctx context.Context, hash string, raw []byte) error {
	f.n++
	return f.Store.PutFile(ctx, hash, raw)
}

// The first outcome was told, and then the leg was held for something else, so its row has it no more. The second build is not told: the leg is held by the name
// of the contradiction, and is not judged again until a person ends the alarm.
func TestAContradictionOfALegWithoutItsFirstOutcome(t *testing.T) {
	x, l, first, now := told(t, func(s *store.State) { s.Tx = common.Hash{7}.Hex() })
	first.Phase, first.Hold, first.Retry = store.Held, store.Checking, 1
	set(t, x, l, first)
	gap := store.State{Phase: store.Held, Hold: "log_gap"}
	if _, err := x.contradicts(ctx, l, first, gap); err != nil { // what Judge does when the second reading gives no outcome
		t.Fatal(err)
	}
	set(t, x, l, gap)
	f := &keeping{Store: x.Store}
	x.Store = f
	said := calls(x, contradiction)
	round(t, x)
	is, _ := x.Store.State(ctx, l.Key)
	if is.Phase != store.Held || is.Hold != Contradicted || is.Evidence != "" || strings.Contains(heard(t, x, l), now.Evidence[2:]) {
		t.Fatalf("%+v %s", is, heard(t, x, l))
	}
	if _, err := x.Store.File(ctx, now.File); err != nil {
		t.Error("the second file is not kept: ", err)
	}
	n := f.n
	for range 3 {
		round(t, x)
	}
	if f.n != n || *said != 1 || level(t, x, contradiction) != "urgent" {
		t.Errorf("%d files more, %d calls, %q", f.n-n, *said, level(t, x, contradiction))
	}
	about, _ := Contradiction(l.Key, now.Block)
	if err := x.Store.CloseAlarm(ctx, about, "a", "the first node lied", false); err != nil {
		t.Fatal(err)
	}
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != now || level(t, x, contradiction) != "" {
		t.Errorf("a person has decided, and the leg does not go on: %+v", is)
	}
}
