package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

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
	t.Parallel()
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

// Another block decides now, and the chain has replaced the one of before (DESIGN 4). The leg's own messages tell nothing of it, and its row keeps the first outcome: a
// person is called, and the leg waits until reconcile has written down what holds. Then it goes on, and the writer writes what holds.
func TestASecondReadingByAnotherBlock(t *testing.T) {
	t.Parallel()
	x, l, first, now := told(t, func(s *store.State) { s.Block, s.BlockHash = s.Block-1, common.Hash{7}.Hex() })
	again := first
	again.Phase, again.Hold, again.Retry = store.Held, store.Checking, 1
	set(t, x, l, again)
	f := &keeping{Store: x.Store}
	x.Store = f
	round(t, x)
	is, _ := x.Store.State(ctx, l.Key)
	if want := first; is.Phase != store.Held || is.Hold != blockReplaced || goesOn(is) != want || level(t, x, contradiction) != "" || level(t, x, "block_replaced") != "urgent" {
		t.Fatalf("%+v, %q %q", is, level(t, x, contradiction), level(t, x, "block_replaced"))
	}
	n := f.n
	round(t, x)
	if f.n != n {
		t.Error("it is judged in every round, and reconcile does that")
	}
	replaced := store.Correction{Key: l.Key, About: store.Replaced, Number: first.Block, Hash: first.BlockHash, Found: common.Hash{8}.Hex()}
	if err := x.Store.Correct(ctx, replaced); err != nil {
		t.Fatal(err)
	}
	round(t, x)
	if s, _ := x.Store.State(ctx, l.Key); s != is {
		t.Fatalf("it goes on before anybody knows what holds: %+v", s)
	}
	is = now
	is.Phase = store.Verified
	if err := x.Store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is, Blocks: []store.Block{{Hash: is.BlockHash}}}); err != nil {
		t.Fatal(err)
	}
	round(t, x)
	if s, _ := x.Store.State(ctx, l.Key); s != first {
		t.Fatalf("it does not go on: %+v", s)
	}
	if h := heard(t, x, l); strings.Contains(h, now.Evidence[2:]) {
		t.Error("the leg's own messages tell of the second outcome: ", h)
	}
	set(t, x, l, again) // and what is known does not call a person
	if round(t, x); level(t, x, contradiction) != "" {
		t.Error(level(t, x, contradiction))
	}
	if s, _ := x.Store.State(ctx, l.Key); s != first {
		t.Errorf("%+v", s)
	}
}

// The block of before is still on the chain, so no block was replaced: that is a contradiction, and the first outcome stands.
func TestASecondReadingByAnotherBlockWhileTheFirstIsThere(t *testing.T) {
	t.Parallel()
	x, l, first, now := told(t, func(*store.State) {})
	h, err := x.Chains[l.ChainID].Header(ctx, now.Block-1)
	if err != nil {
		t.Fatal(err)
	}
	first.Block, first.BlockHash = now.Block-1, h.Hash().Hex()
	again := first
	again.Phase, again.Hold, again.Retry = store.Held, store.Checking, 1
	set(t, x, l, again)
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != first || level(t, x, contradiction) != "urgent" {
		t.Errorf("%+v, %q", is, level(t, x, contradiction))
	}
}

// line is what the separate verifier says of a leg with this outcome.
func line(l store.Leg, s store.State) []byte {
	some := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	raw, _ := json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": s.Evidence,
		"actionKey": map[string]any{"chainId": fmt.Sprint(l.ChainID), "kernel": l.Kernel, "kind": l.Kind, "legIndex": l.Index, "txHash": l.TxHash},
		"outcome": map[string]any{"status": s.Status, "reason": some(s.Reason), "leaf": s.Leaf, "authorization": s.Authorization, "transaction": some(s.Tx),
			"block": map[string]any{"hash": s.BlockHash, "number": fmt.Sprint(s.Block), "timestamp": fmt.Sprint(s.Time)}},
		"effects": map[string]any{"declaration": some(s.Declaration), "verdict": s.Effect, "which": []int{}, "why": some(s.Why)}})
	return raw
}

// keeping counts what is kept, and knows every row that was written.
type keeping struct {
	store.Store
	n    int
	rows []store.State
}

func (f *keeping) SetState(ctx context.Context, k store.Key, s store.State, pushes ...[]byte) error {
	f.rows = append(f.rows, s)
	return f.Store.SetState(ctx, k, s, pushes...)
}

func (f *keeping) PutFile(ctx context.Context, hash string, raw []byte) error {
	f.n++
	return f.Store.PutFile(ctx, hash, raw)
}

// An older version has lost the first outcome from the row while the leg was held for something else. The second one is not told and does not stand in the row either.
// The gate puts the first one back, and then it is as if it had never been lost.
func TestARowWithoutItsFirstOutcome(t *testing.T) {
	t.Parallel()
	x, l, first, now := told(t, func(s *store.State) { s.Tx = common.Hash{7}.Hex() })
	gap := store.State{Phase: store.Held, Hold: "log_gap"}
	set(t, x, l, gap)
	f := &keeping{Store: x.Store}
	x.Store = f
	round(t, x)
	if slices.ContainsFunc(f.rows, func(s store.State) bool { return s.Tx == now.Tx || s.Evidence == now.Evidence }) {
		t.Error("the row had the second outcome for a moment, and would keep it if the worker were stopped then")
	}
	is, _ := x.Store.State(ctx, l.Key)
	if is.Hold != rowLost || is.Evidence != "" || is.Status != "" || is.Tx != "" || strings.Contains(heard(t, x, l), now.Evidence[2:]) || strings.Contains(heard(t, x, l), now.Tx[2:]) {
		t.Fatalf("%+v %s", is, heard(t, x, l))
	}
	says := func(s store.State) verifier {
		return func([]byte) ([]byte, error) { return line(l, s), nil }
	}
	if err := x.recall(ctx, says(now), l, is); err == nil {
		t.Fatal("the verifier has read something else out of the file")
	}
	running, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	x.Gates(running, says(first), time.Minute)
	is, _ = x.Store.State(ctx, l.Key)
	if is.Hold != rowLost || goesOn(is) != first {
		t.Fatalf("the first outcome is not in the row again:\n%+v\n%+v", is, first)
	}
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != first || level(t, x, contradiction) != "urgent" {
		t.Errorf("%+v, %q", is, level(t, x, contradiction))
	}
}

// The verifier has refused the first evidence, and another version gives another outcome by the same block. Nothing goes on before a person has decided.
func TestAContradictionOfWhatWasRefused(t *testing.T) {
	t.Parallel()
	x, l, first, now := told(t, func(s *store.State) { s.Tx = common.Hash{7}.Hex() })
	x.Build = "new"
	refused := first
	refused.Phase, refused.Hold, refused.Refused = store.Held, "evidence_refused:state", "old"
	set(t, x, l, refused)
	f := &keeping{Store: x.Store}
	x.Store = f
	said := calls(x, contradiction)
	round(t, x)
	is, _ := x.Store.State(ctx, l.Key)
	if is.Hold != Contradicted || is.Evidence != first.Evidence || is.Tx != first.Tx || strings.Contains(heard(t, x, l), now.Evidence[2:]) {
		t.Fatalf("%+v %s", is, heard(t, x, l))
	}
	n := f.n
	for range 3 {
		round(t, x)
	}
	if f.n != n || *said != 1 || level(t, x, contradiction) != "urgent" {
		t.Errorf("%d files more, %d calls, %q", f.n-n, *said, level(t, x, contradiction))
	}
	about, _ := Contradiction(l.Key, first, now.Evidence)
	if err := x.Store.CloseAlarm(ctx, about, "a", "seen", false); err != nil {
		t.Fatal(err)
	}
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != first || level(t, x, contradiction) != "" {
		t.Errorf("a person has ended it, and the leg does not go on with what was told: %+v", is)
	}
}

// What the verifier has refused is built otherwise by another version, and says the same of the leg: that is the leg's own evidence now.
func TestAnotherVersionBuildsItOtherwise(t *testing.T) {
	t.Parallel()
	x, l, first, now := told(t, func(*store.State) {})
	x.Build = "new"
	first.Phase, first.Hold, first.Refused = store.Held, "evidence_refused:state", "old"
	set(t, x, l, first)
	round(t, x)
	if is, _ := x.Store.State(ctx, l.Key); is != now || level(t, x, contradiction) != "" {
		t.Errorf("%+v, %q", is, level(t, x, contradiction))
	}
}
