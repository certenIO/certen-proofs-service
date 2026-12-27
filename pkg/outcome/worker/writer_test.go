package worker

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A leg that the writer holds is the writer's. The worker does not judge it again, whatever the chain shows.
func TestTheWritersHoldsAreLeftAlone(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	s := judge(t, x, l)
	asked := 0
	w.set(func(_ string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		asked++
		return r, nil
	}, nil)
	for _, hold := range []string{store.NoCredits, store.Contradictory, store.SubmitUnknown, store.Unsure} {
		s.Phase, s.Hold, s.Retry = store.Held, hold, 1
		if err := x.Store.SetState(ctx, l.Key, s); err != nil {
			t.Fatal(err)
		}
		if _, err := x.one(ctx, l); err != nil {
			t.Fatal(err)
		}
		if now, _ := x.Store.State(ctx, l.Key); now != s || asked != 0 {
			t.Errorf("%s: %+v, %d questions", hold, now, asked)
		}
	}
}

// Another entry stands on the account: everything about the leg is read from the chain again, once, and the leg is built anew.
func TestSecondReading(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	d := &dropping{Store: store.NewMemory()}
	x, l := w.worker(d), w.leg(cfdc, cfdcTime)
	first := judge(t, x, l)
	s := first
	s.Phase, s.Hold, s.Retry = store.Held, store.Checking, 1
	if err := x.Store.SetState(ctx, l.Key, s); err != nil {
		t.Fatal(err)
	}
	if d.n != 0 {
		t.Fatal(d.n)
	}
	d.of = common.HexToAddress(l.Kernel)
	if now := look(t, x, l); now != first {
		t.Fatalf("%+v\n%+v", now, first)
	}
	if d.n != 1 {
		t.Errorf("the kernel's logs were thrown away %d times", d.n)
	}
	later(x, time.Minute)
}
