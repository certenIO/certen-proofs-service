package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A payment of an EVM leg that never ran and a leg held back for it, as 5795fb27 was: on Midnight, and as the near-miss on a chain that this worker
// has. The EVM leg gets its outcome with evidence, as any other. No message and no row is about the Midnight leg. A worker stopped at any of its
// writes, and started again, ends with the same file and the same messages, each once.
func TestEVMLegBesideAMidnightLeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.without()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	raw := w.s.Intents[cfdc]
	in, err := accumulate.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	one := derivation.EncodeIndex(in.Legs)
	for name, second := range map[string]uint64{"on Midnight": 6436001, "on a chain of this worker": base} {
		t.Run(name, func(t *testing.T) {
			other := in.Legs[0]
			other.ChainID, other.Kernel = new(big.Int).SetUint64(second), [20]byte{7}
			both := withIndex(raw, one, derivation.EncodeIndex([]derivation.Leg{in.Legs[0], other}), true)
			of, err := accumulate.Open(both)
			if err != nil || len(of.Legs) != 2 || of.Payloads != 2 {
				t.Fatal(err)
			}
			l := store.Leg{Key: Key(of.Legs[0], of.TxHash), Operators: 2, Record: recordOf(both, of.TxHash, cfdcTime)}
			whole := w.worker(nil)
			want := judge(t, whole, l)
			if c := built(t, whole, want, rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, w.s.Head()-2); c.Leg.LegIndex != 0 {
				t.Fatalf("%+v", c.Leg)
			}
			file := fileOf(t, whole, want)
			told, err := whole.Store.Pushes(ctx, l.Key)
			if err != nil || len(told) != 2 {
				t.Fatalf("%d messages, %v", len(told), err)
			}
			for _, p := range told {
				if !strings.Contains(string(p.Body), `"legIndex":0,"legCount":2,"chainId":84532,`) {
					t.Errorf("%s", p.Body)
				}
			}
			first := w.worker(nil)
			for _, after := range []bool{false, true} {
				for n := 1; ; n++ {
					kept := store.NewMemory()
					c, stop := context.WithCancel(ctx)
					s := &stopping{Store: kept, left: n, after: after, stop: stop}
					first.Store, first.Chains[base].taken = s, nil
					if err := kept.AddLeg(ctx, l); err != nil {
						t.Fatal(err)
					}
					err := first.Pass(c)
					stop()
					if s.left > 0 {
						if err != nil || n < 3 {
							t.Fatalf("only %d writes, %v", n-1, err)
						}
						break
					}
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("stopped at write %d: %v", n, err)
					}
					first.Store, first.Chains[base].taken = kept, nil
					if err := first.Pass(ctx); err != nil {
						t.Fatal(err)
					}
					got, err := kept.State(ctx, l.Key)
					if err != nil || got != want {
						t.Fatalf("stopped at write %d: %+v, %v", n, got, err)
					}
					if again, err := kept.File(ctx, got.File); err != nil || !bytes.Equal(again, file) {
						t.Fatalf("stopped at write %d: another file, %v", n, err)
					}
					waiting, err := kept.WaitingPushes(ctx)
					if err != nil || !slices.EqualFunc(waiting, told, func(a, b store.Push) bool { return a.Key == b.Key && bytes.Equal(a.Body, b.Body) }) {
						t.Fatalf("stopped at write %d: %d messages, %v", n, len(waiting), err)
					}
					if all, err := kept.All(ctx); err != nil || len(all) != 1 {
						t.Fatalf("stopped at write %d: %d rows, %v", n, len(all), err)
					}
				}
			}
		})
	}
}

// The report names the legs that another writer serves, once they are known, and calls nobody for them.
func TestReportNamesTheOthers(t *testing.T) {
	t.Parallel()
	w := &Worker{Store: store.NewMemory(), Log: t.Logf}
	got := func() (out map[string]json.RawMessage) {
		t.Helper()
		raw, err := w.Report(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	var legs []store.Elsewhere
	if _, there := got()["servedElsewhere"]; there {
		t.Error("without a feed")
	}
	w.Others = func() []store.Elsewhere { return legs }
	if _, there := got()["servedElsewhere"]; there {
		t.Error("before the store is read")
	}
	legs = []store.Elsewhere{}
	if is := got(); string(is["servedElsewhere"]) != "[]" {
		t.Errorf("none: %s", is["servedElsewhere"])
	}
	legs = []store.Elsewhere{{Tx: "ab", Leg: 1, ChainID: 6436001, By: "x"}}
	is := got()
	if string(is["servedElsewhere"]) != `[{"tx":"ab","leg":1,"chainId":6436001,"by":"x"}]` || string(is["alarms"]) != "{}" {
		t.Errorf("%s, alarms %s", is["servedElsewhere"], is["alarms"])
	}
}
