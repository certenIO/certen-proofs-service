package accwrite

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A test network with one operator: two of its nodes do, when the config names the network as the nodes do. Everywhere else two operators are needed.
func TestOneOperatorNetwork(t *testing.T) {
	leg := func(w *world) store.Leg { // as the worker keeps it when one operator's nodes gave it
		l := w.leg(store.NewMemory(), base, 1, "")
		l.Operators = 1
		s := w.outcome[l.Key]
		raw := []byte(`{"additions":[{"core":"` + s.Evidence + `","kind":"state"}],"core":{"leg":1},"format":"zkev-file/1","segments":[]}`)
		if err := errors.Join(w.store.AddLeg(ctx, l), w.store.PutFile(ctx, s.File, raw), w.store.SetState(ctx, l.Key, s)); err != nil {
			t.Fatal(err)
		}
		return l
	}
	on := func(name string) *world {
		w := newWorld(t)
		w.l.network, w.one = "DevNet", name
		return w
	}

	w := on("DevNet")
	l := leg(w)
	w.read = func(accumulate.Node) (accumulate.Record, error) { return l.Record, nil }
	w.passes(w.start(), 3)
	w.written(l)
	if !strings.Contains(strings.Join(w.heard, "\n"), `NOTE: the writer takes 2 node(s) of one operator for two operators, for this is the test network "DevNet"`) {
		t.Error("nobody hears of it")
	}

	// a config with one node: it writes, and still only what the node says of the leg
	w = on("DevNet")
	w.nodes = w.nodes[:1]
	l = leg(w)
	w.read = func(accumulate.Node) (accumulate.Record, error) { return l.Record, nil }
	w.passes(w.start(), 3)
	w.written(l)
	w = on("DevNet")
	w.nodes = w.nodes[:1]
	l = leg(w)
	w.read = func(accumulate.Node) (accumulate.Record, error) { r := l.Record; r.Time++; return r, nil }
	if w.passes(w.start(), 3); w.l.submitted != 0 {
		t.Error("written though the node says something else of the leg")
	}

	for name, x := range map[string]struct {
		one   string
		spoil func(*world)
		want  string
	}{
		"another network":               {"Kermit", func(*world) {}, `of the network "DevNet"`},
		"another case":                  {"devnet", func(*world) {}, `of the network "DevNet"`},
		"the main network":              {"MainNet", func(w *world) { w.l.network = "MainNet" }, "never for the main network"},
		"one node, and no such network": {"", func(w *world) { w.nodes = w.nodes[:1] }, "two operators"},
		"one node of another network":   {"Kermit", func(w *world) { w.nodes = w.nodes[:1] }, `of the network "DevNet"`},
		"no node":                       {"DevNet", func(w *world) { w.nodes = nil }, "needs Accumulate nodes"},
		"one of two is away":            {"DevNet", func(w *world) { w.nodes[1].set(func(string, map[string]any, map[string]any) error { return errDead }) }, "must answer: 2"},
		"one node, twice":               {"DevNet", func(w *world) { w.nodes[1] = w.nodes[0] }, "lead to one node"},
		"one is of another": {"DevNet", func(w *world) {
			w.nodes[1].set(func(kind string, _ map[string]any, a map[string]any) error {
				if kind == "node-info" {
					a["network"] = "MainNet"
				}
				return nil
			})
		}, `of the network "MainNet"`},
	} {
		w := on(x.one)
		x.spoil(w)
		if _, err := w.writer(w.store); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// one of the two nodes must not be silent about the leg, nor say something else of it; only the second says something against the leg
	for name, second := range map[string]func(l store.Leg) (accumulate.Record, error){
		"silent":       func(store.Leg) (accumulate.Record, error) { return accumulate.Record{}, errDead },
		"another time": func(l store.Leg) (accumulate.Record, error) { l.Record.Time++; return l.Record, nil },
	} {
		against := 1
		if name == "silent" {
			against = 0
		}
		w := on("DevNet")
		l := leg(w)
		w.read = func(n accumulate.Node) (accumulate.Record, error) {
			if n.API == w.nodes[1].url {
				return second(l)
			}
			return l.Record, nil
		}
		w.passes(w.start(), 3)
		if w.l.submitted != 0 || w.alarms("too_few_operators") != against {
			t.Errorf("%s: written on the word of one node", name)
		}
	}

	// A node that says it has no such transaction has answered, and so has one that gives other facts, though the other one is silent. Each is told at once as what it is.
	// While enough nodes are silent that may have the leg, it is the silence that is told.
	none := fmt.Errorf("op: %w", accumulate.ErrNotOnMainChain)
	good, other := func(l store.Leg) (accumulate.Record, error) { return l.Record, nil }, func(l store.Leg) (accumulate.Record, error) { l.Record.Time++; return l.Record, nil }
	fails := func(err error) func(store.Leg) (accumulate.Record, error) {
		return func(store.Leg) (accumulate.Record, error) { return accumulate.Record{}, err }
	}
	for name, x := range map[string]struct {
		nodes [2]func(store.Leg) (accumulate.Record, error)
		words string
	}{
		"silent, and other facts":         {[2]func(store.Leg) (accumulate.Record, error){fails(errDead), other}, "gives it with other facts"},
		"silent, and no such transaction": {[2]func(store.Leg) (accumulate.Record, error){fails(errDead), fails(none)}, "says: op: " + accumulate.ErrNotOnMainChain.Error()},
		"good, and no such transaction":   {[2]func(store.Leg) (accumulate.Record, error){good, fails(none)}, "1 of the 2 nodes"},
		"both wait for signatures":        {[2]func(store.Leg) (accumulate.Record, error){fails(fmt.Errorf("%w: %w", accumulate.ErrPending, none)), fails(fmt.Errorf("%w: %w", accumulate.ErrPending, none))}, "0 of the 2 nodes"},
	} {
		w := on("DevNet")
		l := leg(w)
		w.read = func(n accumulate.Node) (accumulate.Record, error) {
			if n.API == w.nodes[1].url {
				return x.nodes[1](l)
			}
			return x.nodes[0](l)
		}
		w.passes(w.start(), 3)
		if all := strings.Join(w.heard, "\n"); w.l.submitted != 0 || w.alarms("too_few_operators") != 1 || !strings.Contains(all, x.words) || strings.Contains(all, "they do not answer") {
			t.Errorf("%s: %s", name, all)
		}
	}

	// one node shows nothing of the account: nothing is known, and nothing written
	w = on("DevNet")
	l = leg(w)
	w.read = func(accumulate.Node) (accumulate.Record, error) { return l.Record, nil }
	x := w.start()
	w.nodes[1].set(func(kind string, _ map[string]any, _ map[string]any) error {
		if kind == "chain" {
			return errDead
		}
		return nil
	})
	if w.passes(x, 3); w.l.submitted != 0 {
		t.Error("written though one node only shows the account")
	}
}

// The Accumulate nodes are silent for some hours. That is one trouble with its own name, however many legs wait, and nothing is said against any of them. When the nodes are
// there again the trouble is over and the legs are written.
func TestSilentNodesAreOneTrouble(t *testing.T) {
	w := newWorld(t)
	w.l.network, w.one = "DevNet", "DevNet"
	records := map[string]accumulate.Record{}
	var legs []store.Leg
	for i := range 3 {
		l := w.leg(store.NewMemory(), base, byte(i+1), "")
		l.Operators = 1
		s := w.outcome[l.Key]
		raw := []byte(`{"additions":[{"core":"` + s.Evidence + `","kind":"state"}],"core":{"leg":` + fmt.Sprint(i+1) + `},"format":"zkev-file/1","segments":[]}`)
		if err := errors.Join(w.store.AddLeg(ctx, l), w.store.PutFile(ctx, s.File, raw), w.store.SetState(ctx, l.Key, s)); err != nil {
			t.Fatal(err)
		}
		legs, records[l.TxHash] = append(legs, l), l.Record
	}
	silent := true
	x := w.start()
	x.Read = func(_ context.Context, _ accumulate.Node, hash [32]byte) (accumulate.Record, error) {
		if silent {
			return accumulate.Record{}, errDead
		}
		return records["0x"+hex.EncodeToString(hash[:])], nil
	}
	w.passes(x, 2)
	if w.alarms(noAnswer) != 0 {
		t.Fatalf("a person is called at once: %q", w.heard)
	}
	for range 4 {
		w.l.block(50 * time.Minute)
		w.passes(x, 2)
	}
	if w.alarms("too_few_operators") != 0 || w.alarms(noAnswer) != 1 || w.l.submitted != 0 {
		t.Fatalf("%d legs are blamed, and the outage is told %d times: %s", w.alarms("too_few_operators"), w.alarms(noAnswer), strings.Join(w.heard, "\n"))
	}
	if all := strings.Join(w.heard, "\n"); !strings.Contains(all, silence+": "+noAnswer+": they do not answer") || !strings.Contains(all, "and 3 wait") || !strings.Contains(all, errDead.Error()) {
		t.Fatal(all)
	}
	silent = false
	w.passes(x, 3)
	for _, l := range legs {
		w.written(l)
	}
	if list, _ := w.store.Troubles(ctx); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
}
