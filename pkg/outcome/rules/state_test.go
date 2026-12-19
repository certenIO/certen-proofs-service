package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

type stateVectors struct {
	Format string `json:"format"`
	Cases  []struct {
		Name   string
		Facts  *Facts // when the case is an honest one: core and state must be what the builder makes of these
		Leg    Leg
		Core   Core
		State  State
		Final  map[string]uint64
		Want   string // empty: the addition proves the core
		Draft3 string // what draft 3 says: it knows a state at D only
	}
	Releases []Release
}

// checkDraft3 is draft 3: the state must be the one at D, and nothing may come later.
func checkDraft3(l Leg, rel []Release, c Core, s State, final map[string]uint64) string {
	if s.Number != c.Number {
		return "state_missed"
	}
	return CheckState(l, rel, c, s, final)
}

func TestStateVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/state_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v stateVectors
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 37 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	names, missed := map[string]bool{}, 0
	for _, c := range v.Cases {
		if got := CheckState(c.Leg, v.Releases, c.Core, c.State, c.Final); got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Want)
		}
		if got := checkDraft3(c.Leg, v.Releases, c.Core, c.State, c.Final); got != c.Draft3 {
			t.Errorf("%s: draft 3 gives %q, recorded %q", c.Name, got, c.Draft3)
		}
		names[c.Want] = true
		if c.Want == "" && c.Draft3 != "" {
			missed++
		}
		if c.Facts != nil {
			core, ok, err := CoreOf(*c.Facts)
			if err != nil || !ok || !reflect.DeepEqual(core, c.Core) {
				t.Errorf("%s: built core %+v, %v %v", c.Name, core, ok, err)
			}
			if s := StateOf(*c.Facts, core, c.State.Number); !reflect.DeepEqual(s, c.State) {
				t.Errorf("%s: built state %+v", c.Name, s)
			}
		}
	}
	if missed < 7 {
		t.Errorf("only %d cases show draft 3 without an answer where there is one", missed)
	}
	for _, n := range []string{"", badAuthentication, badBeforeBlock, badCreated, badHistory, badUsed, badFloor, badAfterTx, badReason, badCanonical, badProofEvent, badAuthorization} {
		if !names[n] {
			t.Errorf("no case gives %q", n)
		}
	}
}

// Over random histories: the core has the same bytes whenever it is built, every later block proves it, and no block proves
// another core, also when an event after D is left out.
func TestEveryLaterBlockProvesTheSameCore(t *testing.T) {
	cores, proofs, lies := 0, 0, 0
	reasons := map[string]int{}
	for seed := range 3000 {
		w := newWorld(uint64(seed))
		var first []byte
		final := map[string]uint64{}
		for n := uint64(1); n <= 24; n++ {
			w.step(n)
			final[fmt.Sprintf("b%d", n)] = n
			c, ok, err := CoreOf(w.f)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				continue
			}
			raw, _ := json.Marshal(c)
			if first == nil {
				first, cores = raw, cores+1
				reasons[c.Reason+" "+c.Authorization]++
			}
			if !bytes.Equal(raw, first) {
				t.Fatalf("seed %d: another core at block %d\n%s\n%s", seed, n, first, raw)
			}
			s := StateOf(w.f, c, n)
			if bad := CheckState(w.f.Leg, w.f.Releases, c, s, final); bad != "" {
				t.Fatalf("seed %d, W %d: %s\ncore %s\nstate %+v", seed, n, bad, raw, s)
			}
			proofs++
			if n%4 != 0 {
				continue
			}
			for _, lie := range liesAbout(w.f, c) {
				states := []State{s, StateOf(w.f, lie, n)}
				for _, x := range states[:2] {
					for i := range x.Later {
						cut := x
						cut.Later = append(append([]Log{}, x.Later[:i]...), x.Later[i+1:]...)
						states = append(states, cut)
					}
				}
				for _, x := range states {
					lies++
					if CheckState(w.f.Leg, w.f.Releases, lie, x, final) == "" {
						raw2, _ := json.Marshal(lie)
						t.Fatalf("seed %d, W %d: a false core passes\ntrue  %s\nfalse %s\nstate %+v", seed, n, raw, raw2, x)
					}
				}
			}
		}
	}
	for _, r := range []string{EpochMoved, AfterTxUnused, WindowPassed} {
		if reasons[r+" "+ProvenOnChain] < 50 || reasons[r+" "+NotProvenOnChain] < 50 {
			t.Errorf("%s is hardly covered: %v", r, reasons)
		}
	}
	t.Logf("%d cores, %d honest additions, %d false cores refused", cores, proofs, lies)
}

// liesAbout are cores that differ from the true one in one claim, built from genuine events of the same chain.
func liesAbout(f Facts, c Core) (out []Core) {
	for _, r := range []string{EpochMoved, AfterTxUnused, WindowPassed} {
		if r != c.Reason {
			x := c
			x.Reason, x.AfterRun = r, nil
			out = append(out, x)
			for _, b := range f.Blocks {
				for _, e := range b.Events {
					if e.Run != nil && e.Run.TxHash == f.Leg.AfterTx {
						x.AfterRun = &Log{Number: b.Number, Hash: b.Hash, Event: e}
						out = append(out, x)
					}
				}
			}
		}
	}
	for _, a := range [][2]string{{NotProvenOnChain, ""}, {VerifierNotInRelease, ""}, {ProvenOnChain, "A1"}, {ProvenOnChain, "A2"}} {
		if a[0] == c.Authorization && a[1] == c.Adapter {
			continue
		}
		x := c
		x.Authorization, x.Adapter, x.Proof = a[0], a[1], nil
		out = append(out, x)
		seen := map[string]bool{}
		for _, b := range f.Blocks {
			for _, e := range b.Events {
				if e.Proof != nil && e.Proof.TxHash == f.Leg.TxHash && a[0] == ProvenOnChain {
					x.Proof = &Log{Number: b.Number, Hash: b.Hash, First: !seen[e.Proof.Anchor], Event: e}
					seen[e.Proof.Anchor] = true
					out = append(out, x)
				}
			}
		}
	}
	// another deciding block, with the CONTROLs that go with it
	for i, b := range f.Blocks {
		if b.Number == c.Number {
			continue
		}
		x := c
		x.Number, x.Hash, x.Time, x.ParentTime, x.Controls = b.Number, b.Hash, b.Time, 0, []Log{}
		if i > 0 {
			x.ParentTime = f.Blocks[i-1].Time
		}
		epoch := "0"
		for _, y := range f.Blocks[:i+1] {
			for _, e := range y.Events {
				if e.Control != nil {
					x.Controls = append(x.Controls, Log{Number: y.Number, Hash: y.Hash, From: epoch, Event: e})
					epoch = e.Control.NewEpoch
				}
			}
		}
		out = append(out, x)
	}
	return out
}
