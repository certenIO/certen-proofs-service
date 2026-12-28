package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

type stateVectors struct {
	Format string `json:"format"`
	// NextEpoch is NextEpoch as a table, "epoch salt txHash" to the next epoch. A triple that is not in it gives an epoch nobody has.
	NextEpoch  map[string]string
	Cases      []stateCase
	Releases   []Release
	FirstProof []struct {
		Name           string
		Logs           []ReceiptLog
		Log            int
		Anchor, TxHash string
		Want           bool
	}
}

type stateCase struct {
	Name     string
	Facts    *Facts // when the case is an honest one: core and state must be what the builder makes of these
	Leg      Leg
	Core     Core
	State    State
	Final    map[string]uint64
	Receipts []receiptFile
	Want     string // empty: the addition proves the core
	Draft3   string // what draft 3 says: it knows a state at D only
	// Releases of the case, in list order, when they are not the file's.
	Releases []Release
	// KernelRun names the scenario of kernel_slots.json whose slots the state holds, after CONTROL number KernelControl.
	KernelRun     string
	KernelControl int
	C08           []string // in state_vectors_f.json: the vectors of C08 whose change the case makes
	Base          string   // and the case of state_vectors.json that it changes
}

func loadStates(t *testing.T) stateVectors {
	t.Helper()
	var v stateVectors
	read(t, "state_vectors.json", &v)
	if len(v.Cases) < 173 || len(v.FirstProof) < 6 {
		t.Fatalf("%d and %d cases", len(v.Cases), len(v.FirstProof))
	}
	for i, c := range v.Cases {
		if c.Releases == nil {
			v.Cases[i].Releases = v.Releases
		}
	}
	// Where section F of zkev/1 gives another name, the new file says so; the old one stays as it was written.
	for _, s := range loadSectionF(t).Supersedes {
		i := slices.IndexFunc(v.Cases, func(c stateCase) bool { return c.Name == s.Name })
		if i < 0 || v.Cases[i].Want != s.Was {
			t.Fatalf("%q: not a case that answers %q", s.Name, s.Was)
		}
		if s.Now == "" || s.Now == s.Was { // section F renames a refusal; it never makes one an answer
			t.Fatalf("%q: %q is no other refusal than %q", s.Name, s.Now, s.Was)
		}
		if v.Cases[i].Want = s.Now; v.Cases[i].Draft3 == s.Was {
			v.Cases[i].Draft3 = s.Now
		}
	}
	return v
}

// sectionF is state_vectors_f.json (make_section_f.py): cases changed as C08's vectors change whole files, each naming those vectors.
type sectionF struct {
	Format     string
	Source     string // the format of state_vectors.json that the cases come from
	NextEpoch  map[string]string
	Cases      []stateCase
	Supersedes []struct {
		Name, Was, Now string
		C08            []string
	}
	RowOrder []stateCase // rule 15, which no vector of C08 has
}

func loadSectionF(t *testing.T) sectionF {
	t.Helper()
	var f sectionF
	read(t, "state_vectors_f.json", &f)
	if f.Format != "certen-outcome-state-vectors-f/1" || len(f.Cases) < 17 {
		t.Fatalf("%s with %d cases", f.Format, len(f.Cases))
	}
	return f
}

// Section F, rule 15: the later proofs are taken in the order of the release's rows, not of their blocks.
func TestSectionFRowOrder(t *testing.T) {
	f := loadSectionF(t)
	next := func(epoch, salt, txHash string) string { return f.NextEpoch[epoch+" "+salt+" "+txHash] }
	wants := map[string]int{}
	for _, c := range f.RowOrder {
		wants[c.Want]++
		if got := CheckState(c.Leg, c.Releases, c.Core, c.State, sources(next, c.Final, c.Receipts)); got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Want)
		}
	}
	if len(f.RowOrder) != 2 || wants[""] != 1 || wants[badProofEvent] != 1 {
		t.Errorf("%d cases: %v", len(f.RowOrder), wants)
	}
}

// The names that zkev_ref.py gives C08's vectors for these changes are the names that CheckState gives the same changes here: outcome_form for an
// afterRun that the core may not have, state_events for what the later events may not hold.
func TestSectionFC08Vectors(t *testing.T) {
	f := loadSectionF(t)
	next := func(epoch, salt, txHash string) string { return f.NextEpoch[epoch+" "+salt+" "+txHash] }
	named := 0
	for _, c := range f.Cases {
		if len(c.C08) == 0 {
			t.Errorf("%s names no vector of C08", c.Name)
		}
		named += len(c.C08)
		if got := CheckState(c.Leg, c.Releases, c.Core, c.State, sources(next, c.Final, c.Receipts)); got != c.Want {
			t.Errorf("%s (C08 %v): %q, want %q", c.Name, c.C08, got, c.Want)
		}
	}
	for _, s := range f.Supersedes {
		if len(s.C08) == 0 {
			t.Errorf("%s: another answer without a vector of C08", s.Name)
		}
	}
	if named != 19 { // 15 vectors of C08, four of them twice
		t.Errorf("%d vectors of C08", named)
	}
}

// receiptFile is a receipt file of a CONTROL: the transaction hash it was found by, and what it shows.
type receiptFile struct {
	Of  string
	Log Log
}

// sources are what a verifier has in these tests.
func sources(next func(a, b, c string) string, final map[string]uint64, receipts []receiptFile) StateSources {
	return StateSources{Final: final, NextEpoch: next, Receipt: func(txHash string) (Log, bool) {
		for _, r := range receipts {
			if r.Of == txHash {
				return r.Log, true
			}
		}
		return Log{}, false
	}}
}

func (v stateVectors) next(epoch, salt, txHash string) string {
	return v.NextEpoch[epoch+" "+salt+" "+txHash]
}

// receiptsOf are the receipts of every CONTROL of a history.
func receiptsOf(f Facts) (out []receiptFile) {
	for _, b := range f.Blocks {
		for _, e := range b.Events {
			if e.Control != nil {
				out = append(out, receiptFile{e.Control.TxHash, Log{Number: b.Number, Hash: b.Hash, Event: e}})
			}
		}
	}
	return out
}

// checkDraft3 is draft 3: the state must be the one at D, and nothing may come later.
func checkDraft3(l Leg, rel []Release, c Core, s State, src StateSources) string {
	if s.Number != c.Number {
		return "state_missed"
	}
	return CheckState(l, rel, c, s, src)
}

// Every vector passes on the present rules. This test knows nothing but the file, as another implementation would.
func TestStateVectors(t *testing.T) {
	v := loadStates(t)
	for _, c := range v.Cases {
		if got := CheckState(c.Leg, c.Releases, c.Core, c.State, sources(v.next, c.Final, c.Receipts)); got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Want)
		}
	}
	for _, c := range v.FirstProof {
		if got := FirstProof(c.Logs, c.Log, c.Anchor, c.TxHash); got != c.Want {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
}

func TestStateVectorsCoverAndRebuild(t *testing.T) {
	v := loadStates(t)
	names, missed := map[string]bool{}, 0
	for _, c := range v.Cases {
		if got := checkDraft3(c.Leg, c.Releases, c.Core, c.State, sources(v.next, c.Final, c.Receipts)); got != c.Draft3 {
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
	for _, n := range []string{"", badAuthentication, badBeforeBlock, badBlockTime, badCreated, badHistory, badUsed, badFloor, badAfterTx, badReason, badCanonical, badProofEvent, badAuthorization, badControl, controlMissing, badEdges, edgesMissing} {
		if !names[n] {
			t.Errorf("no case gives %q", n)
		}
	}
}

// The rules of a leg that did not run that CheckState judges (zkev/1, GO-ROWS-FOR-C07 section F): for each, the vectors hold an honest case and one
// that is refused under the rule's name, and CheckState gives that name. state_events, which the worker avoids by writing nothing beyond what the
// rules ask for, is also in the worker's TestSectionF, and so are created_log and outcome_form; 7, 17 and 18 are the worker's.
func TestSectionFVectors(t *testing.T) {
	v := loadStates(t)
	got := map[string]int{}
	for _, c := range v.Cases {
		if CheckState(c.Leg, c.Releases, c.Core, c.State, sources(v.next, c.Final, c.Receipts)) == c.Want {
			got[c.Want]++
		}
	}
	for rule, names := range map[int][]string{
		1: {badForm}, 3: {badBeforeBlock}, 4: {badBlockTime}, 5: {badCreated}, 6: {badHistory}, 8: {controlMissing, badControl}, 9: {badUsed, badEvents}, 10: {badAfterTx, badEvents},
		11: {badFloor}, 13: {badCanonical}, 14: {badEdges, edgesMissing}, 12: {badReason, badForm}, 15: {badProofEvent, badEvents}, 16: {badAuthorization},
	} {
		for _, n := range names {
			if got[n] == 0 {
				t.Errorf("rule %d: no vector is refused as %s", rule, n)
			}
		}
	}
	if got[""] == 0 {
		t.Error("no honest vector")
	}
}

// kernelRuns is what the real CertenKernel logged and stored (testdata/kernel/run.sh).
type kernelRuns struct {
	Format, KernelSource string
	Scenarios            []struct {
		Name     string
		Launch   []Verifier
		Slots    Slots
		Controls []struct {
			TxHash, Leaf, Verifier, NewEpoch, Salt string
			Changes                                []Change
			Slots                                  Slots
		}
	}
}

// The replay gives the real kernel's slots after every CONTROL, and a history of the real logs is proven by the real slots, and by
// no other arrangement of them.
func TestReplayGivesTheRealKernelsSlots(t *testing.T) {
	var runs kernelRuns
	read(t, "kernel_slots.json", &runs)
	slots, controls, moved := map[string]Slots{}, 0, 0
	for _, s := range runs.Scenarios {
		f := Facts{Releases: []Release{{Rows: []Row{{"A1", "adapter", "N1"}}}}, Blocks: []Block{{Number: 1, Hash: "b1", Time: 100, Events: []Event{{Create: &Create{s.Launch}}}}}}
		final := map[string]uint64{"b1": 1}
		k := newKernel()
		if !k.apply(f.Blocks[0].Events[0]) || k.set != s.Slots {
			t.Fatalf("%s: launch %v, real %v", s.Name, k.set, s.Slots)
		}
		slots[s.Name+" 0"] = s.Slots
		for i, c := range s.Controls {
			e := Event{Control: &Control{TxHash: c.TxHash, Leaf: c.Leaf, Verifier: c.Verifier, NewEpoch: c.NewEpoch, Salt: c.Salt, Changes: c.Changes}}
			if got := NextEpoch(k.epoch, c.Salt, c.TxHash); got != c.NewEpoch {
				t.Errorf("%s, CONTROL %d: epoch %s, real %s", s.Name, i+1, got, c.NewEpoch)
			}
			if !k.apply(e) || k.set != c.Slots {
				t.Errorf("%s, CONTROL %d: %v, real %v", s.Name, i+1, k.set, c.Slots)
			}
			slots[fmt.Sprintf("%s %d", s.Name, i+1)] = c.Slots
			n := uint64(i + 2)
			final[fmt.Sprintf("b%d", n)] = n
			f.Blocks = append(f.Blocks, Block{Number: n, Hash: fmt.Sprintf("b%d", n), Time: 100 * n, Events: []Event{e}})
			f.Leg = Leg{TxHash: "leg", Kind: 1, Leaf: "L", Epoch: "never", NotAfter: 100*n - 1, Time: 100}
			core, ok, err := CoreOf(f)
			if err != nil || !ok {
				t.Fatal(s.Name, ok, err)
			}
			state := StateOf(f, core, n)
			for from := range 4 {
				for to := range 4 {
					state.Slots = c.Slots
					state.Slots[from], state.Slots[to] = state.Slots[to], state.Slots[from]
					want := badHistory
					if state.Slots == c.Slots {
						want = ""
					} else {
						moved++
					}
					if got := CheckState(f.Leg, f.Releases, core, state, sources(NextEpoch, final, receiptsOf(f))); got != want {
						t.Errorf("%s, CONTROL %d, slots %d and %d exchanged: %q, want %q", s.Name, i+1, from, to, got, want)
					}
				}
			}
			controls++
		}
	}
	if controls < 100 || moved < 500 {
		t.Errorf("%d CONTROLs, %d other arrangements", controls, moved)
	}
	n := 0
	for _, c := range loadStates(t).Cases {
		if c.KernelRun != "" {
			n++
			if want, ok := slots[fmt.Sprintf("%s %d", c.KernelRun, c.KernelControl)]; !ok || c.State.Slots != want {
				t.Errorf("%s: the vector does not hold the real kernel's slots", c.Name)
			}
		}
	}
	if n < 5 {
		t.Errorf("%d vectors hold slots of the real kernel", n)
	}
}

// Over random histories: the core has the same bytes whenever it is built, every later block proves it, and no block proves
// another core, also when an event after D is left out.
func TestEveryLaterBlockProvesTheSameCore(t *testing.T) {
	cores, proofs, lies := 0, 0, 0
	reasons := map[string]int{}
	for seed := range 3000 {
		w := newWorld(uint64(seed))
		w.f.Leg.ByEpoch = seed%3 == 0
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
			src := sources(w.next, final, receiptsOf(w.f))
			if bad := CheckState(w.f.Leg, w.f.Releases, c, s, src); bad != "" {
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
					for i := range x.Controls {
						cut := x
						cut.Controls = append(append([]ControlStep{}, x.Controls[:i]...), x.Controls[i+1:]...)
						states = append(states, cut)
					}
				}
				for _, x := range states {
					lies++
					if CheckState(w.f.Leg, w.f.Releases, lie, x, src) == "" {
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
		x.Number, x.Hash, x.Time, x.ParentTime, x.ChainEpoch, x.Controls = b.Number, b.Hash, b.Time, 0, b.ChainEpoch, []ControlStep{}
		if i > 0 {
			x.ParentTime = f.Blocks[i-1].Time
		}
		for _, y := range f.Blocks[:i+1] {
			for _, e := range y.Events {
				if e.Control != nil {
					x.Controls = append(x.Controls, controlStep(y, e.Control))
				}
			}
		}
		out = append(out, x)
	}
	return out
}

// epochHistory is a kernel on a chain whose time runs back where its epochs start, with the leg's times inside such a gap. Two things
// hold, as on Adiri, where an epoch lasts hours: each epoch ends after the one before it ended, and starts after the one before that.
func epochHistory(seed uint64) Facts {
	r := rand.New(rand.NewPCG(seed, 13))
	f := Facts{Releases: []Release{{Rows: []Row{{"A1", "adapter", "N1"}}}}}
	var ends []uint64
	now, n, controls := 10+uint64(r.IntN(3)), uint64(0), 0
	created := uint64(1 + r.IntN(5))
	for epoch := range 5 {
		if epoch > 0 {
			now -= min(now-1, uint64(r.IntN(8)))
		}
		if epoch > 1 {
			now = max(now, ends[epoch-2]+1)
		}
		for i, size := 0, 1+r.IntN(4); i < size; i++ {
			if i > 0 {
				now += uint64(r.IntN(4))
			}
			if i == size-1 && epoch > 0 {
				now = max(now, ends[epoch-1]+1)
			}
			n++
			b := Block{Number: n, Hash: fmt.Sprintf("b%d", n), Time: now, ChainEpoch: uint64(epoch)}
			if n == created {
				b.Events = append(b.Events, Event{Create: &Create{Set: []Verifier{relA}}})
			}
			if n >= created && controls < 2 && r.IntN(6) == 0 {
				controls++
				b.Events = append(b.Events, Event{Control: &Control{TxHash: fmt.Sprintf("c%d", controls), Leaf: "c", Verifier: "A1",
					NewEpoch: fmt.Sprintf("e%d", controls), Salt: fmt.Sprintf("s%d", controls)}})
			}
			f.Blocks = append(f.Blocks, b)
		}
		ends = append(ends, now)
	}
	f.Leg = Leg{TxHash: "leg", Kind: 1, Leaf: "L", Epoch: pick(r, "0", "0", "e1"), NotAfter: 8 + uint64(r.IntN(14)), Time: 8 + uint64(r.IntN(14)), ByEpoch: true}
	return f
}

// On a chain with epochs there is one answer: the lowest block after which the leg can never run. The oracle looks at the whole
// history and knows nothing of epochs' ends. Every block is tried with every reason, and only the oracle's block may pass.
func TestOneBlockIsDeadForGood(t *testing.T) {
	seen := map[string]int{}
	for seed := range uint64(15000) {
		f := epochHistory(seed)
		last := f.Blocks[len(f.Blocks)-1]
		var left []bool // after each block, whether the kernel has left the leg's epoch
		exists, had, epoch := []bool{}, false, ""
		final := map[string]uint64{}
		for _, b := range f.Blocks {
			final[b.Hash] = b.Number
			for _, e := range b.Events {
				if e.Create != nil {
					epoch = "0"
				} else {
					epoch = e.Control.NewEpoch
				}
				had = had || epoch == f.Leg.Epoch
			}
			exists, left = append(exists, epoch != ""), append(left, had && epoch != f.Leg.Epoch)
		}
		want, reason := uint64(0), ""
		for i, b := range f.Blocks {
			if !exists[i] || b.Time < f.Leg.Time {
				continue
			}
			dead := true
			for j := i; j < len(f.Blocks) && !left[i]; j++ {
				dead = dead && f.Blocks[j].Time > f.Leg.NotAfter && f.Blocks[j].Time >= f.Leg.Time
			}
			if !dead {
				continue
			}
			if left[i] {
				want, reason = b.Number, EpochMoved
			} else if b.ChainEpoch < last.ChainEpoch {
				want, reason = b.Number, WindowPassed
			}
			break
		}
		d, err := Decide(f)
		if err != nil || d.Block != want || d.Reason != reason {
			t.Fatalf("seed %d: %+v, %v, want block %d, %s\n%+v", seed, d, err, want, reason, f)
		}
		next := func(epoch, salt, txHash string) string { return "e" + txHash[1:] }
		for i, b := range f.Blocks {
			c := Core{Number: b.Number, Hash: b.Hash, Time: b.Time, ChainEpoch: b.ChainEpoch, Authorization: NotProvenOnChain, Controls: []ControlStep{}}
			if i > 0 {
				c.ParentTime = f.Blocks[i-1].Time
			}
			for _, x := range f.Blocks {
				for _, e := range x.Events {
					if e.Create != nil {
						c.Created = Log{Number: x.Number, Hash: x.Hash, Event: e}
					} else if x.Number <= b.Number {
						c.Controls = append(c.Controls, controlStep(x, e.Control))
					}
				}
			}
			for _, c.Reason = range []string{EpochMoved, WindowPassed, AfterTxUnused} {
				s := StateOf(f, c, last.Number)
				got := CheckState(f.Leg, f.Releases, c, s, sources(next, final, receiptsOf(f)))
				if (got == "") != (b.Number == want && c.Reason == reason) {
					t.Fatalf("seed %d: block %d, %s: %q, the answer is block %d, %s\n%+v\nedges %+v", seed, b.Number, c.Reason, got, want, reason, f, s.Edges)
				}
				if got == "" {
					shape := fmt.Sprintf("%s edges=%v", reason, s.Edges != nil)
					if s.Edges != nil {
						shape = fmt.Sprintf("%s before=%d after=%d", reason, len(s.Edges.Before), len(s.Edges.After))
					}
					seen[shape]++
					if c.ParentTime > c.Time {
						seen["earlier than its parent"]++
					}
				}
			}
		}
		if want == 0 {
			seen["none yet"]++
		}
	}
	for _, shape := range []string{"window_passed before=0 after=2", "window_passed before=2 after=2", "epoch_moved edges=false", "epoch_moved before=2 after=0",
		"epoch_moved before=2 after=2", "epoch_moved before=0 after=2", "earlier than its parent"} {
		if seen[shape] < 20 {
			t.Errorf("%q came up %d times", shape, seen[shape])
		}
	}
	t.Log(seen)
}

// A row that is not in the kernel's set does not end the search for later proofs, whatever its anchor is.
func TestRowBetween(t *testing.T) {
	leg := Leg{TxHash: "t", Kind: 1, Leaf: "l", Epoch: "0", NotAfter: 20, Time: 10}
	has, not, other := Row{"A", "hA", "five"}, Row{"C", "hC", "five"}, Row{"O", "hO", "four"}
	for _, rows := range [][]Row{{not, other, has}, {other, not, has}, {not, has, other}} {
		rel := []Release{{ValidFrom: 1, Rows: rows}}
		f := Facts{Leg: leg, Releases: rel, Blocks: []Block{
			{Number: 1, Hash: "b1", Time: 5, Events: []Event{{Create: &Create{Set: []Verifier{{"O", "hO"}, {"A", "hA"}}}}}},
			{Number: 2, Hash: "b2", Time: 15, Events: []Event{{Proof: &Proof{"five", "t"}}}},
			{Number: 3, Hash: "b3", Time: 21},
			{Number: 4, Hash: "b4", Time: 22, Events: []Event{{Proof: &Proof{"four", "t"}}}}}}
		c, ok, err := CoreOf(f)
		if !ok || err != nil || c.Adapter != "A" {
			t.Fatal(ok, err, c)
		}
		from := StateSources{Final: map[string]uint64{"b1": 1, "b2": 2, "b3": 3, "b4": 4}, NextEpoch: NextEpoch, Receipt: func(string) (Log, bool) { return Log{}, false }}
		if bad := CheckState(leg, rel, c, StateOf(f, c, 4), from); bad != "" {
			t.Errorf("%v: %s", rows, bad)
		}
	}
}
