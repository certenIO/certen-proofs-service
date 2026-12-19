package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strings"
	"testing"
)

type vectors struct {
	Format   string            `json:"format"`
	AnchorOf map[string]string `json:"anchorOf"` // what ANCHOR() answers, for every verifier that has one
	Legs     []struct {
		Name, Defect string
		Predecessor  *predecessor // read by draft 1 only
		Facts        Facts
		Want, Draft1 Decision
	} `json:"legs"`
	Effects []struct {
		Name, Defect     string
		Executed, Direct bool
		Declared         []Effect
		Want             EffectResult
		Draft1           string
	} `json:"effects"`
	EntryEffects []struct {
		Name               string
		Executed, Asserter bool
		Want               EffectResult
		Hold               string
	} `json:"entryEffects"`
}

// read decodes a file of testdata and refuses a key that the test does not know.
func read(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatal(name, err)
	}
}

func load(t *testing.T) vectors {
	t.Helper()
	var v vectors
	read(t, "vectors.json", &v)
	if len(v.Legs) < 84 || len(v.Effects) < 9 || len(v.EntryEffects) < 3 {
		t.Fatalf("%d leg and %d effect vectors", len(v.Legs), len(v.Effects))
	}
	return v
}

// Every vector passes on the present rules. This test knows nothing but the file, as another implementation would.
func TestVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.Legs {
		got, err := Decide(c.Facts)
		if err != nil || got != c.Want {
			t.Errorf("%s: %+v, %v, want %+v", c.Name, got, err, c.Want)
		}
	}
	for _, c := range v.Effects {
		if got := Effects(c.Executed, c.Direct, c.Declared); !reflect.DeepEqual(got, c.Want) {
			t.Errorf("%s: %+v, want %+v", c.Name, got, c.Want)
		}
	}
	for _, c := range v.EntryEffects {
		if got, hold := EntryEffects(c.Executed, c.Asserter); !reflect.DeepEqual(got, c.Want) || hold != c.Hold {
			t.Errorf("%s: %+v %q, want %+v %q", c.Name, got, hold, c.Want, c.Hold)
		}
	}
}

// A vector that names a defect (D1 is the decision to drop the early answer) fails on the rules of draft 1, with the wrong answer it
// records; every other vector has one answer under both.
func TestVectorsOnDraft1(t *testing.T) {
	v := load(t)
	seen := map[string]bool{}
	for _, c := range v.Legs {
		if old := decideDraft1(c.Facts, c.Predecessor, v.AnchorOf); old != c.Draft1 {
			t.Errorf("%s: draft 1 gives %+v, recorded %+v", c.Name, old, c.Draft1)
		}
		if c.Defect != "" && c.Draft1 != c.Want {
			seen[c.Defect] = true
		}
		if c.Defect == "" && c.Draft1 != c.Want {
			t.Errorf("%s: the drafts differ and no defect is named", c.Name)
		}
	}
	for _, c := range v.Effects {
		if old := effectsDraft1(c.Executed, c.Direct, c.Declared); old != c.Draft1 {
			t.Errorf("%s: draft 1 gives %s, recorded %s", c.Name, old, c.Draft1)
		}
		if c.Draft1 != c.Want.Verdict {
			seen[c.Defect] = true
		}
	}
	for _, d := range []string{"F1", "F2", "F3", "F4", "F5", "F7", "M6", "M7", "D1", "D13"} {
		if !seen[d] {
			t.Errorf("no vector shows draft 1 failing on %s", d)
		}
	}
}

// predecessor is the leg that afterTx names, as Accumulate holds it; nil when it holds none.
type predecessor struct {
	NotAfter uint64 `json:"notAfter"`
	Time     uint64 `json:"time"`
}

// decideDraft1 is the text of draft 1, C1 to C5, kept to show what it got wrong.
func decideDraft1(f Facts, p *predecessor, anchorOf map[string]string) Decision {
	k := newKernel()
	for _, b := range f.Blocks {
		moved := false
		for _, e := range b.Events {
			var txHash, leaf, by string
			if e.Run != nil && f.Leg.Kind == 1 {
				txHash, leaf, by = e.Run.TxHash, e.Run.Leaf, e.Run.Verifier
			} else if e.Control != nil && f.Leg.Kind == 2 {
				txHash, leaf, by = e.Control.TxHash, e.Control.Leaf, e.Control.Verifier
			}
			if txHash == f.Leg.TxHash {
				if leaf != f.Leg.Leaf {
					return Decision{Hold: holdForeignLeaf}
				}
				if k.proofs[anchorOf[by]+"/"+txHash] {
					return Decision{Status: Executed, Block: b.Number, Authorization: ProvenOnChain, Adapter: by}
				}
				return Decision{Status: Executed, Block: b.Number, Authorization: NotProvenOnChain}
			}
			if e.Control != nil && k.epoch == f.Leg.Epoch {
				moved = true
			}
			k.apply(e)
		}
		reason := ""
		switch {
		case moved:
			reason = EpochMoved
		case f.Leg.AfterTx != "" && p != nil && p.Time <= p.NotAfter && b.Time > p.NotAfter && !k.used[usedKey(1, f.Leg.AfterTx)]:
			reason = AfterTxUnused
		case b.Time > f.Leg.NotAfter:
			reason = WindowPassed
		default:
			continue
		}
		d := Decision{Status: NotExecuted, Reason: reason, Block: b.Number, Authorization: NotProvenOnChain}
		for _, c := range f.Blocks { // first event by block and log
			for _, e := range c.Events {
				if c.Number > b.Number || e.Proof == nil || e.Proof.TxHash != f.Leg.TxHash || d.Authorization == ProvenOnChain {
					continue
				}
				for _, v := range k.set {
					if anchorOf[v.Address] == e.Proof.Anchor {
						d.Authorization, d.Adapter = ProvenOnChain, v.Address
					}
				}
			}
		}
		return d
	}
	return Decision{Hold: holdOpen}
}

func effectsDraft1(executed, direct bool, declared []Effect) string {
	switch {
	case !executed:
		return EffectNotExecuted
	case len(declared) == 0:
		return NoEffectDeclared
	case !direct:
		return Unprovable
	}
	for _, e := range declared {
		if !e.Seen {
			return Unmet
		}
	}
	return Met
}

// world is a kernel as CertenKernel.sol runs it, with its neighbours, driven at random. The release adapters accept only a leaf
// Accumulate holds and their anchor has a proof of. The other verifiers accept anything: they are the attacker.
type world struct {
	r     *rand.Rand
	k     *kernel
	f     Facts
	pre   *predecessor
	ops   int
	back  uint64         // how much too early this epoch of the chain started
	ran   bool           // the leg itself ran
	chain map[string]Leg // the legs on Accumulate, by hash
}

var (
	relA  = Verifier{"A1", "adapter"}
	relB  = Verifier{"A2", "adapter"}
	other = Verifier{"V1", "quorum"}
	spare = Verifier{"V2", "quorum"} // refuses everything
)

func (w *world) accepts(v Verifier, l Leg, leaf string) bool {
	if v == other {
		return true
	}
	row, ok := w.f.Releases[0].releaseRow(v)
	return ok && w.k.proofs[row.Anchor+"/"+l.TxHash] && w.chain[l.TxHash] == l && leaf == l.Leaf
}

// run is the kernel's execute: epoch, window, replay, afterTx, verifier.
func (w *world) run(now uint64, l Leg, v Verifier) *Event {
	in := false
	for _, x := range w.k.set {
		in = in || x == v
	}
	if !w.k.exists || !in || l.Epoch != w.k.epoch || now > l.NotAfter || w.k.used[usedKey(1, l.TxHash)] ||
		l.AfterTx != "" && !w.k.used[usedKey(1, l.AfterTx)] || !w.accepts(v, l, l.Leaf) {
		return nil
	}
	return &Event{Run: &Run{TxHash: l.TxHash, Leaf: l.Leaf, Verifier: v.Address}}
}

// next is the kernel's hash chain with readable names: epoch n comes from epoch n-1 and the salt and hash of CONTROL n, and from nothing else.
func (w *world) next(epoch, salt, txHash string) string {
	for i := 1; i <= w.ops; i++ {
		from := "0"
		if i > 1 {
			from = fmt.Sprintf("e%d", i-1)
		}
		if epoch == from && salt == fmt.Sprintf("s%d", i) && txHash == fmt.Sprintf("c%d", i) {
			return fmt.Sprintf("e%d", i)
		}
	}
	return ""
}

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }

func newWorld(seed uint64) *world {
	r := rand.New(rand.NewPCG(seed, 7))
	w := &world{r: r, k: newKernel(), chain: map[string]Leg{}}
	w.f.Releases = []Release{{Rows: []Row{{"A1", "adapter", "N1"}, {"A2", "adapter", "N2"}}}}
	pre := Leg{TxHash: "pre", Kind: 1, Leaf: "P", Epoch: pick(r, "0", "e1", "e2"), NotAfter: 100 + uint64(r.IntN(12))*100, Time: uint64(r.IntN(12)) * 100}
	leg := Leg{TxHash: "leg", Kind: 1, Leaf: "L", Epoch: pick(r, "0", "e1", "e2", "never"), NotAfter: 100 + uint64(r.IntN(18))*100, Time: uint64(r.IntN(12)) * 100}
	if r.IntN(3) > 0 {
		leg.AfterTx = "pre"
		if r.IntN(4) > 0 {
			w.chain["pre"] = pre
			w.pre = &predecessor{NotAfter: pre.NotAfter, Time: pre.Time}
		}
	}
	w.chain["leg"] = leg
	w.f.Leg = leg
	return w
}

// step makes one block.
func (w *world) step(n uint64) {
	b := Block{Number: n, Time: n * 100, Hash: fmt.Sprintf("b%d", n)}
	if w.f.Leg.ByEpoch { // an epoch of the chain has six blocks, and the first two may come up to four blocks' time too early
		b.ChainEpoch = (n - 1) / 6
		if n > 6 && n%6 == 1 {
			w.back = uint64(w.r.IntN(5)) * 100
		}
		if n%6 == 1 {
			b.Time -= w.back
		} else if n%6 == 2 {
			b.Time -= w.back / 200 * 100
		}
	}
	for range w.r.IntN(4) {
		var e *Event
		switch w.r.IntN(6) {
		case 0:
			if !w.k.exists {
				e = &Event{Create: &Create{Set: pick(w.r, []Verifier{relA}, []Verifier{relA, relB}, []Verifier{relA, other})}}
			}
		case 1:
			if w.k.exists && w.r.IntN(2) == 0 {
				w.ops++
				var by Verifier
				for by == (Verifier{}) {
					by = pick(w.r, w.k.set[:]...)
				}
				c := &Control{TxHash: fmt.Sprintf("c%d", w.ops), Leaf: "c", Verifier: by.Address, NewEpoch: fmt.Sprintf("e%d", w.ops), Salt: fmt.Sprintf("s%d", w.ops)}
				set := w.k.set
				for range w.r.IntN(4) { // the certifier may go and come back, but it must be there at the end
					v := pick(w.r, relA, relB, other, spare)
					x := Change{Add: &v}
					if set.index(v.Address) >= 0 {
						x = Change{Remove: v.Address}
					}
					if after := set; after.change(x) {
						set, c.Changes = after, append(c.Changes, x)
					}
				}
				if set.index(by.Address) < 0 {
					c.Changes = append(c.Changes, Change{Add: &by}) // four candidates for four slots: there is room
				}
				e = &Event{Control: c}
			}
		case 2:
			tx := pick(w.r, "leg", "pre")
			if l, ok := w.chain[tx]; ok && l.Time <= b.Time {
				e = &Event{Proof: &Proof{Anchor: pick(w.r, "N1", "N2"), TxHash: tx}}
			}
		case 3: // the attacker runs the predecessor's hash, or the leg's, under fields of his own
			if w.k.exists {
				e = w.run(b.Time, Leg{TxHash: pick(w.r, "pre", "pre", "pre", "leg"), Kind: 1, Leaf: "Z", Epoch: w.k.epoch, NotAfter: b.Time}, other)
			}
		case 4:
			if l, ok := w.chain["pre"]; ok {
				e = w.run(b.Time, l, pick(w.r, relA, relB, other))
			}
		case 5:
			e = w.run(b.Time, w.f.Leg, pick(w.r, relA, relB, other))
			w.ran = w.ran || e != nil
		}
		if e != nil {
			w.k.apply(*e)
			b.Events = append(b.Events, *e)
		}
	}
	w.f.Blocks = append(w.f.Blocks, b)
}

// violations runs random histories and returns every one in which an answer given at some block is another answer later: a leg said
// to be dead that runs, or an entry that another day would have written differently.
func violations(t *testing.T, seeds int, epochs bool, decide func(Facts, *predecessor) Decision) (bad []string, decided map[string]int) {
	t.Helper()
	decided = map[string]int{}
	for s := range seeds {
		w := newWorld(uint64(s))
		w.f.Leg.ByEpoch = epochs && s%2 == 0
		var first Decision
		for n := uint64(1); n <= 24; n++ {
			w.step(n)
			d := decide(w.f, w.pre)
			if first.Status == "" {
				first = d
				if d.Status != "" {
					decided[d.Status+" "+d.Reason+" "+d.Authorization]++
				}
				continue
			}
			if d != first || first.Status == NotExecuted && w.ran {
				bad = append(bad, fmt.Sprintf("seed %d: %+v, then %+v, ran=%v", s, first, d, w.ran))
				break
			}
		}
	}
	return bad, decided
}

func present(t *testing.T) func(Facts, *predecessor) Decision {
	return func(f Facts, _ *predecessor) Decision {
		d, err := Decide(f)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
}

// Over random histories with a dishonest verifier, no answer is ever contradicted by a later block. Draft 1's are.
func TestAnAnswerIsFinal(t *testing.T) {
	bad, decided := violations(t, 50000, true, present(t))
	if len(bad) > 0 {
		t.Fatalf("%d histories contradict an answer, first: %s", len(bad), bad[0])
	}
	for _, want := range []string{"executed  proven_on_chain", "executed  verifier_not_in_release", "not_executed epoch_moved", "not_executed after_tx_unused", "not_executed window_passed"} {
		n := 0
		for k, c := range decided {
			if strings.HasPrefix(k, want) {
				n += c
			}
		}
		if n < 200 {
			t.Errorf("%q was reached %d times: the histories do not cover it", want, n)
		}
	}
	// The rule for a chain with epochs is needed: without it, the same histories contradict an answer.
	if bad, _ := violations(t, 40000, true, func(f Facts, p *predecessor) Decision {
		f.Leg.ByEpoch = false
		return present(t)(f, p)
	}); len(bad) == 0 {
		t.Error("no history shows why the rule for chain epochs is there")
	} else {
		t.Logf("without the rule for chain epochs %d histories contradict an answer, first: %s", len(bad), bad[0])
	}
	anchors := load(t).AnchorOf
	if bad, _ := violations(t, 40000, false, func(f Facts, p *predecessor) Decision { return decideDraft1(f, p, anchors) }); len(bad) == 0 {
		t.Error("the same histories do not contradict draft 1: the test sees nothing")
	}
}

// A history no chain can have is an error, never an answer.
func TestFactsThatCannotBeAreRefused(t *testing.T) {
	ok := Facts{Leg: Leg{TxHash: "leg", Kind: 1}, Releases: []Release{{}}}
	for name, f := range map[string]func(*Facts){
		"no release":          func(f *Facts) { f.Releases = nil },
		"no hash":             func(f *Facts) { f.Leg.TxHash = "" },
		"no such kind":        func(f *Facts) { f.Leg.Kind = 3 },
		"releases unordered":  func(f *Facts) { f.Releases = []Release{{ValidFrom: 5}, {ValidFrom: 5}} },
		"an empty launch set": func(f *Facts) { f.Blocks = []Block{{Events: []Event{{Create: &Create{}}}}} },
		"five at launch": func(f *Facts) {
			f.Blocks = []Block{{Events: []Event{{Create: &Create{Set: []Verifier{{"a", ""}, {"b", ""}, {"c", ""}, {"d", ""}, {"e", ""}}}}}}}
		},
		"added twice":              func(f *Facts) { f.Blocks = controlled(Change{Add: &relA}) },
		"removed, not there":       func(f *Facts) { f.Blocks = controlled(Change{Remove: "A2"}) },
		"a change that is neither": func(f *Facts) { f.Blocks = controlled(Change{}) },
		"a change that is both":    func(f *Facts) { f.Blocks = controlled(Change{Add: &relB, Remove: "A1"}) },
		"a missing block":          func(f *Facts) { f.Blocks = []Block{{Number: 1}, {Number: 3}} },
		"a chain epoch left out":   func(f *Facts) { f.Leg.ByEpoch, f.Blocks = true, []Block{{Number: 1}, {Number: 2, ChainEpoch: 2}} },
		"a chain epoch goes back":  func(f *Facts) { f.Leg.ByEpoch, f.Blocks = true, []Block{{Number: 1, ChainEpoch: 1}, {Number: 2}} },
		"a run before code":        func(f *Facts) { f.Blocks = []Block{{Events: []Event{{Run: &Run{TxHash: "x"}}}}} },
		"created twice": func(f *Facts) {
			f.Blocks = []Block{{Events: []Event{{Create: &Create{Set: []Verifier{relA}}}, {Create: &Create{Set: []Verifier{relA}}}}}}
		},
	} {
		g := ok
		f(&g)
		if _, err := Decide(g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if d, err := Decide(ok); err != nil || d.Hold != holdKernelNotDeployed {
		t.Errorf("%+v %v", d, err)
	}
}

func controlled(c Change) []Block {
	return []Block{{Events: []Event{{Create: &Create{Set: []Verifier{relA}}}, {Control: &Control{TxHash: "c", NewEpoch: "e1", Changes: []Change{c}}}}}}
}
