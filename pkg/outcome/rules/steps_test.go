package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type fileSet map[string]string

func (f fileSet) get(name string) []byte {
	if x, ok := f[name]; ok {
		return []byte(x)
	}
	return nil
}

// proves stands for the two Groth16 checks in the tests: proof A starts with the SHA-256 of the public values.
func proves(s Step) bool {
	pv, _ := hex.DecodeString(s.PublicValues[2:])
	sum := sha256.Sum256(pv)
	return strings.HasPrefix(s.ProofA, "0x"+hex.EncodeToString(sum[:]))
}

func heights[V any](m map[string]V) map[uint64]V {
	r := map[uint64]V{}
	for k, v := range m {
		n, _ := strconv.ParseUint(k, 10, 64)
		r[n] = v
	}
	return r
}

// The expected bytes come from testdata/make_vectors.py, which shares no code with steps.go.
func TestStepVectors(t *testing.T) {
	var v struct {
		Format, Prove string
		LightClient   LightClient
		Build         []struct {
			Name   string
			Size   int
			Events []HeaderEvent
			Named  []uint64
			Steps  Steps
			Files  fileSet
			// LightClient replaces the file's where it is given, here and in Check.
			LightClient *LightClient
		}
		Long struct {
			Rule, RestSha256 string
			Count            int
			Segments         []string
			Lengths          []int
		}
		Check []struct {
			Name    string
			Size    int
			Steps   Steps
			Files   fileSet
			Records map[string]Header
			Hops    []struct {
				From, To string
				Steps    []Step
			}
			Named       map[string]string
			Want        string
			LightClient *LightClient
		}
	}
	read(t, "step_vectors.json", &v)
	if len(v.Build) < 12 || len(v.Check) < 84 {
		t.Fatalf("%d and %d cases", len(v.Build), len(v.Check))
	}
	client := func(x *LightClient) LightClient {
		if x != nil {
			return *x
		}
		return v.LightClient
	}
	for _, c := range v.Build {
		s, files, err := stepsOf(client(c.LightClient), c.Events, c.Named, c.Size)
		if err != nil || !reflect.DeepEqual(s, c.Steps) {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.Name, err, encode(s), encode(c.Steps))
		}
		if len(files) != len(c.Files) {
			t.Errorf("%s: %d files, want %d", c.Name, len(files), len(c.Files))
		}
		for name, want := range c.Files {
			if string(files[name]) != want {
				t.Errorf("%s: file %s\n%s\nwant\n%s", c.Name, name, files[name], want)
			}
		}
	}
	for _, c := range v.Check {
		records := heights(c.Records)
		got := checkSteps(client(c.LightClient), c.Steps, heights(c.Named), StepSources{c.Files.get, proves, func(h uint64) (Header, bool) { r, ok := records[h]; return r, ok },
			func(from, to string) []Step {
				for _, h := range c.Hops {
					if h.From == from && h.To == to {
						return h.Steps
					}
				}
				return nil
			}}, c.Size)
		if got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Want)
		}
	}

	var events []HeaderEvent
	for i := range uint64(v.Long.Count) {
		events = append(events, HeaderEvent{To: head(101 + i)})
	}
	s, files, err := StepsOf(v.LightClient, events, []uint64{100 + uint64(v.Long.Count)})
	if err != nil || !slices.Equal(s.Updates.Segments, v.Long.Segments) || len(files) != v.Long.Count/SegmentSteps {
		t.Fatalf("%v %v", err, s.Updates.Segments)
	}
	for i, n := range v.Long.Segments {
		if len(files[n]) != v.Long.Lengths[i] {
			t.Errorf("segment %d has %d bytes, want %d", i, len(files[n]), v.Long.Lengths[i])
		}
	}
	if sum := sha256.Sum256(encode(s.Updates.Rest)); v.Long.RestSha256 != "0x"+hex.EncodeToString(sum[:]) {
		t.Error("another rest")
	}
	if bad := CheckSteps(v.LightClient, s, map[uint64]string{2445: head(2445).Hash}, StepSources{func(n string) []byte { return files[n] }, proves, func(h uint64) (Header, bool) { return head(h), true }, hopper(v.LightClient)}); bad != "" {
		t.Error(bad)
	}
}

// hopper proves every hop in two steps, where there is a height between.
func hopper(lc LightClient) func(from, to string) []Step {
	return func(from, to string) []Step {
		a, _ := number(from)
		b, _ := number(to)
		one := func(a, b uint64) Step { return lc.step(HeaderEvent{To: head(b), Call: callOf(lc, a, b, false)}, a) }
		if b > a+1 {
			return []Step{one(a, a+1), one(a+1, b)}
		}
		return []Step{one(a, b)}
	}
}

// callOf is a direct call with a statement from header a to header b and proofs that hold in these tests.
func callOf(lc LightClient, a, b uint64, agg bool) *Call {
	h := func(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }
	w := func(n uint64) string { return wordOf(n)[2:] }
	p, q := head(a), head(b)
	id, version := "ZKLC/P_step/v3", uint64(3)
	if agg {
		id, version = "ZKLC/P_agg/v1", 1
	}
	pv := h(id) + w(version) + lc.ChainIDHash[2:] + w(p.Height) + p.Hash[2:] + p.NextVals[2:] + w(p.Seconds) + w(uint64(p.Nanos)) +
		w(q.Height) + q.Hash[2:] + q.NextVals[2:] + w(q.Seconds) + w(uint64(q.Nanos)) + w(0) + w(0)
	if !agg {
		pv += w(1)
	}
	raw, _ := hex.DecodeString(pv)
	sum := sha256.Sum256(raw)
	return &Call{"0x" + pv, "0x" + hex.EncodeToString(sum[:]) + strings.Repeat("00", 324), "0x" + strings.Repeat("0b", 260)}
}

func head(h uint64) Header {
	x := func(s string) string { b := sha256.Sum256([]byte(s)); return "0x" + hex.EncodeToString(b[:]) }
	return Header{h, x("header " + dec(h)), x("set"), 1000 + h, uint32(h % 7)}
}

// chain is a light client under random use by honest and hostile callers: long chains of backfills, wrappers, padded proofs.
type chain struct {
	lc     LightClient
	events []HeaderEvent
	stored []uint64
	head   uint64
}

func (c *chain) step(r *rand.Rand) {
	call := func(a, b uint64, backfill bool) *Call {
		if r.IntN(3) == 0 {
			return nil
		}
		k := callOf(c.lc, a, b, !backfill && r.IntN(4) == 0)
		k.ProofA += strings.Repeat("00", r.IntN(2))
		return k
	}
	if r.IntN(3) > 0 {
		from := c.stored[len(c.stored)-1-r.IntN(min(3, len(c.stored)))]
		to := from + 1 + uint64(r.IntN(2))
		if to < c.head && !slices.Contains(c.stored, to) {
			c.events = append(c.events, HeaderEvent{Backfill: true, From: from, To: head(to), Call: call(from, to, true)})
			c.stored = append(c.stored, to)
		}
		return
	}
	to := c.head + 1 + uint64(r.IntN(12))
	c.events = append(c.events, HeaderEvent{To: head(to), Call: call(c.head, to, false)})
	c.head, c.stored = to, append(c.stored, to)
}

// Over random light clients: a writer that comes later, with more events, makes the same bytes; they check; the core never holds a
// full segment; and no step can be left out, doubled, or moved over a cut.
func TestEveryWriterMakesTheSameSteps(t *testing.T) {
	built, refused, longest := 0, 0, 0
	for seed := range uint64(600) {
		r := rand.New(rand.NewPCG(seed, 11))
		size := 2 + r.IntN(4)
		c := &chain{lc: LightClient{"84532", "0x1c", wordOf(5), wordOf(1), wordOf(2), wordOf(3), wordOf(4), head(100)}, stored: []uint64{100}, head: 100}
		for range 40 {
			c.step(r)
		}
		named := []uint64{pick(r, c.stored...), pick(r, c.stored...), pick(r, c.stored...)}
		hashes := map[uint64]string{}
		for _, h := range named {
			hashes[h] = head(h).Hash
		}
		s, files, err := stepsOf(c.lc, c.events, named, size)
		if err != nil {
			t.Fatal(seed, err)
		}
		src := StepSources{func(n string) []byte { return files[n] }, proves, func(h uint64) (Header, bool) { return head(h), slices.Contains(c.stored, h) }, hopper(c.lc)}
		if bad := checkSteps(c.lc, s, hashes, src, size); bad != "" {
			t.Fatalf("seed %d: %s", seed, bad)
		}
		for range 10 {
			c.step(r)
		}
		slices.Reverse(named)
		again, _, err := stepsOf(c.lc, c.events, named, size)
		if err != nil || string(encode(again)) != string(encode(s)) {
			t.Fatalf("seed %d: another writer, other bytes: %v", seed, err)
		}
		built++
		for _, l := range append([]StepList{s.Updates}, s.Backfills...) {
			if len(l.Rest) >= size {
				t.Fatalf("seed %d: a full segment in the core", seed)
			}
			longest = max(longest, len(l.Segments))
		}
		try := func(what string, f func(*Steps)) {
			var x Steps
			_ = json.Unmarshal(encode(s), &x)
			f(&x)
			if string(encode(x)) == string(encode(s)) {
				return
			}
			refused++
			if checkSteps(c.lc, x, hashes, src, size) == "" {
				t.Fatalf("seed %d: %s passes\n%s\n%s", seed, what, encode(s), encode(x))
			}
		}
		for k := range 1 + len(s.Backfills) {
			at := func(x *Steps) *StepList {
				if k == 0 {
					return &x.Updates
				}
				return &x.Backfills[k-1]
			}
			for i := range at(&s).Rest {
				try("a step left out", func(x *Steps) { l := at(x); l.Rest = slices.Delete(l.Rest, i, i+1) })
				try("a step doubled", func(x *Steps) { l := at(x); l.Rest = slices.Insert(l.Rest, i, l.Rest[i]) })
			}
			for i := range at(&s).Segments {
				try("a segment left out", func(x *Steps) { l := at(x); l.Segments = slices.Delete(l.Segments, i, i+1) })
			}
			try("the last segment opened", func(x *Steps) {
				l := at(x)
				if n := len(l.Segments); n > 0 {
					var g segment
					_ = json.Unmarshal(files[l.Segments[n-1]], &g)
					l.Segments, l.Rest = l.Segments[:n-1], append(g.Steps, l.Rest...)
				}
			})
		}
		for i := range s.Backfills {
			try("a path left out", func(x *Steps) { x.Backfills = slices.Delete(x.Backfills, i, i+1) })
		}
	}
	if longest < 4 {
		t.Errorf("the longest path has %d segments", longest)
	}
	t.Logf("%d cores, %d changed ones refused, longest path %d segments", built, refused, longest)
}

// 250 updates, the last one sent through a wrapper (review 5, B1). A wrapped step says where it starts, and the record shows only where
// it ends: without a proof of the hop, one step could stand for all 250.
func TestAWrappedStepHidesNothing(t *testing.T) {
	lc := LightClient{"84532", "0x1c", wordOf(5), wordOf(1), wordOf(2), wordOf(3), wordOf(4), head(100)}
	var events []HeaderEvent
	for i := range uint64(250) {
		events = append(events, HeaderEvent{To: head(110 + 10*i), Call: callOf(lc, 100+10*i, 110+10*i, false)})
	}
	events[249].Call = nil
	last := lc.step(events[249], 100)
	check := func(s Steps, files map[string][]byte, hop []Step) string {
		return CheckSteps(lc, s, map[uint64]string{2600: head(2600).Hash}, StepSources{func(n string) []byte { return files[n] }, proves,
			func(h uint64) (Header, bool) { return head(h), h == 2600 }, func(string, string) []Step { return hop }})
	}
	step := func(a, b uint64) Step { return lc.step(HeaderEvent{To: head(b), Call: callOf(lc, a, b, false)}, a) }
	honest, files, err := StepsOf(lc, events, []uint64{2600})
	if err != nil {
		t.Fatal(err)
	}
	lie := Steps{Backfills: []StepList{}, Updates: StepList{Rest: []Step{last}, Segments: []string{}, To: "2600"}}
	gap, gapFiles, err := StepsOf(lc, slices.Delete(slices.Clone(events), 248, 249), []uint64{2600})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		steps Steps
		files map[string][]byte
		hop   []Step
		want  string
	}{
		{"honest, no hop", honest, files, nil, stepHopMissing},
		{"honest", honest, files, []Step{step(2590, 2600)}, ""},
		{"one step for all, no hop", lie, nil, nil, stepHopMissing},
		{"one step for all, with the honest hop", lie, nil, []Step{step(2590, 2600)}, stepGap},
		{"one step for all, proven", lie, nil, []Step{step(100, 2600)}, ""},
		{"one direct update hidden, no hop", gap, gapFiles, nil, stepHopMissing},
		{"one direct update hidden, with the honest hop", gap, gapFiles, []Step{step(2590, 2600)}, stepGap},
	} {
		if got := check(c.steps, c.files, c.hop); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Events no light client can have written are an error.
func TestHeaderEventsThatCannotBeAreRefused(t *testing.T) {
	lc := LightClient{Checkpoint: head(100)}
	up := func(h uint64) HeaderEvent { return HeaderEvent{To: head(h)} }
	back := func(f, h uint64) HeaderEvent { return HeaderEvent{Backfill: true, From: f, To: head(h)} }
	for name, c := range map[string]struct {
		events []HeaderEvent
		named  uint64
	}{
		"an update below the head":         {[]HeaderEvent{up(110), up(105)}, 110},
		"a backfill above the head":        {[]HeaderEvent{up(110), back(100, 111)}, 110},
		"a backfill of a stored height":    {[]HeaderEvent{up(110), up(120), back(100, 110)}, 110},
		"a backfill from nowhere":          {[]HeaderEvent{up(110), back(103, 105)}, 110},
		"a backfill downwards":             {[]HeaderEvent{up(110), up(120), back(110, 105)}, 110},
		"a named height that is not there": {[]HeaderEvent{up(110)}, 109},
	} {
		if _, _, err := StepsOf(lc, c.events, []uint64{c.named}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The size of core.authorization.steps and of the files, from real encodings. One named path of updates, all direct.
func TestSizeOfTheSteps(t *testing.T) {
	lc := LightClient{"84532", "0x" + strings.Repeat("1c", 20), wordOf(5), wordOf(1), wordOf(2), wordOf(3), wordOf(4), head(19_000_000)}
	e := HeaderEvent{To: head(19_000_100), Call: &Call{"0x" + strings.Repeat("ab", 512), "0x" + strings.Repeat("ab", 356), "0x" + strings.Repeat("ab", 260)}}
	one := len(encode(lc.step(e, 19_000_000))) + 1
	const name = 69 // a quoted SHA-256 and a comma
	if n := len(encode(Steps{Backfills: []StepList{}, Updates: StepList{Rest: []Step{}, Segments: []string{wordOf(1), wordOf(2)}}})) - len(encode(Steps{Backfills: []StepList{}, Updates: StepList{Rest: []Step{}, Segments: []string{wordOf(1)}}})); n != name {
		t.Fatal(n)
	}
	t.Logf("a direct step has %d bytes, a full segment %d", one, SegmentSteps*one)
	for _, perDay := range []int{5, 65} {
		for _, years := range []int{1, 5, 10} {
			n := perDay * 365 * years
			names := n / SegmentSteps * name
			t.Logf("%d a day, %d years: %d steps, %d files of together %d bytes; core: %d bytes of names, %d of steps now, at most %d together",
				perDay, years, n, n/SegmentSteps, n/SegmentSteps*SegmentSteps*one, names, n%SegmentSteps*one, names+(SegmentSteps-1)*one)
			if names > 200_000 {
				t.Errorf("the names alone take %d bytes", names)
			}
		}
	}
	if worst := 4 * (SegmentSteps - 1) * one; worst > 1<<20 {
		t.Errorf("four paths just below a full segment take %d bytes", worst)
	}
}

func TestASegmentHasOneEncoding(t *testing.T) {
	raw := string(encode(segment{ChainID: "84532", Format: segmentFormat, LightClient: "0x1c", Steps: []Step{}}))
	if g, ok := readSegment([]byte(raw)); !ok || g.ChainID != "84532" {
		t.Fatalf("%s: %+v", raw, g)
	}
	for _, bad := range []string{strings.Replace(raw, `"chainId"`, `"ChainId"`, 1), strings.Replace(raw, `{`, `{"CHAINID":"1",`, 1), strings.Replace(raw, `{`, `{"chainId":"1",`, 1),
		strings.TrimSuffix(raw, "}") + `,"CHAINID":"1"}`, raw + " ", raw + "{}", strings.Replace(raw, `{`, `{"more":1,`, 1)} {
		if _, ok := readSegment([]byte(bad)); ok {
			t.Errorf("accepted: %s", bad)
		}
	}
}
