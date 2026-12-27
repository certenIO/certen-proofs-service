package zkev

import (
	"strings"
	"testing"
)

// realSteps gives the row of the light client and the direct steps of a base, in order from its checkpoint.
func realSteps(t testing.TB) (*stepRow, []*step) {
	t.Helper()
	s := baseFile(t, ranDirect)
	r := newReader(string(canonicalBytes(t, at(s.core(), "authorization", "steps", "updates", "rest"))))
	steps := r.steps()
	if !r.done() || len(steps) < 5 {
		t.Fatal("the base has no steps")
	}
	for _, d := range s.list.releases[0].deployments {
		if d.chainID == "84532" && hexOf(d.lightClient[:]) == at(s.core(), "authorization", "lightClient") {
			return d.stepRow(), steps
		}
	}
	t.Fatal("no row")
	return nil, nil
}

func newWalk(row *stepRow, missed *[]string) *stepWalk {
	w := newStepWalk(row)
	w.miss = func(name, _ string) { *missed = append(*missed, name) }
	w.segment = func(word) (string, bool) { return "", false }
	w.records = &tableRecords{}
	return w
}

// headerAfter is the header to which a step leads, from its public values.
func headerAfter(s *step) header {
	pv := unhex(s.publicValues)
	at := func(i int) word { return word(pv[32*i : 32*i+32]) }
	return header{height: lastEight(at(8)), hash: at(9), nextVals: at(10), seconds: lastEight(at(11)), nanos: lastEight(at(12))}
}

// TestStepStatement: the words of a step (ZKEV1.md 6.4), judged before the proofs.
func TestStepStatement(t *testing.T) {
	row, steps := realSteps(t)
	var missed []string
	from := row.checkpoint
	if to, err := newWalk(row, &missed).direct(steps[0], from, false); err != nil || to != headerAfter(steps[0]) {
		t.Fatalf("the step of the base: %v %v", to, err)
	}
	change := func(f func(pv []byte)) *step {
		x := *steps[0]
		pv := unhex(x.publicValues)
		f(pv)
		x.publicValues = hexOf(pv)[2:]
		return &x
	}
	put := func(i int, w word) *step { return change(func(pv []byte) { setWord(pv, i, w) }) }
	for i := 0; i < 8; i++ {
		x := change(func(pv []byte) { pv[32*i+31] ^= 1 })
		if _, err := newWalk(row, &missed).direct(x, from, false); nameOf(err) != "step_statement" {
			t.Errorf("word %d: %v", i, err)
		}
	}
	above := func(n uint64) word { w := wordOf(n); w[0] = 1; return w }
	next := headerAfter(steps[0])
	lower := *steps[0]
	lower.to = from.height
	for name, x := range map[string]*step{
		"height-wide":      put(8, above(next.height)),
		"height-other":     put(8, wordOf(next.height+1)),
		"height-the-same":  func() *step { x := put(8, wordOf(from.height)); x.to = from.height; return x }(),
		"seconds-wide":     put(11, above(next.seconds)),
		"seconds-earlier":  put(11, wordOf(from.seconds-1)),
		"nanos-wide":       put(12, above(next.nanos)),
		"nanos-a-second":   put(12, wordOf(1e9)),
		"time-the-same":    change(func(pv []byte) { setWord(pv, 11, wordOf(from.seconds)); setWord(pv, 12, wordOf(from.nanos)) }),
		"no-items":         put(15, word{}),
		"to-another":       &lower,
		"other-program-A":  func() *step { x := *steps[0]; x.programA[0] ^= 1; return &x }(),
		"other-program-B":  func() *step { x := *steps[0]; x.programB[0] ^= 1; return &x }(),
		"public-values-15": func() *step { x := *steps[0]; x.publicValues = x.publicValues[64:]; return &x }(),
		"no-public-values": func() *step { x := *steps[0]; x.publicValues = ""; return &x }(),
	} {
		if _, err := newWalk(row, &missed).direct(x, from, false); nameOf(err) != "step_statement" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newWalk(row, &missed).direct(put(15, wordOf(2)), from, true); nameOf(err) != "step_statement" {
		t.Errorf("a backfill of two items: %v", err)
	}
	if _, err := newWalk(row, &missed).direct(put(15, wordOf(1)), from, true); nameOf(err) == "step_statement" {
		t.Errorf("a backfill of one item: %v", err)
	}
	later := from
	later.height++
	if _, err := newWalk(row, &missed).direct(steps[0], later, false); nameOf(err) != "step_chain_gap" {
		t.Errorf("a step from another height: %v", err)
	}
	for _, w := range []struct{ other func(h *header) }{{func(h *header) { h.hash[0] ^= 1 }}, {func(h *header) { h.nextVals[0] ^= 1 }},
		{func(h *header) { h.seconds-- }}, {func(h *header) { h.nanos ^= 1 }}} {
		h := from
		w.other(&h)
		if _, err := newWalk(row, &missed).direct(steps[0], h, false); nameOf(err) != "step_statement" {
			t.Errorf("a step from another header: %v", err)
		}
	}
}

func segmentOf(t testing.TB, row *stepRow, steps []any) (word, string) {
	t.Helper()
	b := canonicalBytes(t, object{"chainId": row.chainID, "format": formatSegment, "lightClient": hexOf(row.lightClient[:]), "steps": steps})
	return sha(b), string(b)
}

// TestPaths: segments, the cut, wrapped steps, and what stands behind a missing part (ZKEV1.md 6.4).
func TestPaths(t *testing.T) {
	row, steps := realSteps(t)
	row.segmentLength = 2
	raw := at(baseFile(t, ranDirect).core(), "authorization", "steps", "updates", "rest").([]any)
	one, oneText := segmentOf(t, row, raw[:2])
	two, twoText := segmentOf(t, row, raw[2:4])
	long, longText := segmentOf(t, row, raw[:3])
	files := map[word]string{one: oneText, two: twoText, long: longText, {5}: oneText}
	heads := []header{row.checkpoint}
	for _, s := range steps {
		heads = append(heads, headerAfter(s))
	}
	names := func(n ...int) (out []namedHeader) {
		for _, i := range n {
			out = append(out, namedHeader{height: heads[i].height, hash: &heads[i].hash})
		}
		return out
	}
	walk := func(given []word, updates *path, backfills []path, named []namedHeader, prepare func(*stepWalk)) (string, []string) {
		var missed []string
		w := newWalk(row, &missed)
		w.segment = func(n word) (string, bool) {
			for _, g := range given {
				if g == n {
					return files[n], true
				}
			}
			return "", false
		}
		if prepare != nil {
			prepare(w)
		}
		err := w.run(updates, backfills, named)
		if err == nil && !w.gap {
			err = w.extras(nil)
		}
		return nameOf(err), missed
	}
	segments := &path{segments: []word{one, two}, rest: steps[4:5], to: heads[5].height}
	backfill := func(p path) []path { return []path{p} }
	wrap := func(i int, change func(*step)) *step {
		h := heads[i+1]
		s := &step{wrapped: true, from: heads[i].height, to: h.height, next: h}
		if change != nil {
			change(s)
		}
		return s
	}
	wrapped := func(s *step, records []header, hop []*step) (*path, func(*stepWalk)) {
		return &path{rest: []*step{s}, to: s.to}, func(w *stepWalk) {
			if hop != nil {
				w.addHop(s.from, s.to, hop)
			}
			w.records = &tableRecords{rows: records, shown: make([]bool, len(records))}
		}
	}
	type result struct {
		name   string
		err    string
		missed string
		got    string
		gotAll []string
	}
	var all []result
	add := func(name, err, missed string) func(string, []string) {
		return func(got string, gotAll []string) { all = append(all, result{name, err, missed, got, gotAll}) }
	}
	add("segments", "", "")(walk([]word{one, two}, segments, nil, names(5), nil))
	add("no-named-hash", "", "")(walk([]word{one, two}, segments, nil, []namedHeader{{height: heads[5].height}}, nil))
	add("other-named-hash", "header_hash", "")(walk([]word{one, two}, segments, nil, []namedHeader{{height: heads[5].height, hash: &heads[4].hash}}, nil))
	add("first-missing", "", "segment_missing")(walk([]word{two}, segments, nil, names(5), nil))
	add("second-missing", "", "segment_missing")(walk([]word{one}, segments, nil, names(5), nil))
	add("missing-and-a-false-name", "", "segment_missing")(walk([]word{one}, segments, nil,
		[]namedHeader{{height: heads[1].height, hash: &heads[2].hash}, {height: heads[5].height}}, nil))
	add("missing-and-a-wrong-file", "", "segment_missing")(walk([]word{{5}},
		&path{segments: []word{one, {5}}, to: heads[4].height}, nil, names(4), nil))
	add("a-wrong-file-and-missing", "segment_hash", "")(walk([]word{{5}},
		&path{segments: []word{{5}, one}, to: heads[4].height}, nil, names(4), nil))
	add("rest-too-long", "step_cut", "")(walk(nil, &path{rest: steps[:2], to: heads[2].height}, nil, names(2), nil))
	add("segment-too-long", "step_cut", "")(walk([]word{long}, &path{segments: []word{long}, to: heads[3].height}, nil, names(3), nil))
	add("wrong-end", "step_not_needed", "")(walk(nil, &path{rest: steps[:1], to: heads[2].height}, nil, names(1), nil))
	add("nobody-needs-it", "step_not_needed", "")(walk(nil, &path{rest: steps[:1], to: heads[1].height}, nil, names(0), nil))
	add("nothing-at-all", "", "")(walk(nil, &path{to: heads[0].height}, nil, names(0), nil))
	add("not-reached", "step_chain_gap", "")(walk(nil, &path{rest: steps[:1], to: heads[1].height}, nil, names(1, 2), nil))
	add("empty-backfill", "step_not_needed", "")(walk(nil, &path{rest: steps[:1], to: heads[1].height}, backfill(path{to: heads[0].height}), names(1), nil))
	add("backfill-from-nowhere", "step_chain_gap", "")(walk(nil, &path{to: heads[0].height}, backfill(path{rest: steps[1:2], to: heads[2].height}), names(2), nil))
	add("backfill-from-nowhere-unnamed", "step_chain_gap", "")(walk(nil, &path{to: heads[0].height}, backfill(path{rest: steps[1:2], to: heads[2].height}), names(0), nil))
	add("backfill-not-needed-and-a-gap", "", "segment_missing")(walk(nil, &path{segments: []word{one}, to: heads[2].height},
		backfill(path{rest: steps[:1], to: heads[1].height}), names(2), nil))
	add("backfill-behind-a-gap", "", "segment_missing")(walk(nil, &path{segments: []word{one}, to: heads[2].height},
		backfill(path{rest: steps[2:3], to: heads[3].height}), names(3), nil))
	add("backfill-behind-a-gap-cut", "", "segment_missing")(walk(nil, &path{segments: []word{one}, to: heads[2].height},
		backfill(path{rest: steps[2:4], to: heads[4].height}), names(4), nil))
	add("backfill-behind-a-gap-wrong-file", "", "segment_missing")(walk([]word{{5}, two},
		&path{segments: []word{one}, to: heads[2].height}, backfill(path{segments: []word{two, {5}}, to: heads[4].height}), names(4), nil))
	add("backfill-segment-missing", "", "segment_missing")(walk([]word{two}, &path{segments: []word{one}, to: heads[2].height},
		backfill(path{segments: []word{two, {6}}, to: heads[4].height}), names(4), nil))

	p, prepare := wrapped(wrap(0, nil), heads[1:2], steps[:1])
	add("wrapped", "", "")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, nil), nil, steps[:1])
	add("wrapped-no-record", "", "step_record_missing")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, nil), heads[1:2], nil)
	add("wrapped-no-hop", "", "step_hop_missing")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, func(s *step) { s.from++ }), heads[1:2], steps[:1])
	add("wrapped-from-elsewhere", "step_chain_gap", "")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, nil), heads[1:2], []*step{wrap(0, nil)})
	add("wrapped-in-a-hop", "step_statement", "")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, nil), heads[1:2], []*step{wrap(0, func(s *step) { s.from++ })})
	add("wrapped-in-a-hop-from-elsewhere", "step_statement", "")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, func(s *step) { s.next.hash[0] ^= 1 }), nil, steps[:1])
	add("hop-elsewhere", "step_hop", "step_record_missing")(walk(nil, p, nil, nil, prepare))
	p, prepare = wrapped(wrap(0, func(s *step) { s.next.nanos ^= 1 }), heads[1:2], steps[:1])
	add("other-record", "step_record", "")(walk(nil, p, nil, names(1), prepare))
	p, prepare = wrapped(wrap(0, func(s *step) { s.next.seconds = heads[0].seconds - 1 }), nil, steps[:1])
	add("wrapped-earlier", "step_statement", "")(walk(nil, p, nil, names(1), prepare))
	for _, r := range all {
		if r.got != r.err || strings.Join(r.gotAll, " ") != r.missed {
			t.Errorf("%s: got %q and missing %v, want %q and %q", r.name, r.got, r.gotAll, r.err, r.missed)
		}
	}
	// Two paths can share a segment and come to it with other headers: a step that held once is judged again.
	var missed []string
	w := newWalk(row, &missed)
	s := wrap(0, nil)
	if _, err := w.wrapped(s, heads[0]); err != nil {
		t.Fatal(err)
	}
	other := heads[0]
	other.hash[0] ^= 1
	w.addHop(s.from, s.to, steps[:1])
	if _, err := w.wrapped(s, other); nameOf(err) != "step_statement" {
		t.Errorf("the same step from another header: %v", err)
	}
}

// TestStepLimits: the paths and the hops of a file have at most 4,096 steps, and a file has at most 64 records files. Both are
// counted before any of them is looked at.
func TestStepLimits(t *testing.T) {
	try := func(rest, segments, inHops, records int) string {
		v := &verifier{c: &core{backfills: make([]path, 1)}, row: &deployment{}}
		v.c.updates.rest, v.c.updates.segments = make([]*step, rest), make([]word, segments)
		v.c.backfills[0].segments = make([]word, segments)
		v.f.additions = []*addition{{kind: "hop", steps: make([]*step, inHops)}}
		for i := 0; i < records; i++ {
			v.f.additions = append(v.f.additions, &addition{kind: "records"}) // its header is no header
		}
		return nameOf(v.openRecords())
	}
	for _, c := range []struct {
		rest, segments, inHops, records int
		want                            string
	}{{46, 20, 50, 0, ""}, {47, 20, 50, 0, "too_large"}, {0, 21, 0, 0, "too_large"}, {0, 0, 4097, 1, "too_large"}, {0, 0, 1, 64, "header_rlp"},
		{0, 0, 1, 65, "too_large"}} {
		if got := try(c.rest, c.segments, c.inHops, c.records); got != c.want {
			t.Errorf("%v: got %q", c, got)
		}
	}
	r := &recordFiles{code: word{1}, files: []*recordFile{{proof: newStateProof(emptyRoot, &nodeSet{})}}}
	if seen, err := r.at(1); err != nil || len(seen) != 1 || !seen[0].otherCode {
		t.Errorf("a light client that is not there: %v", err)
	}
}
