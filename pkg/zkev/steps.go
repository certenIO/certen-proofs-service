package zkev

import "strconv"

// The headers of Accumulate: the steps from the checkpoint to every header that the statement names (ZKEV1.md 6.4).

var (
	idStep = sha([]byte("ZKLC/P_step/v3"))
	idAgg  = sha([]byte("ZKLC/P_agg/v1"))
)

const (
	segmentSteps = 100
	lengthStep   = 512
	lengthAgg    = 480
	// recordReads is the most readings of light client records that one file may ask for. Wrapped steps times records files
	// can be far more than the size of the file, so the time needs a limit of its own.
	recordReads = 1 << 20
)

// stepRow is what a deployment says about steps.
type stepRow struct {
	chainID       string
	lightClient   address
	chainIDHash   word
	stepA, stepB  word
	aggA, aggB    *word
	checkpoint    header
	segmentLength int
}

func (d *deployment) stepRow() *stepRow {
	return &stepRow{chainID: d.chainID, lightClient: d.lightClient, chainIDHash: d.chainIDHash, stepA: d.stepA,
		stepB: d.stepB, aggA: d.aggA, aggB: d.aggB, checkpoint: d.checkpoint, segmentLength: segmentSteps}
}

// recordSource gives, for a height, what every records file that shows it says. A header with a zero hash: there is none.
type recordSource interface {
	at(height uint64) ([]header, error)
	// idle says whether a file is there that showed no header of a wrapped step.
	idle() bool
}

type hopKey struct{ from, to uint64 }

type hopFile struct {
	steps []*step
	asked bool
}

// stepWalk holds the state of the check of all paths.
type stepWalk struct {
	row       *stepRow
	segment   func(name word) (data string, given bool)
	records   recordSource
	hops      map[hopKey]*hopFile
	hopOrder  []hopKey
	miss      func(name, detail string)
	parsed    map[word][]*step
	verified  map[stepAt]bool
	reached   map[uint64]header
	updates   map[uint64]header
	gap       bool // a segment file is missing
	usedSteps map[word]bool
}

func newStepWalk(row *stepRow) *stepWalk {
	return &stepWalk{row: row, hops: map[hopKey]*hopFile{}, parsed: map[word][]*step{}, verified: map[stepAt]bool{},
		reached: map[uint64]header{}, updates: map[uint64]header{}, usedSteps: map[word]bool{}}
}

func (w *stepWalk) addHop(from, to uint64, steps []*step) {
	k := hopKey{from, to}
	w.hops[k] = &hopFile{steps: steps}
	w.hopOrder = append(w.hopOrder, k)
}

// stepAt is a step where a path stands. Two paths can share a segment and come to it with other headers.
type stepAt struct {
	step *step
	from header
}

func later(a, b header) bool {
	return a.seconds > b.seconds || (a.seconds == b.seconds && a.nanos > b.nanos)
}

func stepStatement(why string) error { return fail("step_statement", why) }

// direct checks one direct step from a header, and gives the header it leads to.
func (w *stepWalk) direct(s *step, from header, backfill bool) (header, error) {
	var to header
	if s.from != from.height {
		return to, fail("step_chain_gap", "a step starts at "+dec(s.from)+" where the path stands at "+dec(from.height))
	}
	pv := unhex(s.publicValues)
	programA, programB, id, version := w.row.stepA, w.row.stepB, idStep, uint64(3)
	switch {
	case len(pv) == lengthAgg && !backfill && w.row.aggA != nil && w.row.aggB != nil:
		programA, programB, id, version = *w.row.aggA, *w.row.aggB, idAgg, 1
	case len(pv) != lengthStep:
		return to, stepStatement("the public values of a step have another length")
	}
	at := func(i int) word { return word(pv[32*i : 32*i+32]) }
	if s.programA != programA || s.programB != programB {
		return to, stepStatement("a step is proven by other programs")
	}
	if at(0) != id || at(1) != wordOf(version) || at(2) != w.row.chainIDHash {
		return to, stepStatement("words 0 to 2 of a step are others")
	}
	if at(3) != wordOf(from.height) || at(4) != from.hash || at(5) != from.nextVals ||
		at(6) != wordOf(from.seconds) || at(7) != wordOf(from.nanos) {
		return to, stepStatement("a step starts from another header than the one that the path reached")
	}
	var okHeight, okSeconds, okNanos bool
	to.height, okHeight = low64(at(8))
	to.hash, to.nextVals = at(9), at(10)
	to.seconds, okSeconds = low64(at(11))
	to.nanos, okNanos = low64(at(12))
	if !okHeight || !okSeconds || !okNanos || to.nanos >= 1e9 {
		return to, stepStatement("a number of a step is wider than its field")
	}
	if to.height <= from.height || to.height != s.to {
		return to, stepStatement("a step does not go up to the height that it names")
	}
	if !later(to, from) {
		return to, stepStatement("a step leads to a header that is not later")
	}
	if len(pv) == lengthStep {
		items := at(15)
		if isZero(items) || (backfill && items != wordOf(1)) {
			return to, stepStatement("a step has another number of items than it may have")
		}
	}
	if w.verified[stepAt{s, from}] {
		return to, nil
	}
	pair := proofPair{publicValues: pv, programA: s.programA, programB: s.programB}
	if s.proofA != nil {
		pair.proofA = unhexSome(*s.proofA)
	}
	if s.proofB != nil {
		pair.proofB = unhexSome(*s.proofB)
	}
	if err := pair.verify(); err != nil {
		return to, err
	}
	w.verified[stepAt{s, from}] = true
	return to, nil
}

// unhexSome is unhex, but never nil: nil stands for a proof that is missing.
func unhexSome(s string) []byte { return append([]byte{}, unhex(s)...) }

// wrapped checks a step whose proof bytes are out of reach, and gives the header it states.
func (w *stepWalk) wrapped(s *step, from header) (header, error) {
	to := s.next
	if s.from != from.height {
		return to, fail("step_chain_gap", "a step starts at "+dec(s.from)+" where the path stands at "+dec(from.height))
	}
	if to.height <= from.height || !later(to, from) {
		return to, stepStatement("a wrapped step does not lead to a higher and later header")
	}
	if w.verified[stepAt{s, from}] {
		return to, nil
	}
	shown, err := w.records.at(to.height)
	if err != nil {
		return to, err
	}
	for _, h := range shown {
		if h != to {
			return to, fail("step_record", "the light client holds another header at "+dec(to.height)+", or none")
		}
	}
	if len(shown) == 0 {
		w.miss("step_record_missing", "nothing shows the record of the light client at "+dec(to.height))
	}
	hop := w.hops[hopKey{s.from, s.to}]
	if hop != nil {
		hop.asked = true
	}
	if hop == nil || len(hop.steps) == 0 {
		w.miss("step_hop_missing", "no proofs lead from "+dec(s.from)+" to "+dec(s.to))
	} else {
		stand := from
		for _, h := range hop.steps {
			if h.wrapped {
				return to, stepStatement("a step in a hop is not direct")
			}
			if stand, err = w.direct(h, stand, false); err != nil {
				return to, err
			}
		}
		if stand != to {
			return to, fail("step_hop", "the proofs of a hop end at another header than the step states")
		}
	}
	w.verified[stepAt{s, from}] = true
	return to, nil
}

// load gives the steps of a segment file. known is false when nobody gave it.
func (w *stepWalk) load(name word) (steps []*step, known bool, err error) {
	w.usedSteps[name] = true
	if s, ok := w.parsed[name]; ok {
		return s, true, nil
	}
	data, given := w.segment(name)
	if !given {
		return nil, false, nil
	}
	if sha([]byte(data)) != name {
		return nil, true, fail("segment_hash", "the file given as segment "+hexOf(name[:])+" has another hash")
	}
	steps, ok := readSegment(data, w.row.chainID, w.row.lightClient)
	if !ok {
		return nil, true, fail("segment_format", "segment "+hexOf(name[:])+" is not canonical, or of another light client")
	}
	if len(steps) != w.row.segmentLength {
		return nil, true, fail("step_cut", "segment "+hexOf(name[:])+" has "+strconv.Itoa(len(steps))+" steps")
	}
	w.parsed[name] = steps
	return steps, true, nil
}

// path walks one path from a header. whole is false when a segment file is missing: what comes after it is not judged,
// but the files themselves are.
func (w *stepWalk) path(p *path, start header, backfill bool, see func(header)) (whole bool, err error) {
	if len(p.rest) >= w.row.segmentLength {
		return false, fail("step_cut", "a path has "+strconv.Itoa(len(p.rest))+" steps outside its segments")
	}
	stand, whole := start, true
	take := func(steps []*step) error {
		for _, s := range steps {
			if s.wrapped {
				stand, err = w.wrapped(s, stand)
			} else {
				stand, err = w.direct(s, stand, backfill)
			}
			if err != nil {
				return err
			}
			see(stand)
		}
		return nil
	}
	for _, name := range p.segments {
		steps, known, err := w.load(name)
		if err != nil {
			return false, err
		}
		if !known {
			w.miss("segment_missing", "nobody gave the file of segment "+hexOf(name[:]))
			w.gap, whole = true, false
		}
		if whole {
			if err := take(steps); err != nil {
				return false, err
			}
		}
	}
	if !whole {
		return false, nil
	}
	if err := take(p.rest); err != nil {
		return false, err
	}
	if stand.height != p.to {
		return false, fail("step_not_needed", "a path ends at "+dec(stand.height)+" and says "+dec(p.to))
	}
	return true, nil
}

// firstFrom gives the height at which a backfill path starts. known is false when its first segment is missing.
func (w *stepWalk) firstFrom(p *path) (from uint64, steps, known bool, err error) {
	if len(p.segments) > 0 {
		s, given, err := w.load(p.segments[0])
		if err != nil || !given || len(s) == 0 {
			return 0, true, false, err
		}
		return s[0].from, true, true, nil
	}
	if len(p.rest) == 0 {
		return 0, false, true, nil
	}
	return p.rest[0].from, true, true, nil
}

// namedHeader is a height that the statement names, with its hash, or nil where the hash is not known.
type namedHeader struct {
	height uint64
	hash   *word
}

// run checks the update path, each backfill path, each named height and that no path is there without need.
func (w *stepWalk) run(updates *path, backfills []path, named []namedHeader) error {
	w.updates[w.row.checkpoint.height] = w.row.checkpoint
	w.reached[w.row.checkpoint.height] = w.row.checkpoint
	if _, err := w.path(updates, w.row.checkpoint, false, func(h header) {
		w.updates[h.height], w.reached[h.height] = h, h
	}); err != nil {
		return err
	}
	starts := map[uint64]bool{}
	updatesWhole := !w.gap
	ends := make([]*header, len(backfills))
	for i := range backfills {
		b := &backfills[i]
		from, steps, known, err := w.firstFrom(b)
		if err != nil {
			return err
		}
		if !steps {
			return fail("step_not_needed", "a backfill path has no step")
		}
		var start header
		if known {
			starts[from] = true
			var on bool
			if start, on = w.updates[from]; !on {
				if updatesWhole {
					return fail("step_chain_gap", "a backfill path starts at no header of the updates")
				}
				known = false
			}
		}
		if !known {
			if err := w.filesOnly(b); err != nil {
				return err
			}
			continue
		}
		var last header
		whole, err := w.path(b, start, true, func(h header) { last = h })
		if err != nil {
			return err
		}
		if whole {
			end := last
			ends[i] = &end
			if _, there := w.reached[end.height]; !there {
				w.reached[end.height] = end
			}
		}
	}
	isNamed := map[uint64]bool{}
	for _, n := range named {
		isNamed[n.height] = true
		h, there := w.reached[n.height]
		if !there {
			if w.gap {
				continue
			}
			return fail("step_chain_gap", "no path leads to the header at "+dec(n.height))
		}
		if n.hash != nil && *n.hash != h.hash {
			return fail("header_hash", "the statement names another header at "+dec(n.height))
		}
	}
	if w.gap {
		return nil
	}
	return w.needed(updates, ends, isNamed, starts)
}

// filesOnly judges the segment files of a path whose start is not known.
func (w *stepWalk) filesOnly(p *path) error {
	if len(p.rest) >= w.row.segmentLength {
		return fail("step_cut", "a path has "+strconv.Itoa(len(p.rest))+" steps outside its segments")
	}
	for _, name := range p.segments {
		if _, known, err := w.load(name); err != nil {
			return err
		} else if !known {
			w.gap = true
			w.miss("segment_missing", "nobody gave the file of segment "+hexOf(name[:]))
		}
	}
	return nil
}

func notNeeded(what string) error { return fail("step_not_needed", what) }

func (w *stepWalk) needed(updates *path, ends []*header, named, starts map[uint64]bool) error {
	if len(updates.rest)+len(updates.segments) > 0 && !named[updates.to] && !starts[updates.to] {
		return notNeeded("the updates end at " + dec(updates.to) + ", which nothing needs")
	}
	last := uint64(0)
	for i, e := range ends {
		if e == nil {
			continue
		}
		if !named[e.height] {
			return notNeeded("a backfill path ends at " + dec(e.height) + ", which nobody names")
		}
		if _, on := w.updates[e.height]; on {
			return notNeeded("a backfill path ends at a header of the updates")
		}
		if i > 0 && e.height <= last {
			return notNeeded("the backfill paths do not rise, or one is there twice")
		}
		last = e.height
	}
	return nil
}

// extras judges what a container holds beside the paths. It is not called while a segment file is missing.
func (w *stepWalk) extras(segments []segmentFile) error {
	for _, s := range segments {
		if !w.usedSteps[s.name] {
			return notNeeded("no path names segment " + hexOf(s.name[:]))
		}
	}
	for _, k := range w.hopOrder {
		if !w.hops[k].asked {
			return notNeeded("no wrapped step asks for the hop from " + dec(k.from) + " to " + dec(k.to))
		}
	}
	if w.records != nil && w.records.idle() {
		return notNeeded("a records file shows no header of a wrapped step")
	}
	return nil
}
