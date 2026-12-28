package zkev

import (
	"errors"
	"strconv"
)

// The headers of Accumulate: the steps from the checkpoint to every header that the statement names (ZKEV1.md 6.4).

var (
	idStep = sha([]byte("ZKLC/P_step/v3"))
	idAgg  = sha([]byte("ZKLC/P_agg/v1"))
)

const (
	segmentSteps = 100
	lengthStep   = 512
	lengthAgg    = 480
	// maxSteps is the most steps of a file: those of its paths, with 100 for each segment that a path names, and those of its
	// hops. maxRecords is the most records files. Every step costs two pairings, and every wrapped step one look into each
	// records file, so the size of the file alone bounds the time badly (ZKEV1.md 2.1).
	maxSteps   = 4096
	maxRecords = 64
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

// seenHeader is what a records file shows for a height. A header with a zero hash: there is none.
type seenHeader struct {
	header
	otherCode bool // the light client has other code there than the release says, or none
}

// recordSource gives what every records file that shows a height says of it.
type recordSource interface {
	at(height uint64) ([]seenHeader, error)
	// needed judges what the files hold beside the headers that were asked for.
	needed() error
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
	updates   map[uint64]header // every header on the update path
	heads     map[uint64]header // those that the statement names
	gap       bool              // a segment file is missing
	usedSteps map[word]bool
}

func newStepWalk(row *stepRow) *stepWalk {
	return &stepWalk{row: row, hops: map[hopKey]*hopFile{}, parsed: map[word][]*step{}, verified: map[stepAt]bool{},
		heads: map[uint64]header{}, updates: map[uint64]header{}, usedSteps: map[word]bool{}}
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
	if len(shown) == 0 {
		w.miss("step_record_missing", "nothing shows the record of the light client at "+dec(to.height))
	}
	for _, h := range shown {
		if h.otherCode {
			return to, fail("light_client_code", "the light client has other code, or none, in a records file")
		}
		if h.header != to {
			return to, fail("step_record", "the light client holds another header at "+dec(to.height)+", or none")
		}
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

// errGap ends the walk of all paths: a segment file is missing.
var errGap = errors.New("a segment file is missing")

// path walks one path. start gives the header at which it begins, once its first step is known; see takes each one it leads to.
func (w *stepWalk) path(p *path, backfill bool, start func(from uint64) (header, error), see func(header)) (from uint64, end header, err error) {
	if len(p.rest) >= w.row.segmentLength {
		return 0, end, fail("step_cut", "a path has "+strconv.Itoa(len(p.rest))+" steps outside its segments")
	}
	begun := false
	take := func(steps []*step) error {
		for _, s := range steps {
			if !begun {
				if end, err = start(s.from); err != nil {
					return err
				}
				from, begun = s.from, true
			}
			if s.wrapped {
				end, err = w.wrapped(s, end)
			} else {
				end, err = w.direct(s, end, backfill)
			}
			if err != nil {
				return err
			}
			see(end)
		}
		return nil
	}
	for _, name := range p.segments {
		steps, known, err := w.load(name)
		if err != nil {
			return 0, end, err
		}
		if !known {
			w.miss("segment_missing", "nobody gave the file of segment "+hexOf(name[:]))
			return 0, end, errGap
		}
		if err := take(steps); err != nil {
			return 0, end, err
		}
	}
	if err := take(p.rest); err != nil {
		return 0, end, err
	}
	if !begun {
		if backfill {
			return 0, end, notNeeded("a backfill path has no step")
		}
		end, _ = start(0)
	}
	if end.height != p.to {
		return 0, end, notNeeded("a path ends at " + dec(end.height) + " and says " + dec(p.to))
	}
	return from, end, nil
}

// namedHeader is a height that the statement names, with its hash, or nil where the hash is not known. The section of a batch
// names the whole header.
type namedHeader struct {
	height uint64
	hash   *word
	whole  *header
}

// run checks the update path, each backfill path, each named height and that no path is there without need. It ends at the first
// segment file that is missing: nothing behind it is judged.
func (w *stepWalk) run(updates *path, backfills []path, named []namedHeader) error {
	err := w.follow(updates, backfills, named)
	if err == errGap {
		w.gap, w.heads = true, nil
		return nil
	}
	return err
}

func (w *stepWalk) follow(updates *path, backfills []path, named []namedHeader) error {
	w.updates[w.row.checkpoint.height] = w.row.checkpoint
	_, end, err := w.path(updates, false, func(uint64) (header, error) { return w.row.checkpoint, nil },
		func(h header) { w.updates[h.height] = h })
	if err != nil {
		return err
	}
	needed := map[uint64]bool{}
	for _, n := range named {
		needed[n.height] = true
	}
	ends, starts, last := map[uint64]header{}, map[uint64]bool{}, uint64(0)
	for i := range backfills {
		from, to, err := w.path(&backfills[i], true, func(from uint64) (header, error) {
			h, on := w.updates[from]
			if !on {
				return h, fail("step_chain_gap", "a backfill path starts at "+dec(from)+", which is no header of the updates")
			}
			return h, nil
		}, func(header) {})
		if err != nil {
			return err
		}
		if _, on := w.updates[to.height]; on || !needed[to.height] {
			return notNeeded("a backfill path ends at " + dec(to.height) + ", which is on the updates or named by nobody")
		}
		if to.height <= last {
			return notNeeded("the backfill paths do not rise, or one is there twice")
		}
		ends[to.height], starts[from], last = to, true, to.height
	}
	for _, n := range named {
		h, there := w.updates[n.height]
		if !there {
			h, there = ends[n.height]
		}
		if !there {
			return fail("step_chain_gap", "no path leads to the header at "+dec(n.height))
		}
		if (n.hash != nil && *n.hash != h.hash) || (n.whole != nil && *n.whole != h) {
			return fail("header_hash", "the statement names another header at "+dec(n.height))
		}
		w.heads[n.height] = h
	}
	if !needed[end.height] && !starts[end.height] {
		return notNeeded("the updates end at " + dec(end.height) + ", which nothing needs")
	}
	return nil
}

func notNeeded(what string) error { return fail("step_not_needed", what) }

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
	if w.records == nil {
		return nil
	}
	return w.records.needed()
}
