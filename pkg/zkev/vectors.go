package zkev

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// VectorResult is what this verifier says of one vector. For a file it has the whole answer.
type VectorResult struct {
	Name       string          `json:"name"`
	Class      string          `json:"class"`
	Verdict    string          `json:"verdict"`
	Reason     *string         `json:"reason"`
	KernelCall *string         `json:"kernelCall"`
	Missing    []string        `json:"missing"`
	Answer     json.RawMessage `json:"answer"`
	Error      string          `json:"error,omitempty"`

	answer *Answer
	expect vectorExpect
	want   map[string]any
}

// Agrees says whether verdict and reason are the expected ones.
func (r *VectorResult) Agrees() bool {
	return r.Verdict == r.expect.Verdict && reasonText(r.Reason) == reasonText(r.expect.Reason)
}

// Difference is a line for a person.
func (r *VectorResult) Difference() string {
	return fmt.Sprintf("got %s %s, expected %s %s %s", r.Verdict, reasonText(r.Reason), r.expect.Verdict,
		reasonText(r.expect.Reason), r.Error)
}

func reasonText(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

const noAnswer = "no_answer"

type vectorExpect struct {
	Verdict string
	Reason  *string
}

// vector is any of the four shapes: a file, a pair of proofs, a walk over steps, the ends of an epoch.
type vector struct {
	Name   string
	Expect vectorExpect
	unread error // why the vector cannot run

	Base          any
	Ops           [][]any
	Raw           *string
	Run           []json.RawMessage // ["20", n]: one byte, n times
	ReleaseList   string
	Require       []string
	TrustedBlocks []TrustedBlock
	Finality      []standIn
	ExpectedState []ExpectedSlot
	Answer        map[string]any

	ProgramA, ProgramB           *string
	ProofA, ProofB               *string
	PublicValuesA, PublicValuesB *string
	Programs                     [][2]string

	ChainID     string `json:"chainId"`
	LightClient string
	Checkpoint  json.RawMessage
	Size        int
	Segments    map[string]string
	Steps       json.RawMessage
	Hops        []struct {
		From, To string
		Steps    json.RawMessage
	}
	Records []struct {
		Height, HeaderHash, NextValidatorsHash, Seconds string
		Nanos                                           uint64
	}
	Named map[string]string

	Block      []any
	Created    uint64
	Ends       *struct{ After, Before [][]any }
	LeftAt     *uint64
	NotAfter   uint64
	ParentTime uint64
	Reason     string
	Time       uint64
}

// standIn is a finality proof that the module of the vectors knows, with the claim for which it holds.
type standIn struct {
	ChainID  string `json:"chainId"`
	Evidence string
	Hash     string
	Level    int
	Number   string
}

type standIns []standIn

func (m standIns) Judge(c FinalityClaim) (Judgement, string) {
	for _, s := range m {
		if s.Evidence != hexOf(c.Evidence) {
			continue
		}
		if s.ChainID == c.ChainID && s.Hash == hexOf(c.Hash[:]) && s.Level == c.Level && s.Number == dec(c.Number) {
			return Holds, "a stand-in of the vectors"
		}
		return DoesNotHold, ""
	}
	return CannotJudge, ""
}

// RunVectors runs every *-vectors.json of a folder with the bases and release lists beside them, and writes one line of JSON
// for each vector.
func RunVectors(folder fs.FS, out io.Writer) ([]VectorResult, error) {
	names, err := fs.Glob(folder, "*-vectors.json")
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errors.New("the folder has no file *-vectors.json")
	}
	sort.Strings(names)
	r := &vectorRunner{folder: folder, lists: map[string]*ReleaseList{}, bases: map[string][]byte{}}
	var all []VectorResult
	for _, name := range names {
		data, err := fs.ReadFile(folder, name)
		if err != nil {
			return nil, err
		}
		var raw []json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		vectors := make([]vector, len(raw))
		for i := range raw {
			if err := json.Unmarshal(raw[i], &vectors[i]); err != nil {
				vectors[i].unread = err
			} else {
				vectors[i].unread = r.prepare(&vectors[i])
			}
		}
		results := make([]VectorResult, len(vectors))
		var wait sync.WaitGroup
		slots := make(chan struct{}, runtime.GOMAXPROCS(0))
		for i := range vectors {
			wait.Add(1)
			slots <- struct{}{}
			go func() {
				defer wait.Done()
				defer func() { <-slots }()
				defer func() {
					if p := recover(); p != nil {
						results[i] = VectorResult{Name: vectors[i].Name, Missing: []string{}, expect: vectors[i].Expect, Verdict: noAnswer,
							Error: fmt.Sprintf("a fault in this program: %v", p)}
					}
				}()
				results[i] = r.run(&vectors[i])
			}()
		}
		wait.Wait()
		all = append(all, results...)
	}
	if len(all) == 0 {
		return nil, errors.New("the folder has no vector")
	}
	if out != nil {
		e := json.NewEncoder(out)
		e.SetEscapeHTML(false)
		for _, x := range all {
			if err := e.Encode(x); err != nil {
				return nil, err
			}
		}
	}
	return all, nil
}

type vectorRunner struct {
	folder fs.FS
	lists  map[string]*ReleaseList
	bases  map[string][]byte
}

// prepare reads the files that a vector names, before the vectors run side by side.
func (r *vectorRunner) prepare(x *vector) error {
	if name := x.ReleaseList; name != "" && r.lists[name] == nil {
		data, err := fs.ReadFile(r.folder, "release-lists/"+name+".json")
		if errors.Is(err, fs.ErrNotExist) && name == "release" {
			data, err = embeddedList, nil // the published list
		}
		if err != nil {
			return err
		}
		l, err := ParseReleaseList(data)
		if err != nil {
			return err
		}
		r.lists[name] = l
	}
	if name, ok := x.Base.(string); ok && x.Raw == nil && r.bases[name] == nil {
		data, err := fs.ReadFile(r.folder, "bases/"+name+".json")
		if err != nil {
			return err
		}
		r.bases[name] = data
	}
	return nil
}

func (r *vectorRunner) run(x *vector) VectorResult {
	out := VectorResult{Name: x.Name, Missing: []string{}, expect: x.Expect, want: x.Answer}
	var err error
	switch {
	case x.unread != nil:
		out.Class = "unread"
		err = x.unread
	case x.Block != nil:
		out.Class = "ends"
		err = x.runEnds()
	case x.Steps != nil:
		out.Class = "steps"
		err = x.runSteps(&out)
	case x.Programs != nil:
		out.Class = "pair"
		err = x.runPair()
	default:
		out.Class = "file"
		r.runFile(x, &out)
		return out
	}
	out.Verdict = Verified
	var f *failure
	switch {
	case errors.As(err, &f):
		out.Verdict, out.Reason = Refused, &f.name
		if f.unverifiable {
			out.Verdict = Unverifiable
		}
	case err != nil:
		out.Verdict, out.Error = noAnswer, err.Error()
	case len(out.Missing) > 0:
		out.Verdict, out.Reason = Unverifiable, &out.Missing[0]
	}
	return out
}

func (r *vectorRunner) runFile(x *vector, out *VectorResult) {
	none := func(err error) { out.Verdict, out.Error = noAnswer, err.Error() }
	data, err := x.file(r.bases)
	if err != nil {
		none(err)
		return
	}
	o := Options{ReleaseList: r.lists[x.ReleaseList], TrustedBlocks: x.TrustedBlocks, Require: x.Require,
		ExpectedState: x.ExpectedState}
	if x.ReleaseList == "release" {
		o.ReleaseList = nil
	}
	if x.Finality != nil {
		o.Finality = standIns(x.Finality)
	}
	a, err := Verify(data, o)
	if err != nil {
		none(err)
		return
	}
	out.answer, out.Verdict, out.Reason, out.Answer = a, a.Verdict, a.Reason, a.JSON()
	out.Missing = append(out.Missing, a.Missing()...)
	if a.KernelCall() != "" {
		out.KernelCall = ptr(a.KernelCall())
	}
}

// file gives the bytes that a vector is about: raw, or the base with its changes in canonical bytes.
func (x *vector) file(bases map[string][]byte) ([]byte, error) {
	if x.Run != nil {
		return x.runOfOneByte()
	}
	if x.Raw != nil {
		return []byte(*x.Raw), nil
	}
	var root any
	if name, ok := x.Base.(string); ok {
		d := json.NewDecoder(bytes.NewReader(bases[name]))
		d.UseNumber()
		if err := d.Decode(&root); err != nil {
			return nil, err
		}
	} else {
		root = x.Base
	}
	for _, op := range x.Ops {
		var err error
		if root, err = applyOp(root, op); err != nil {
			return nil, err
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(root); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// runOfOneByte is a file of one byte again and again: the only way to have a file above the limit in a list of vectors.
func (x *vector) runOfOneByte() ([]byte, error) {
	var text string
	var count int
	if len(x.Run) != 2 || json.Unmarshal(x.Run[0], &text) != nil || json.Unmarshal(x.Run[1], &count) != nil {
		return nil, errOp
	}
	one, err := hex.DecodeString(text)
	if err != nil || len(one) != 1 || count < 0 || count > maxFile+1 {
		return nil, errOp
	}
	return bytes.Repeat(one, count), nil
}

var errOp = errors.New("a change of the vector cannot be made")

// applyOp makes one change: ["set", place, value], ["del", place] or ["splice", place, from, to, "0x…"], where the last puts
// bytes in the stead of the bytes from (with) to (without) of a hex string.
func applyOp(root any, op []any) (any, error) {
	if len(op) < 2 {
		return nil, errOp
	}
	name, _ := op[0].(string)
	place, ok := op[1].([]any)
	if !ok || len(place) == 0 {
		return nil, errOp
	}
	return changeAt(root, place, func(old any, there bool) (any, bool, error) {
		switch {
		case name == "set" && len(op) == 3:
			return op[2], true, nil
		case name == "del" && len(op) == 2 && there:
			return nil, false, nil
		case name == "splice" && len(op) == 5 && there:
			s, ok := old.(string)
			from, okFrom := op[2].(float64)
			to, okTo := op[3].(float64)
			with, okWith := op[4].(string)
			if !ok || !okFrom || !okTo || !okWith || len(with) < 2 || from < 0 || to < from || int(2+2*to) > len(s) {
				return nil, false, errOp
			}
			return s[:2+2*int(from)] + with[2:] + s[2+2*int(to):], true, nil
		}
		return nil, false, errOp
	})
}

// changeAt puts the result of f at a place. f says false for "take it away".
func changeAt(node any, place []any, f func(old any, there bool) (any, bool, error)) (any, error) {
	if len(place) == 0 {
		v, _, err := f(node, true)
		return v, err
	}
	switch n := node.(type) {
	case map[string]any:
		key, ok := place[0].(string)
		if !ok {
			return nil, errOp
		}
		old, there := n[key]
		if len(place) == 1 {
			v, keep, err := f(old, there)
			if err != nil {
				return nil, err
			}
			if keep {
				n[key] = v
			} else {
				delete(n, key)
			}
			return n, nil
		}
		v, err := changeAt(old, place[1:], f)
		if err != nil {
			return nil, err
		}
		n[key] = v
		return n, nil
	case []any:
		at, ok := place[0].(float64)
		i := int(at)
		if !ok || i < 0 || i > len(n) || (i == len(n) && len(place) > 1) {
			return nil, errOp
		}
		if len(place) == 1 {
			var old any
			if i < len(n) {
				old = n[i]
			}
			v, keep, err := f(old, i < len(n))
			switch {
			case err != nil:
				return nil, err
			case !keep:
				return append(n[:i:i], n[i+1:]...), nil
			case i == len(n):
				return append(n, v), nil
			}
			n[i] = v
			return n, nil
		}
		v, err := changeAt(n[i], place[1:], f)
		if err != nil {
			return nil, err
		}
		n[i] = v
		return n, nil
	}
	return nil, errOp
}

var errVector = errors.New("the vector has another shape")

func hexText(s *string) []byte {
	if s == nil || !strings.HasPrefix(*s, "0x") {
		return nil
	}
	return unhexSome((*s)[2:])
}

func wordText(s string) word { return word(append(hexText(&s), make([]byte, 32)...)[:32]) }

func (x *vector) runPair() error {
	id := func(s *string) *word {
		if s == nil {
			return nil
		}
		w := wordText(*s)
		return &w
	}
	var programs [][2][32]byte
	for _, p := range x.Programs {
		programs = append(programs, [2][32]byte{wordText(p[0]), wordText(p[1])})
	}
	return VerifyPair(ProofPair{ProgramA: id(x.ProgramA), ProgramB: id(x.ProgramB), PublicValuesA: hexText(x.PublicValuesA),
		PublicValuesB: hexText(x.PublicValuesB), ProofA: hexText(x.ProofA), ProofB: hexText(x.ProofB)}, programs)
}

// tableRecords stand for the records files in a vector about steps.
type tableRecords struct {
	rows  []header
	shown []bool
}

func (t *tableRecords) at(height uint64) ([]seenHeader, error) {
	var out []seenHeader
	for i, h := range t.rows {
		if h.height == height {
			t.shown[i] = true
			out = append(out, seenHeader{header: h})
		}
	}
	return out, nil
}

func (t *tableRecords) needed() error {
	for _, s := range t.shown {
		if !s {
			return notNeeded("a records file shows no header of a wrapped step")
		}
	}
	return nil
}

// canonicalText gives the canonical bytes of a part of a vector.
func canonicalText(raw json.RawMessage) string {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func (x *vector) runSteps(out *VectorResult) error {
	list, err := EmbeddedReleaseList()
	if err != nil {
		return err
	}
	var row *stepRow
	for _, rel := range list.releases {
		for _, d := range rel.deployments {
			if d.chainID == x.ChainID && hexOf(d.lightClient[:]) == x.LightClient {
				row = d.stepRow()
			}
		}
	}
	if row == nil {
		return errors.New("the release list does not hold the light client of the vector")
	}
	row.segmentLength = x.Size
	if len(x.Checkpoint) > 0 && string(x.Checkpoint) != "null" {
		r := newReader(canonicalText(x.Checkpoint))
		if row.checkpoint = r.checkpoint(); !r.done() {
			return errVector
		}
	}
	w := newStepWalk(row)
	seen := map[string]bool{}
	w.miss = func(name, detail string) {
		if !seen[name] {
			seen[name] = true
			out.Missing = append(out.Missing, name)
		}
	}
	w.segment = func(name word) (string, bool) {
		s, ok := x.Segments[hexOf(name[:])]
		return string(hexText(&s)), ok
	}
	table := &tableRecords{}
	for _, r := range x.Records {
		height, errHeight := strconv.ParseUint(r.Height, 10, 64)
		seconds, errSeconds := strconv.ParseUint(r.Seconds, 10, 64)
		if errHeight != nil || errSeconds != nil {
			return errVector
		}
		table.rows = append(table.rows, header{height: height, hash: wordText(r.HeaderHash),
			nextVals: wordText(r.NextValidatorsHash), seconds: seconds, nanos: r.Nanos})
	}
	table.shown = make([]bool, len(table.rows))
	w.records = table
	for _, h := range x.Hops {
		from, errFrom := strconv.ParseUint(h.From, 10, 64)
		to, errTo := strconv.ParseUint(h.To, 10, 64)
		r := newReader(canonicalText(h.Steps))
		steps := r.steps()
		if errFrom != nil || errTo != nil || !r.done() {
			return errVector
		}
		w.addHop(from, to, steps)
	}
	r := newReader(canonicalText(x.Steps))
	var backfills []path
	r.lit(`{"backfills":`)
	r.list(func() { backfills = append(backfills, r.path()) })
	r.lit(`,"updates":`)
	updates := r.path()
	r.lit(`}`)
	if !r.done() {
		return fail("format", "the steps have another shape")
	}
	var named []namedHeader
	for height, hash := range x.Named {
		n, err := strconv.ParseUint(height, 10, 64)
		if err != nil {
			return errVector
		}
		w := wordText(hash)
		named = append(named, namedHeader{height: n, hash: &w})
	}
	sort.Slice(named, func(i, j int) bool { return named[i].height < named[j].height })
	if err := w.run(&updates, backfills, named); err != nil || w.gap {
		return err
	}
	return w.extras(nil)
}

func vectorBlock(b []any) (*block, error) {
	if len(b) != 5 {
		return nil, errVector
	}
	number, ok1 := b[0].(float64)
	hash, ok2 := b[1].(string)
	parent, ok3 := b[2].(string)
	time, ok4 := b[3].(float64)
	epoch, ok5 := b[4].(float64)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, errVector
	}
	return &block{number: uint64(number), hash: keccak([]byte(hash)), parent: keccak([]byte(parent)), time: uint64(time),
		epoch: uint64(epoch)}, nil
}

func (x *vector) runEnds() error {
	d, err := vectorBlock(x.Block)
	if err != nil {
		return err
	}
	q := endsQuestion{block: d, parent: &block{number: d.number - 1, time: x.ParentTime}, reason: x.Reason, notAfter: x.NotAfter,
		floor: x.Time, createdInBlock: x.Created == d.number, given: x.Ends != nil}
	if x.LeftAt != nil && x.Reason == reasonEpoch {
		q.left = x.LeftAt
	}
	if x.Ends != nil {
		for _, side := range []struct {
			from [][]any
			to   *[]*block
		}{{x.Ends.Before, &q.before}, {x.Ends.After, &q.after}} {
			for _, b := range side.from {
				one, err := vectorBlock(b)
				if err != nil {
					return err
				}
				*side.to = append(*side.to, one)
			}
		}
	}
	// Three checks of the core stand before the ends. They are the ones of checkDidNotRun.
	switch {
	case d.epoch == 0 && d.time < x.ParentTime:
		return fail("block_time_invalid", "the deciding block is older than its parent")
	case d.time < x.Time:
		return fail("before_leg", "the deciding block is older than the leg")
	case !q.createdInBlock && x.Reason != reasonEpoch && x.ParentTime >= x.Time && x.NotAfter < x.ParentTime:
		return fail("canonical_choice", "the window of the leg was over in the block before")
	}
	missing, err := q.judge()
	if err == nil && missing {
		return &failure{name: "epoch_edges_missing", detail: "the ends are not shown", unverifiable: true}
	}
	return err
}
