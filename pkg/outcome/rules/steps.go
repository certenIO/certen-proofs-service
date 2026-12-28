package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// This file is C7 (C07 DESIGN.md, draft 6): which header steps the evidence of a proven leg holds, and their bytes. The steps of a
// path are cut into segments of SegmentSteps. A complete segment is a file of its own, named by its SHA-256 in the core; the rest is in the core. All
// of it is fixed by the light client's events up to the named headers, so every writer makes the same bytes, and the core stays
// small however many steps there are.

// SegmentSteps is the number of steps in one segment file.
const SegmentSteps = 100

// Header is what a light client stores of an Accumulate header.
type Header struct {
	Height   uint64 `json:"height"`
	Hash     string `json:"hash"`
	NextVals string `json:"nextVals"`
	Seconds  uint64 `json:"seconds"`
	Nanos    uint32 `json:"nanos"`
}

// LightClient is the part of a release row the steps depend on. The aggregate ids are empty when the light client has none.
type LightClient struct {
	ChainID     string `json:"chainId"`
	Address     string `json:"address"`
	ChainIDHash string `json:"chainIdHash"`
	StepA       string `json:"stepA"`
	StepB       string `json:"stepB"`
	AggA        string `json:"aggA,omitempty"`
	AggB        string `json:"aggB,omitempty"`
	Checkpoint  Header `json:"checkpoint"` // its own first header, never a later one
}

// Call is the arguments of update or backfill, when the transaction has the shape of a direct call (C6). The lengths are judged here.
type Call struct {
	PublicValues string `json:"publicValues"`
	ProofA       string `json:"proofA"`
	ProofB       string `json:"proofB"`
}

// HeaderEvent is a HeadUpdated, or a HeaderBackfilled with the height it states as its start.
type HeaderEvent struct {
	Backfill bool   `json:"backfill,omitempty"`
	From     uint64 `json:"from,omitempty"`
	To       Header `json:"to"`
	Call     *Call  `json:"call,omitempty"`
}

// Step is one hop. A direct step carries the statement and both proofs. A wrapped one carries what the light client stored. Beside the
// core it needs a record of the light client's storage, and a hop: direct steps from its start to its end. Its receipt is not used,
// because anybody can make a receipt megabytes long.
type Step struct {
	From               string  `json:"from"`
	HeaderHash         string  `json:"headerHash,omitempty"`
	Kind               string  `json:"kind"`
	Nanos              *uint32 `json:"nanos,omitempty"`
	NextValidatorsHash string  `json:"nextValidatorsHash,omitempty"`
	ProgramA           string  `json:"programA,omitempty"`
	ProgramB           string  `json:"programB,omitempty"`
	ProofA             string  `json:"proofA,omitempty"`
	ProofB             string  `json:"proofB,omitempty"`
	PublicValues       string  `json:"publicValues,omitempty"`
	Seconds            string  `json:"seconds,omitempty"`
	To                 string  `json:"to"`
}

// StepList is one path: the SHA-256 of each complete segment in order, then the fewer than SegmentSteps steps after them.
type StepList struct {
	Rest     []Step   `json:"rest"`
	Segments []string `json:"segments"`
	To       string   `json:"to"` // the height the path ends at
}

// Steps is core.authorization.steps. Updates is the path of HeadUpdated events from the checkpoint to the last one needed.
// Backfills has one path for each named height that was backfilled, ascending: from the first header on it that updates stored.
type Steps struct {
	Backfills []StepList `json:"backfills"`
	Updates   StepList   `json:"updates"`
}

type segment struct {
	ChainID     string `json:"chainId"`
	Format      string `json:"format"`
	LightClient string `json:"lightClient"`
	Steps       []Step `json:"steps"`
}

const segmentFormat = "zkev-seg/1"

// readSegment takes only the one encoding of a segment: a member in another case, given twice or after the end encodes to other bytes.
func readSegment(raw []byte) (g segment, ok bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return g, d.Decode(&g) == nil && bytes.Equal(encode(g), raw)
}

const (
	stepDirect  = "direct"
	stepWrapped = "wrapped"
)

// step is C6 for a header: 512 bytes, or 480 for an update of a light client with aggregate ids; proofs of 356 and 260 bytes.
func (lc LightClient) step(e HeaderEvent, from uint64) Step {
	s := Step{From: dec(from), To: dec(e.To.Height)}
	if e.Call != nil && len(e.Call.ProofA) == 2+2*356 && len(e.Call.ProofB) == 2+2*260 {
		a, b := lc.programs(e.Call.PublicValues, e.Backfill)
		if a != "" {
			s.Kind, s.ProgramA, s.ProgramB = stepDirect, a, b
			s.PublicValues, s.ProofA, s.ProofB = e.Call.PublicValues, e.Call.ProofA, e.Call.ProofB
			return s
		}
	}
	nanos := e.To.Nanos
	s.Kind, s.HeaderHash, s.NextValidatorsHash, s.Seconds, s.Nanos = stepWrapped, e.To.Hash, e.To.NextVals, dec(e.To.Seconds), &nanos
	return s
}

func (lc LightClient) programs(publicValues string, backfill bool) (string, string) {
	switch len(publicValues) {
	case 2 + 2*512:
		return lc.StepA, lc.StepB
	case 2 + 2*480:
		if !backfill {
			return lc.AggA, lc.AggB
		}
	}
	return "", ""
}

func dec(n uint64) string { return strconv.FormatUint(n, 10) }

// StepsOf is C7. events are the light client's events in log order, at least up to the proof event of the leg; later ones change
// nothing. named are the heights the statement names. files are the segments by their SHA-256.
func StepsOf(lc LightClient, events []HeaderEvent, named []uint64) (Steps, map[string][]byte, error) {
	return stepsOf(lc, events, named, SegmentSteps)
}

func stepsOf(lc LightClient, events []HeaderEvent, named []uint64, size int) (Steps, map[string][]byte, error) {
	var updates []Step
	place := map[uint64]int{lc.Checkpoint.Height: 0} // number of updates up to and including this height
	back := map[uint64]HeaderEvent{}
	head := lc.Checkpoint.Height
	for _, e := range events {
		_, up := place[e.To.Height]
		_, down := back[e.To.Height]
		if e.Backfill {
			_, a := place[e.From]
			_, b := back[e.From]
			if up || down || !a && !b || e.From >= e.To.Height || e.To.Height >= head {
				return Steps{}, nil, ErrFacts
			}
			back[e.To.Height] = e
			continue
		}
		if e.To.Height <= head {
			return Steps{}, nil, ErrFacts
		}
		updates = append(updates, lc.step(e, head))
		head = e.To.Height
		place[head] = len(updates)
	}

	files := map[string][]byte{}
	cut := func(steps []Step, to uint64) StepList {
		l := StepList{Rest: []Step{}, Segments: []string{}, To: dec(to)}
		for len(steps) >= size {
			raw := encode(segment{lc.ChainID, segmentFormat, lc.Address, steps[:size]})
			sum := sha256.Sum256(raw)
			name := "0x" + hex.EncodeToString(sum[:])
			files[name], l.Segments, steps = raw, append(l.Segments, name), steps[size:]
		}
		l.Rest = append(l.Rest, steps...)
		return l
	}
	r := Steps{Backfills: []StepList{}}
	last, lastHeight := 0, lc.Checkpoint.Height
	heights := slices.Compact(slices.Sorted(slices.Values(named)))
	for _, h := range heights {
		var path []Step
		at := h
		for e, ok := back[at]; ok; e, ok = back[at] {
			path = append(path, lc.step(e, e.From))
			at = e.From
		}
		n, ok := place[at]
		if !ok {
			return Steps{}, nil, ErrFacts
		}
		if n > last {
			last, lastHeight = n, at
		}
		if len(path) > 0 {
			slices.Reverse(path)
			r.Backfills = append(r.Backfills, cut(path, h))
		}
	}
	r.Updates = cut(updates[:last], lastHeight)
	return r, files, nil
}

// encode is the canonical encoding: the fields stand in key order, and no value holds a character that Go would escape.
func encode(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // the types here always encode
	}
	return raw
}

// What CheckSteps answers. The first three say that something is missing, the others that something is false.
const (
	stepSegmentMissing = "segment_missing"
	stepRecordMissing  = "step_record_missing"
	stepHopMissing     = "step_hop_missing"
	stepSegmentHash    = "segment_hash"
	stepSegmentFormat  = "segment_format"
	stepCut            = "step_cut"
	stepGap            = "step_chain_gap"
	stepStatement      = "step_statement"
	stepProof          = "groth16"
	stepRecord         = "step_record"
	stepHop            = "step_hop"
	stepHeader         = "header_hash"
	stepNotNeeded      = "step_not_needed"
)

// StepSources are what a verifier has beside the core. File gives a segment by name, nil when there is none. Prove checks both proofs
// of a direct step under its program ids. Record is the light client's record of a height, shown by a storage proof at any final
// block: a record is written once and never changed. Hop gives the hop for a wrapped step by its from and to, nil when there is none:
// direct steps in a row. Nothing else binds where a wrapped step starts, so without it every step before could be left out.
type StepSources struct {
	File   func(name string) []byte
	Prove  func(Step) bool
	Record func(height uint64) (Header, bool)
	Hop    func(from, to string) []Step
}

// CheckSteps checks every step of s, and that the paths reach the named headers (height to hash). Empty means they do.
func CheckSteps(lc LightClient, s Steps, named map[uint64]string, src StepSources) string {
	return checkSteps(lc, s, named, src, SegmentSteps)
}

func checkSteps(lc LightClient, s Steps, named map[uint64]string, src StepSources, size int) string {
	onUpdates := map[uint64]Header{lc.Checkpoint.Height: lc.Checkpoint}
	needed := map[uint64]bool{}
	end, bad := lc.walk(s.Updates, lc.Checkpoint, nil, false, src, size, onUpdates)
	if bad != "" {
		return bad
	}
	if s.Updates.To != dec(end.Height) {
		return stepNotNeeded
	}
	ends, before := map[uint64]Header{}, uint64(0)
	for _, l := range s.Backfills {
		if len(l.Segments) == 0 && len(l.Rest) == 0 {
			return stepNotNeeded
		}
		var root uint64
		tip, bad := lc.walk(l, Header{}, &root, true, src, size, onUpdates)
		if bad != "" {
			return bad
		}
		needed[root] = true
		if _, up := onUpdates[tip.Height]; up || l.To != dec(tip.Height) || tip.Height <= before || named[tip.Height] == "" {
			return stepNotNeeded
		}
		ends[tip.Height], before = tip, tip.Height
	}
	for h, hash := range named {
		got, ok := onUpdates[h]
		if !ok {
			got, ok = ends[h]
		} else {
			needed[h] = true
		}
		if !ok {
			return stepGap
		}
		if got.Hash != hash {
			return stepHeader
		}
	}
	if end.Height != lc.Checkpoint.Height && !needed[end.Height] {
		return stepNotNeeded
	}
	return ""
}

// walk goes along one path. On the update path at is the checkpoint and every header is kept in known. A backfill path starts at a
// header of known, and root becomes its height.
func (lc LightClient) walk(l StepList, at Header, root *uint64, backfill bool, src StepSources, size int, known map[uint64]Header) (Header, string) {
	if len(l.Rest) >= size {
		return at, stepCut
	}
	hop := func(i int, st Step) string {
		from, ok := number(st.From)
		if !ok {
			return stepStatement
		}
		if root != nil && i == 0 {
			if at, ok = known[from]; !ok {
				return stepGap
			}
			*root = from
		}
		if from != at.Height {
			return stepGap
		}
		next, bad := lc.hop(st, at, backfill, src)
		if bad == "" && !backfill {
			known[next.Height] = next
		}
		at = next
		return bad
	}
	n := 0
	for _, name := range l.Segments {
		raw := src.File(name)
		if raw == nil {
			return at, stepSegmentMissing
		}
		sum := sha256.Sum256(raw)
		if name != "0x"+hex.EncodeToString(sum[:]) {
			return at, stepSegmentHash
		}
		g, ok := readSegment(raw)
		if !ok || g.Format != segmentFormat || g.ChainID != lc.ChainID || g.LightClient != lc.Address {
			return at, stepSegmentFormat
		}
		if len(g.Steps) != size {
			return at, stepCut
		}
		for _, st := range g.Steps {
			if bad := hop(n, st); bad != "" {
				return at, bad
			}
			n++
		}
	}
	for _, st := range l.Rest {
		if bad := hop(n, st); bad != "" {
			return at, bad
		}
		n++
	}
	return at, ""
}

// hop checks one step from the known header at and gives the header it leads to.
func (lc LightClient) hop(st Step, at Header, backfill bool, src StepSources) (Header, string) {
	if st.Kind == stepWrapped {
		to, ok1 := number(st.To)
		seconds, ok2 := number(st.Seconds)
		if !ok1 || !ok2 || to <= at.Height || st.Nanos == nil || !equal(st, Step{From: st.From, To: st.To, Kind: stepWrapped, HeaderHash: st.HeaderHash, NextValidatorsHash: st.NextValidatorsHash, Seconds: st.Seconds, Nanos: st.Nanos}) {
			return at, stepStatement
		}
		next := Header{to, st.HeaderHash, st.NextValidatorsHash, seconds, *st.Nanos}
		if !later(next, at) {
			return at, stepStatement
		}
		r, ok := src.Record(to)
		if !ok {
			return at, stepRecordMissing
		}
		if r != next {
			return at, stepRecord
		}
		proofs := src.Hop(st.From, st.To)
		if len(proofs) == 0 {
			return at, stepHopMissing
		}
		got := at
		for _, p := range proofs {
			if from, ok := number(p.From); !ok || from != got.Height {
				return at, stepGap
			}
			var bad string
			if got, bad = lc.direct(p, got, false, src); bad != "" {
				return at, bad
			}
		}
		if got != next {
			return at, stepHop
		}
		return next, ""
	}
	return lc.direct(st, at, backfill, src)
}

// direct checks a step with a statement and proofs. It is the normal rule of every header proof, in a path and in a hop.
func (lc LightClient) direct(st Step, at Header, backfill bool, src StepSources) (Header, string) {
	a, b := lc.programs(st.PublicValues, backfill)
	if a == "" || !equal(st, Step{From: st.From, To: st.To, Kind: stepDirect, ProgramA: a, ProgramB: b, PublicValues: st.PublicValues, ProofA: st.ProofA, ProofB: st.ProofB}) ||
		len(st.ProofA) != 2+2*356 || len(st.ProofB) != 2+2*260 || !isHex(st.ProofA) || !isHex(st.ProofB) || !isHex(st.PublicValues) {
		return at, stepStatement
	}
	pv, _ := hex.DecodeString(st.PublicValues[2:])
	word := func(i int) string { return "0x" + hex.EncodeToString(pv[32*i:32*i+32]) }
	low := func(i int) uint64 { return binary.BigEndian.Uint64(pv[32*i+24 : 32*i+32]) } // of a word that must be compared as a whole too
	statement, version := sha256.Sum256([]byte("ZKLC/P_step/v3")), uint64(3)
	if len(pv) == 480 {
		statement, version = sha256.Sum256([]byte("ZKLC/P_agg/v1")), 1
	} else if word(15) == wordOf(0) || backfill && word(15) != wordOf(1) {
		return at, stepStatement
	}
	next := Header{low(8), word(9), word(10), low(11), uint32(low(12))}
	if word(0) != "0x"+hex.EncodeToString(statement[:]) || word(1) != wordOf(version) || word(2) != lc.ChainIDHash ||
		word(3) != wordOf(at.Height) || word(4) != at.Hash || word(5) != at.NextVals ||
		word(6) != wordOf(at.Seconds) || word(7) != wordOf(uint64(at.Nanos)) ||
		word(8) != st.toWord() || word(11) != wordOf(next.Seconds) || word(12) != wordOf(uint64(next.Nanos)) || next.Nanos >= 1_000_000_000 ||
		next.Height <= at.Height || !later(next, at) {
		return at, stepStatement
	}
	if !src.Prove(st) {
		return at, stepProof
	}
	return next, ""
}

// toWord is the height a step says it ends at, as a word of a statement; empty when it is not a number.
func (s Step) toWord() string {
	if n, ok := number(s.To); ok {
		return wordOf(n)
	}
	return ""
}

func later(a, b Header) bool {
	return a.Seconds > b.Seconds || a.Seconds == b.Seconds && a.Nanos > b.Nanos
}

func wordOf(n uint64) string {
	return "0x" + hex.EncodeToString(new(big.Int).SetUint64(n).FillBytes(make([]byte, 32)))
}

// number reads a decimal string without sign or leading zeros.
func number(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && dec(n) == s
}

func equal(a, b Step) bool { return bytes.Equal(encode(a), encode(b)) }

// isHex: 0x and lower case digits, so that one value has one spelling.
func isHex(s string) bool {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	return err == nil && s == "0x"+hex.EncodeToString(raw)
}

// Onward gives the newest header that the light client has by these events, and the steps to it from the last one that the paths of StepsOf reach
// for these heights: none when they reach it already.
func Onward(lc LightClient, events []HeaderEvent, named []uint64) (Header, []Step, error) {
	var updates []Step
	place := map[uint64]int{lc.Checkpoint.Height: 0}
	back := map[uint64]HeaderEvent{}
	head := lc.Checkpoint
	for _, e := range events {
		if e.Backfill {
			back[e.To.Height] = e
			continue
		}
		if e.To.Height <= head.Height {
			return Header{}, nil, ErrFacts
		}
		updates = append(updates, lc.step(e, head.Height))
		head = e.To
		place[head.Height] = len(updates)
	}
	last := 0
	for _, h := range named {
		for e, ok := back[h]; ok; e, ok = back[h] {
			h = e.From
		}
		n, ok := place[h]
		if !ok {
			return Header{}, nil, ErrFacts
		}
		last = max(last, n)
	}
	return head, append([]Step{}, updates[last:]...), nil
}
