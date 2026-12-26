package rules

import (
	"encoding/hex"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/crypto/sha3"
)

// This file is the two halves of a not-executed leg's evidence (C07 DESIGN.md, draft 6, section 1.4). The core holds only what
// the deciding block D fixes, so two writers on different days write the same bytes. The state addition comes from any later final
// block W and is outside the hashed core. CheckState says whether the addition proves the core.

// Log is one event with the block that holds it.
type Log struct {
	Number uint64 `json:"number"`
	Hash   string `json:"hash"`
	// First marks the first IntentProven for a hash on its anchor (FirstProof). A later IntentProven for the same hash only adds flags, and would hide that a record existed at D.
	First bool  `json:"first,omitempty"`
	Event Event `json:"event"`
}

// ControlStep is a CONTROL as the core and the addition hold it: small values only, because whoever sends the transaction can make
// its receipt megabytes long. Its new epoch is computed, not stated. The receipt is a file of its own beside the evidence.
type ControlStep struct {
	Number  uint64   `json:"number"`
	Hash    string   `json:"hash"`
	TxHash  string   `json:"txHash"`
	Salt    string   `json:"salt"`
	Changes []Change `json:"changes,omitempty"`
}

// Mark is a block header of a chain with epochs.
type Mark struct {
	Number     uint64 `json:"number"`
	Hash       string `json:"hash"`
	Parent     string `json:"parent"`
	Time       uint64 `json:"time"`
	ChainEpoch uint64 `json:"chainEpoch"`
}

// Edges are the two ends of the chain epoch E that holds D, for a leg with ByEpoch. Before is the last block of E-1 and the first of
// E; After is the last block of E and the first of E+1. Each is there when a rule needs it (edgesNeeded), else empty.
type Edges struct {
	Before []Mark `json:"before"`
	After  []Mark `json:"after"`
}

// Core is the part of the evidence that D fixes.
type Core struct {
	Number        uint64        `json:"number"` // D
	Hash          string        `json:"hash"`
	Time          uint64        `json:"time"`
	ParentTime    uint64        `json:"parentTime"`
	ChainEpoch    uint64        `json:"chainEpoch,omitempty"` // in D's header, where the chain has epochs
	Reason        string        `json:"reason"`
	Authorization string        `json:"authorization"`
	Adapter       string        `json:"adapter,omitempty"`
	Created       Log           `json:"created"`
	Controls      []ControlStep `json:"controls"`           // every CONTROL of the kernel up to the end of D
	AfterRun      *Log          `json:"afterRun,omitempty"` // the run of afterTx, when the reason is window_passed and afterTx is set
	Proof         *Log          `json:"proof,omitempty"`    // the first proof event on the adapter's anchor, when proven
}

// State is the addition: the kernel and the release anchors at the end of W, and what happened between D and W.
type State struct {
	Number    uint64        `json:"number"` // W
	Hash      string        `json:"hash"`
	Used      bool          `json:"used"`      // the leg's own replay slot
	AfterUsed bool          `json:"afterUsed"` // used[1, afterTx]; false when afterTx is zero
	Epoch     string        `json:"epoch"`
	Slots     Slots         `json:"slots"`    // all four, empty ones included
	Records   []string      `json:"records"`  // the release anchors that hold a record of the leg's hash
	Controls  []ControlStep `json:"controls"` // every CONTROL after D and up to W
	Later     []Log         `json:"later"`    // the other logs after D and up to W
	Edges     *Edges        `json:"edges,omitempty"`
}

// ReceiptLog is a log of one receipt as FirstProof needs it. Event is the event's name, empty for any other topic 0.
type ReceiptLog struct {
	Address string `json:"address"`
	Event   string `json:"event"`
	TxHash  string `json:"txHash"`
}

// The event after an IntentProven, by its name in a ReceiptLog. An anchor for P_intent version 4 writes IntentLedgerHeaders after the first one only.
// One for version 5 writes IntentLedgerHeader after every one, and says in it whether that proof made the record: FirstLedgerHeader, else LaterLedgerHeader.
const (
	FirstLedgerHeader = "IntentLedgerHeader:first"
	LaterLedgerHeader = "IntentLedgerHeader:later"
)

// FirstProof says whether log i of a receipt is the first IntentProven of a hash on an anchor: the log directly after it is, for the same
// hash and from the same anchor, IntentLedgerHeaders or a FirstLedgerHeader. The anchor writes that one only then.
func FirstProof(logs []ReceiptLog, i int, anchor, txHash string) bool {
	return proofLogs(logs, i, anchor, txHash, "IntentLedgerHeaders", FirstLedgerHeader)
}

// AnyProof says whether log i of a receipt is an IntentProven of a hash on an anchor for version 5, the first or one that changed the record.
func AnyProof(logs []ReceiptLog, i int, anchor, txHash string) bool {
	return proofLogs(logs, i, anchor, txHash, FirstLedgerHeader, LaterLedgerHeader)
}

func proofLogs(logs []ReceiptLog, i int, anchor, txHash string, next ...string) bool {
	return i >= 0 && i+1 < len(logs) && logs[i] == ReceiptLog{anchor, "IntentProven", txHash} &&
		logs[i+1].Address == anchor && logs[i+1].TxHash == txHash && slices.Contains(next, logs[i+1].Event)
}

func newKernel() *kernel {
	return &kernel{used: map[string]bool{}, sets: map[string]Slots{}, proofs: map[string]bool{}}
}

// CoreOf is the core of a leg that did not run. ok is false for every other decision.
func CoreOf(f Facts) (c Core, ok bool, err error) {
	d, err := Decide(f)
	if err != nil || d.Status != NotExecuted {
		return Core{}, false, err
	}
	c = Core{Reason: d.Reason, Authorization: d.Authorization, Adapter: d.Adapter, Controls: []ControlStep{}}
	anchor := ""
	for _, b := range f.Blocks {
		if b.Number == d.Block {
			for _, row := range inForce(f.Releases, b.Time).Rows {
				if row.Adapter == d.Adapter {
					anchor = row.Anchor
				}
			}
		}
	}
	for i, b := range f.Blocks {
		if b.Number > d.Block {
			break
		}
		if b.Number == d.Block {
			c.Number, c.Hash, c.Time, c.ChainEpoch = b.Number, b.Hash, b.Time, b.ChainEpoch
			if i > 0 {
				c.ParentTime = f.Blocks[i-1].Time
			}
		}
		for _, e := range b.Events {
			l := Log{Number: b.Number, Hash: b.Hash, Event: e}
			switch {
			case e.Create != nil:
				c.Created = l
			case e.Control != nil:
				c.Controls = append(c.Controls, controlStep(b, e.Control))
			case e.Run != nil && e.Run.TxHash == f.Leg.AfterTx && d.Reason == WindowPassed:
				c.AfterRun = &l
			case e.Proof != nil && e.Proof.TxHash == f.Leg.TxHash && e.Proof.Anchor == anchor && c.Proof == nil:
				l.First, c.Proof = true, &l
			}
		}
	}
	return c, true, nil
}

func controlStep(b Block, c *Control) ControlStep {
	return ControlStep{b.Number, b.Hash, c.TxHash, c.Salt, c.Changes}
}

// StateOf is the addition for core c taken at block w, which must be among the facts and not before D.
func StateOf(f Facts, c Core, w uint64) State {
	k := newKernel()
	s := State{Records: []string{}, Controls: []ControlStep{}, Later: []Log{}, Edges: edgesOf(f, c)}
	var set Slots // the verifiers of the leg's epoch at D, else those at D
	proofs := map[string]Log{}
	for _, b := range f.Blocks {
		if b.Number > c.Number && set == (Slots{}) {
			var had bool
			if set, had = k.sets[f.Leg.Epoch]; !had {
				set = k.set
			}
		}
		if b.Number > w {
			break
		}
		s.Number, s.Hash = b.Number, b.Hash
		for _, e := range b.Events {
			if b.Number > c.Number && e.Control != nil {
				s.Controls = append(s.Controls, controlStep(b, e.Control))
			}
			// What zkev/1 lets the later events hold: a run of the leg itself, of afterTx where the reason asks for it, and first proofs.
			l := Log{Number: b.Number, Hash: b.Hash, Event: e}
			switch {
			case b.Number <= c.Number:
			case e.Run != nil && (f.Leg.Kind == 1 && e.Run.TxHash == f.Leg.TxHash || e.Run.TxHash == f.Leg.AfterTx && c.Reason != EpochMoved):
				s.Later = append(s.Later, l)
			case e.Proof != nil && e.Proof.TxHash == f.Leg.TxHash && !k.proofs[e.Proof.Anchor+"/"+e.Proof.TxHash]:
				l.First = true
				proofs[e.Proof.Anchor] = l
			}
			k.apply(e)
		}
	}
	s.Used = k.used[usedKey(f.Leg.Kind, f.Leg.TxHash)]
	s.AfterUsed = f.Leg.AfterTx != "" && k.used[usedKey(1, f.Leg.AfterTx)]
	s.Epoch, s.Slots = k.epoch, k.set
	seen := map[string]bool{}
	for _, r := range f.Releases {
		for _, row := range r.Rows {
			if k.proofs[row.Anchor+"/"+f.Leg.TxHash] && !seen[row.Anchor] {
				seen[row.Anchor], s.Records = true, append(s.Records, row.Anchor)
			}
		}
	}
	// The first proofs that the records of the verifiers at D ask for, in the order of the release's rows, up to the one that the core holds.
	for _, row := range inForce(f.Releases, c.Time).Rows {
		p, ok := proofs[row.Anchor] // once: two adapters may share an anchor (version 5)
		if !set.Has(row) {
			continue
		}
		if c.Proof != nil && c.Proof.Event.Proof != nil && c.Proof.Event.Proof.Anchor == row.Anchor {
			break
		}
		if ok {
			delete(proofs, row.Anchor)
			s.Later = append(s.Later, p)
		}
	}
	return s
}

func edgesOf(f Facts, c Core) *Edges {
	var left uint64
	epoch := ""
	for _, b := range f.Blocks {
		for _, x := range b.Events {
			switch {
			case x.Create != nil:
				epoch = "0"
			case x.Control != nil:
				if epoch == f.Leg.Epoch {
					left = b.Number
				}
				epoch = x.Control.NewEpoch
			}
		}
	}
	first := false
	for i, b := range f.Blocks {
		first = first || i > 0 && b.Number == c.Number && b.ChainEpoch != f.Blocks[i-1].ChainEpoch
	}
	before, after := f.Leg.edgesNeeded(c, left, first)
	if !before && !after {
		return nil
	}
	e := Edges{Before: []Mark{}, After: []Mark{}}
	mark := func(i int) Mark {
		b, parent := f.Blocks[i], ""
		if i > 0 {
			parent = f.Blocks[i-1].Hash
		}
		return Mark{b.Number, b.Hash, parent, b.Time, b.ChainEpoch}
	}
	for i := 1; i < len(f.Blocks); i++ {
		switch a, b := f.Blocks[i-1].ChainEpoch, f.Blocks[i].ChainEpoch; {
		case before && a+1 == b && b == c.ChainEpoch:
			e.Before = []Mark{mark(i - 1), mark(i)}
		case after && a+1 == b && a == c.ChainEpoch:
			e.After = []Mark{mark(i - 1), mark(i)}
		}
	}
	return &e
}

// NextEpoch is the kernel's: keccak256 of the epoch, the salt and the transaction hash, three words. "0" is the epoch at launch.
func NextEpoch(epoch, salt, txHash string) string {
	if epoch == "0" {
		epoch = wordOf(0)
	}
	h := sha3.NewLegacyKeccak256()
	for _, s := range []string{epoch, salt, txHash} {
		raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(raw) != 32 {
			return ""
		}
		h.Write(raw)
	}
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

// What CheckState refuses. Empty means the addition proves the core.
const (
	badAuthentication = "block_authentication"
	badBeforeBlock    = "state_before_block"
	badBlockTime      = "block_time_invalid"
	badCreated        = "kernel_not_created"
	badHistory        = "epoch_history"
	badUsed           = "replay_slot_set"
	badFloor          = "before_leg"
	badAfterTx        = "after_tx_unproven"
	badReason         = "outcome_reason"
	badCanonical      = "canonical_choice"
	badProofEvent     = "proof_event_missing"
	badProofLog       = "intent_proven_log"
	badAuthorization  = "authorization_status"
	badControl        = "control_receipt"
	badEdges          = "epoch_edges"
	badEvents         = "state_events"
	badForm           = "outcome_form"

	// These two say that something is missing, not that something is false.
	controlMissing = "control_receipt_missing"
	edgesMissing   = "epoch_edges_missing"
)

// StateSources are what a verifier has beside core and addition. Final holds the hashes of blocks known to be final on the leg's
// chain, with their numbers; every block named must be one of them, because the number of a block decides whether its event came by D.
// Receipt gives the receipt file of the CONTROL with this transaction hash: its log, with the block whose header the file was checked
// against. NextEpoch is the function NextEpoch; the vectors give a table in its place, so that their names stay readable.
type StateSources struct {
	Final     map[string]uint64
	Receipt   func(txHash string) (Log, bool)
	NextEpoch func(epoch, salt, txHash string) string
}

// edgesNeeded says which ends of D's chain epoch E must be shown, on a chain whose block time may run back where an epoch starts. D is
// the lowest block that is dead for good. left is the block in which the kernel left the leg's epoch, or 0; first: D is the first of E.
// After: without it nobody can say whether D (a reason of the window) or its parent (dead by the time, with the epoch left in D
// itself) was dead for good. Before: the last block of E-1 may have been dead for good when the kernel had left the epoch before D; and
// it shows that D is the first of E, which alone may be earlier than its parent.
// Nothing else needs showing: inside E time does not run back, so a last block of E-1 that is dead by the time shows at D's parent.
func (l Leg) edgesNeeded(c Core, left uint64, first bool) (before, after bool) {
	if !l.ByEpoch {
		return false, false
	}
	moved := left != 0 && left < c.Number
	// A parent dead by the time, with the epoch not yet left there: CheckState has refused one where it was.
	open := c.Reason == EpochMoved && c.Created.Number != c.Number && l.timeUp(c.ParentTime)
	return c.ChainEpoch > 0 && (moved || open || c.ParentTime > c.Time), c.Reason != EpochMoved || open && !first
}

func (l Leg) checkEdges(c Core, e *Edges, left uint64) string {
	first := e != nil && len(e.Before) == 2 && e.Before[1].Number == c.Number
	before, after := l.edgesNeeded(c, left, first)
	if !before && !after {
		if e != nil {
			return badEdges
		}
		return ""
	}
	if e == nil {
		return edgesMissing
	}
	edge := func(m []Mark, epoch uint64) bool {
		return len(m) == 2 && m[0].Number+1 == m[1].Number && m[0].Hash == m[1].Parent && m[0].ChainEpoch == epoch && m[1].ChainEpoch == epoch+1
	}
	if after && !edge(e.After, c.ChainEpoch) || !after && len(e.After) > 0 || before && !edge(e.Before, c.ChainEpoch-1) || !before && len(e.Before) > 0 {
		return badEdges
	}
	switch {
	case c.ParentTime > c.Time && !first:
		return badBlockTime
	case after && c.Reason != EpochMoved && !l.timeUp(e.After[1].Time):
		return badBlockTime // the leg could still run in E+1
	case after && c.Reason == EpochMoved && l.timeUp(e.After[1].Time):
		return badCanonical // D's parent was dead for good
	case c.Reason == EpochMoved && first && c.Created.Number != c.Number && l.timeUp(c.ParentTime) && l.timeUp(c.Time):
		return badCanonical // so was the last block of E-1
	case before && left != 0 && left <= e.Before[0].Number && e.Before[0].Time >= l.Time:
		return badCanonical // and here too, by its epoch
	}
	return ""
}

// by says whether a block is the last one or before it. Two blocks of one number are not the same block.
func by(number uint64, hash string, last uint64, lastHash string) bool {
	return number < last || number == last && hash == lastHash
}

// CheckState judges a core with one addition.
func CheckState(l Leg, releases []Release, c Core, s State, src StateSources) string {
	known := func(number uint64, hash string) bool { n, ok := src.Final[hash]; return ok && n == number }
	controls := append(append([]ControlStep{}, c.Controls...), s.Controls...)
	logs := append([]Log{c.Created}, s.Later...)
	for _, x := range controls {
		logs = append(logs, Log{Number: x.Number, Hash: x.Hash})
	}
	if s.Edges != nil {
		for _, x := range append(append([]Mark{}, s.Edges.Before...), s.Edges.After...) {
			logs = append(logs, Log{Number: x.Number, Hash: x.Hash})
		}
	}
	if c.AfterRun != nil {
		logs = append(logs, *c.AfterRun)
	}
	if c.Proof != nil {
		logs = append(logs, *c.Proof)
	}
	for _, x := range logs {
		if !known(x.Number, x.Hash) {
			return badAuthentication
		}
	}
	if !known(c.Number, c.Hash) || !known(s.Number, s.Hash) {
		return badAuthentication
	}
	if c.AfterRun != nil && l.AfterTx == "" { // zkev/1 asks this of the core first
		return badForm
	}
	if !by(c.Number, c.Hash, s.Number, s.Hash) {
		return badBeforeBlock
	}
	if c.ParentTime > c.Time && (!l.ByEpoch || c.ChainEpoch == 0) {
		return badBlockTime
	}
	if c.Created.Event.Create == nil || !by(c.Created.Number, c.Created.Hash, c.Number, c.Hash) {
		return badCreated
	}

	// The history is one hash chain from the launch set to the epoch and the four slots at W, so no CONTROL can be left out or added.
	k, last := newKernel(), c.Created.Number
	if !k.apply(c.Created.Event) {
		return badHistory
	}
	epochs := []string{}
	step := func(x ControlStep) bool {
		if x.Number < last {
			return false
		}
		last = x.Number
		next := src.NextEpoch(k.epoch, x.Salt, x.TxHash)
		epochs = append(epochs, next)
		return k.apply(Event{Control: &Control{TxHash: x.TxHash, NewEpoch: next, Changes: x.Changes}})
	}
	left := uint64(0) // the block in which the kernel left the leg's epoch, if it did by D
	for _, x := range c.Controls {
		had := k.epoch == l.Epoch
		if !by(x.Number, x.Hash, c.Number, c.Hash) || !step(x) {
			return badHistory
		}
		if had {
			left = x.Number
		}
	}
	parentMoved := left != 0 && left < c.Number
	atD := *k
	atD.sets = make(map[string]Slots, len(k.sets))
	for e, v := range k.sets {
		atD.sets[e] = v
	}
	atD.used, atD.proofs = map[string]bool{}, map[string]bool{}
	var laterLeg, laterAfter, ran bool // ran: the leg itself, not another leaf under its hash
	var laterProofs []string           // the anchors of the first proofs after D, in order; each must be asked for by a record

	for _, x := range s.Controls {
		if x.Number <= c.Number || !by(x.Number, x.Hash, s.Number, s.Hash) || !step(x) {
			return badHistory
		}
		laterLeg = laterLeg || l.Kind == 2 && x.TxHash == l.TxHash
	}
	for _, x := range s.Later {
		if x.Number <= c.Number || !by(x.Number, x.Hash, s.Number, s.Hash) {
			return badHistory
		}
		e := x.Event
		switch {
		case e.Run == nil && e.Proof == nil:
			return badEvents // a CONTROL has its own list
		case e.Run != nil && !(l.Kind == 1 && e.Run.TxHash == l.TxHash) && e.Run.TxHash != l.AfterTx:
			return badEvents // a run that no rule asks for: of another hash, or of the hash of a CONTROL leg
		case e.Proof != nil && (e.Proof.TxHash != l.TxHash || !x.First):
			return badEvents
		case e.Run != nil:
			laterLeg = laterLeg || l.Kind == 1 && e.Run.TxHash == l.TxHash
			laterAfter = laterAfter || e.Run.TxHash == l.AfterTx
			ran = ran || l.Kind == 1 && e.Run.TxHash == l.TxHash && e.Run.Leaf == l.Leaf
		default:
			laterProofs = append(laterProofs, e.Proof.Anchor)
		}
	}
	if k.epoch != s.Epoch || k.set != s.Slots {
		return badHistory
	}
	// The chain shows that no CONTROL is missing. Only its receipt shows which block holds it and what it changed, in which order.
	for i, x := range controls {
		r, ok := src.Receipt(x.TxHash)
		if !ok {
			return controlMissing
		}
		if e := r.Event.Control; e == nil || r.Number != x.Number || r.Hash != x.Hash || e.TxHash != x.TxHash || e.NewEpoch != epochs[i] ||
			len(e.Changes) != len(x.Changes) || len(x.Changes) > 0 && !reflect.DeepEqual(e.Changes, x.Changes) {
			return badControl
		}
		ran = ran || l.Kind == 2 && x.TxHash == l.TxHash && r.Event.Control.Leaf == l.Leaf
	}

	// The kernel sets a slot once and logs it once. Set at W: the log says whether that was after D. A verifier that is not ours
	// can use the leg's own hash under other fields after D, so a set slot alone is no contradiction. A slot that is 0 with a run
	// shown is one: real logs cannot give it.
	if s.Used != laterLeg || ran {
		return badUsed
	}
	if l.AfterTx != "" {
		byD := c.AfterRun != nil && c.AfterRun.Event.Run != nil && c.AfterRun.Event.Run.TxHash == l.AfterTx && by(c.AfterRun.Number, c.AfterRun.Hash, c.Number, c.Hash)
		switch {
		case byD && (!s.AfterUsed || laterAfter), c.AfterRun != nil && !byD, laterAfter && !s.AfterUsed:
			return badAfterTx
		case byD:
			atD.used[usedKey(1, l.AfterTx)] = true
		case s.AfterUsed && !laterAfter && c.Reason != EpochMoved:
			return badAfterTx
		case laterAfter && c.Reason == EpochMoved && l.AfterTx != l.TxHash:
			return badEvents // it says nothing about this leg any more
		}
	}
	if c.Time < l.Time {
		return badFloor
	}
	if dead(l, &atD, c.Time) != c.Reason || c.Reason == "" {
		return badReason
	}
	if c.AfterRun != nil && c.Reason != WindowPassed {
		return badForm
	}
	// D is the lowest such block: at its parent the kernel was absent, the leg was not there yet, or no reason was true. Where the kernel
	// left the epoch in D itself, on a chain with epochs, checkEdges says whether a parent dead by the time was so for good.
	if c.Created.Number != c.Number && c.ParentTime >= l.Time && (parentMoved || c.ParentTime > l.NotAfter && (!l.ByEpoch || c.Reason != EpochMoved)) {
		return badCanonical
	}
	if bad := l.checkEdges(c, s.Edges, left); bad != "" {
		return bad
	}

	rel := inForce(releases, c.Time)
	set, had := atD.sets[l.Epoch]
	if !had {
		set = atD.set
	}
	asked := map[string]bool{} // anchors: two adapters may share one (version 5), and its first proof is shown once
	for _, row := range rel.Rows {
		in, record := false, false
		for _, v := range set {
			in = in || v.Address == row.Adapter && v.CodeHash == row.CodeHash
		}
		for _, a := range s.Records {
			record = record || a == row.Anchor
		}
		if !in || !record || asked[row.Anchor] {
			continue // no record at W: there was none at D
		}
		asked[row.Anchor] = true
		if c.Proof != nil && c.Proof.First && c.Proof.Event.Proof != nil && *c.Proof.Event.Proof == (Proof{row.Anchor, l.TxHash}) && c.Proof.Number <= c.Number {
			if c.Proof.Number == c.Number && c.Proof.Hash != c.Hash {
				return badProofLog
			}
			atD.proofs[row.Anchor+"/"+l.TxHash] = true
			break
		}
		if len(laterProofs) == 0 || laterProofs[0] != row.Anchor {
			if len(laterProofs) > 0 && !slices.ContainsFunc(rel.Rows, func(r Row) bool { return r.Anchor == laterProofs[0] }) {
				return badEvents // a proof from an address that is no anchor of the release
			}
			return badProofEvent
		}
		laterProofs = laterProofs[1:]
	}
	if len(laterProofs) > 0 {
		return badEvents // a proof that no record asks for
	}
	if a, adapter := authorization(l, &atD, rel); a != c.Authorization || adapter != c.Adapter || (c.Proof != nil) != (a == ProvenOnChain) {
		return badAuthorization
	}
	return ""
}
