package rules

// This file is the two halves of a not-executed leg's evidence (C07 DESIGN.md, draft 5, section 1.4). The core holds only what
// the deciding block D fixes, so two writers on different days write the same bytes. The state addition comes from any later final
// block W and is outside the hashed core. CheckState says whether the addition proves the core.

// Log is one event with the block that holds it.
type Log struct {
	Number uint64 `json:"number"`
	Hash   string `json:"hash"`
	// From is the epoch before a Control. On chain it is bound: newEpoch = keccak256(epoch, salt, txHash).
	From string `json:"from,omitempty"`
	// First marks the first IntentProven for a hash on its anchor (FirstProof). A later IntentProven for the same hash only adds flags, and would hide that a record existed at D.
	First bool  `json:"first,omitempty"`
	Event Event `json:"event"`
}

// Core is the part of the evidence that D fixes.
type Core struct {
	Number        uint64 `json:"number"` // D
	Hash          string `json:"hash"`
	Time          uint64 `json:"time"`
	ParentTime    uint64 `json:"parentTime"`
	Reason        string `json:"reason"`
	Authorization string `json:"authorization"`
	Adapter       string `json:"adapter,omitempty"`
	Created       Log    `json:"created"`
	Controls      []Log  `json:"controls"`           // every CONTROL of the kernel up to the end of D
	AfterRun      *Log   `json:"afterRun,omitempty"` // the run of afterTx, when the reason is window_passed and afterTx is set
	Proof         *Log   `json:"proof,omitempty"`    // the first proof event on the adapter's anchor, when proven
}

// State is the addition: the kernel and the release anchors at the end of W, and what happened between D and W.
type State struct {
	Number    uint64   `json:"number"` // W
	Hash      string   `json:"hash"`
	Used      bool     `json:"used"`      // the leg's own replay slot
	AfterUsed bool     `json:"afterUsed"` // used[1, afterTx]; false when afterTx is zero
	Epoch     string   `json:"epoch"`
	Slots     Slots    `json:"slots"`   // all four, empty ones included
	Records   []string `json:"records"` // the release anchors that hold a record of the leg's hash
	Later     []Log    `json:"later"`   // after D and up to W
}

// ReceiptLog is a log of one receipt as FirstProof needs it. Event is the event's name, empty for any other topic 0.
type ReceiptLog struct {
	Address string `json:"address"`
	Event   string `json:"event"`
	TxHash  string `json:"txHash"`
}

// FirstProof says whether log i of a receipt is the first IntentProven of a hash on an anchor: the log directly after it is
// IntentLedgerHeaders for the same hash, from the same anchor. The anchor writes that one only then.
func FirstProof(logs []ReceiptLog, i int, anchor, txHash string) bool {
	return i >= 0 && i+1 < len(logs) &&
		logs[i] == ReceiptLog{anchor, "IntentProven", txHash} && logs[i+1] == ReceiptLog{anchor, "IntentLedgerHeaders", txHash}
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
	c = Core{Reason: d.Reason, Authorization: d.Authorization, Adapter: d.Adapter, Controls: []Log{}}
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
	epoch := ""
	for i, b := range f.Blocks {
		if b.Number > d.Block {
			break
		}
		if b.Number == d.Block {
			c.Number, c.Hash, c.Time = b.Number, b.Hash, b.Time
			if i > 0 {
				c.ParentTime = f.Blocks[i-1].Time
			}
		}
		for _, e := range b.Events {
			l := Log{Number: b.Number, Hash: b.Hash, Event: e}
			switch {
			case e.Create != nil:
				c.Created, epoch = l, "0"
			case e.Control != nil:
				l.From, epoch = epoch, e.Control.NewEpoch
				c.Controls = append(c.Controls, l)
			case e.Run != nil && e.Run.TxHash == f.Leg.AfterTx && d.Reason == WindowPassed:
				c.AfterRun = &l
			case e.Proof != nil && e.Proof.TxHash == f.Leg.TxHash && e.Proof.Anchor == anchor && c.Proof == nil:
				l.First, c.Proof = true, &l
			}
		}
	}
	return c, true, nil
}

// StateOf is the addition for core c taken at block w, which must be among the facts and not before D.
func StateOf(f Facts, c Core, w uint64) State {
	k := newKernel()
	s := State{Records: []string{}, Later: []Log{}}
	for _, b := range f.Blocks {
		if b.Number > w {
			break
		}
		s.Number, s.Hash = b.Number, b.Hash
		for _, e := range b.Events {
			if b.Number > c.Number && (e.Control != nil ||
				e.Run != nil && (e.Run.TxHash == f.Leg.TxHash || e.Run.TxHash == f.Leg.AfterTx) ||
				e.Proof != nil && e.Proof.TxHash == f.Leg.TxHash) {
				l := Log{Number: b.Number, Hash: b.Hash, Event: e}
				if e.Control != nil {
					l.From = k.epoch
				}
				l.First = e.Proof != nil && !k.proofs[e.Proof.Anchor+"/"+e.Proof.TxHash]
				s.Later = append(s.Later, l)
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
	return s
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
	badAuthorization  = "authorization_status"
)

// CheckState judges a core with one addition. final holds the hashes of blocks known to be final on the leg's chain, with their
// numbers; every block named here must be one of them, because the number of a block decides whether its event came by D.
func CheckState(l Leg, releases []Release, c Core, s State, final map[string]uint64) string {
	known := func(number uint64, hash string) bool { n, ok := final[hash]; return ok && n == number }
	logs := append(append([]Log{c.Created}, c.Controls...), s.Later...)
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
	if s.Number < c.Number {
		return badBeforeBlock
	}
	if c.ParentTime > c.Time {
		return badBlockTime
	}
	if c.Created.Event.Create == nil || c.Created.Number > c.Number {
		return badCreated
	}

	// The history is one hash chain from the launch set to the epoch and the four slots at W, so no CONTROL can be left out or added.
	k, last := newKernel(), c.Created.Number
	if !k.apply(c.Created.Event) {
		return badHistory
	}
	step := func(x Log) bool {
		if x.Event.Control == nil || x.From != k.epoch || x.Number < last {
			return false
		}
		last = x.Number
		return k.apply(x.Event)
	}
	parentMoved := false // the leg's epoch had been left before D
	for _, x := range c.Controls {
		if x.Number > c.Number || !step(x) {
			return badHistory
		}
		if _, had := k.sets[l.Epoch]; x.Number < c.Number {
			parentMoved = had && k.epoch != l.Epoch
		}
	}
	atD := *k
	atD.sets = make(map[string]Slots, len(k.sets))
	for e, v := range k.sets {
		atD.sets[e] = v
	}
	atD.used, atD.proofs = map[string]bool{}, map[string]bool{}
	var laterLeg, laterAfter bool
	laterProof := map[string]bool{}
	for _, x := range s.Later {
		if x.Number <= c.Number || x.Number > s.Number {
			return badHistory
		}
		e := x.Event
		switch {
		case e.Control != nil:
			if !step(x) {
				return badHistory
			}
			laterLeg = laterLeg || l.Kind == 2 && e.Control.TxHash == l.TxHash
		case e.Run != nil:
			laterLeg = laterLeg || l.Kind == 1 && e.Run.TxHash == l.TxHash
			laterAfter = laterAfter || e.Run.TxHash == l.AfterTx
		case e.Proof != nil && e.Proof.TxHash == l.TxHash && x.First:
			laterProof[e.Proof.Anchor] = true
		}
	}
	if k.epoch != s.Epoch || k.set != s.Slots {
		return badHistory
	}

	// The kernel sets a slot once and logs it once. Set at W: the log says whether that was after D. A verifier that is not ours
	// can use the leg's own hash under other fields after D, so a set slot alone is no contradiction. A slot that is 0 with a run
	// shown is one: real logs cannot give it.
	if s.Used != laterLeg {
		return badUsed
	}
	if l.AfterTx != "" {
		byD := c.AfterRun != nil && c.AfterRun.Event.Run != nil && c.AfterRun.Event.Run.TxHash == l.AfterTx && c.AfterRun.Number <= c.Number
		switch {
		case byD && (!s.AfterUsed || laterAfter), c.AfterRun != nil && !byD, laterAfter && !s.AfterUsed:
			return badAfterTx
		case byD:
			atD.used[usedKey(1, l.AfterTx)] = true
		case s.AfterUsed && !laterAfter && c.Reason != EpochMoved:
			return badAfterTx
		}
	}
	if c.Time < l.Time {
		return badFloor
	}
	if dead(l, &atD, c.Time) != c.Reason || c.Reason == "" {
		return badReason
	}
	if c.AfterRun != nil && (c.Reason != WindowPassed || l.AfterTx == "") {
		return badCanonical
	}
	// D is the lowest such block: at its parent the kernel was absent, the leg was not there yet, or no reason was true.
	if c.Created.Number != c.Number && c.ParentTime >= l.Time && (parentMoved || c.ParentTime > l.NotAfter) {
		return badCanonical
	}

	rel := inForce(releases, c.Time)
	set, had := atD.sets[l.Epoch]
	if !had {
		set = atD.set
	}
	for _, row := range rel.Rows {
		in, record := false, false
		for _, v := range set {
			in = in || v.Address == row.Adapter && v.CodeHash == row.CodeHash
		}
		for _, a := range s.Records {
			record = record || a == row.Anchor
		}
		if !in || !record {
			continue // no record at W: there was none at D
		}
		if c.Proof != nil && c.Proof.First && c.Proof.Event.Proof != nil && *c.Proof.Event.Proof == (Proof{row.Anchor, l.TxHash}) && c.Proof.Number <= c.Number {
			atD.proofs[row.Anchor+"/"+l.TxHash] = true
			break
		}
		if !laterProof[row.Anchor] {
			return badProofEvent
		}
	}
	if a, adapter := authorization(l, &atD, rel); a != c.Authorization || adapter != c.Adapter || (c.Proof != nil) != (a == ProvenOnChain) {
		return badAuthorization
	}
	return ""
}
