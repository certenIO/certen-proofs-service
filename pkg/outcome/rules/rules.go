// Package rules is the canonical choice of certen-exec-result/1 (C07 DESIGN.md, draft 2, rules C1 to C5, C9 and C11) as
// pure functions over chain facts: which block decides a kernel leg, what it decides, and what may be said about its
// authorisation and effects. Nothing here reads a chain; callers pass facts of final blocks only.
package rules

import "errors"

// Outcome words of the entry.
const (
	Executed    = "executed"
	NotExecuted = "not_executed"

	EpochMoved    = "epoch_moved"
	AfterTxUnused = "after_tx_unused"
	WindowPassed  = "window_passed"

	ProvenOnChain         = "proven_on_chain"
	NotProvenOnChain      = "not_proven_on_chain"
	VerifierNotInRelease  = "verifier_not_in_release"
	holdOpen              = "open"
	holdKernelNotDeployed = "kernel_not_deployed"
	holdWindowTooFar      = "window_too_far"
	holdForeignLeaf       = "foreign_leaf"
)

// MaxWindow is the kernel's and derivation's seven days, in seconds.
const MaxWindow = 7 * 24 * 3600

// Verifier is a member of a kernel's verifier set.
type Verifier struct {
	Address  string `json:"address"`
	CodeHash string `json:"codeHash"`
}

// Event is one fact in a block, in log order. Exactly one member is set.
type Event struct {
	Create  *Create  `json:"create,omitempty"`
	Control *Control `json:"control,omitempty"`
	Run     *Run     `json:"run,omitempty"`
	Proof   *Proof   `json:"proof,omitempty"`
}

// Create is the kernel's deployment with its launch set. Its epoch is "0".
type Create struct {
	Set []Verifier `json:"set"`
}

// Control is a ControlApplied with the VerifierAdded and VerifierRemoved logs before it in the same call.
type Control struct {
	TxHash   string     `json:"txHash"`
	Leaf     string     `json:"leaf"`
	Verifier string     `json:"verifier"`
	NewEpoch string     `json:"newEpoch"`
	Add      []Verifier `json:"add,omitempty"`
	Remove   []string   `json:"remove,omitempty"`
}

// Run is an Executed log.
type Run struct {
	TxHash   string `json:"txHash"`
	Leaf     string `json:"leaf"`
	Verifier string `json:"verifier"`
}

// Proof is an IntentProven log.
type Proof struct {
	Anchor string `json:"anchor"`
	TxHash string `json:"txHash"`
}

// Block is a final block of the leg's chain.
type Block struct {
	Number uint64  `json:"number"`
	Time   uint64  `json:"time"`
	Events []Event `json:"events,omitempty"`
}

// Release is one release of the release list; Rows are in the release's own order.
type Release struct {
	ValidFrom uint64 `json:"validFrom"`
	Rows      []Row  `json:"rows"`
}

// Row is one deployment: an adapter and its anchor.
type Row struct {
	Adapter  string `json:"adapter"`
	CodeHash string `json:"codeHash"`
	Anchor   string `json:"anchor"`
}

// Leg is a leg as derived from its Accumulate transaction. Time is the time of Accumulate header N+1, N being the block that
// executed the transaction (the kernel specification's D-8).
type Leg struct {
	TxHash   string `json:"txHash"`
	Kind     uint8  `json:"kind"`
	Leaf     string `json:"leaf"`
	Epoch    string `json:"epoch"`
	NotAfter uint64 `json:"notAfter"`
	AfterTx  string `json:"afterTx,omitempty"`
	Time     uint64 `json:"time"`
}

// Predecessor is the EXECUTE leg named by afterTx, for the same chain and kernel, on the kernel's principal account. Time is as
// for Leg. It is nil when the complete main chain of the account holds no such transaction.
type Predecessor struct {
	NotAfter uint64 `json:"notAfter"`
	Time     uint64 `json:"time"`
}

// Facts are everything the decision depends on.
type Facts struct {
	Leg         Leg          `json:"leg"`
	Predecessor *Predecessor `json:"predecessor,omitempty"`
	Releases    []Release    `json:"releases"` // ascending by ValidFrom
	Blocks      []Block      `json:"blocks"`   // consecutive, final, from the kernel's creation or before it
}

// Decision is an outcome, or the named state of a leg that has none (Hold).
type Decision struct {
	Hold          string `json:"hold,omitempty"`
	Status        string `json:"status,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Block         uint64 `json:"block,omitempty"`
	Authorization string `json:"authorization,omitempty"`
	Adapter       string `json:"adapter,omitempty"` // the release adapter whose anchor holds the proof
}

// ErrFacts means the facts cannot be one chain's history.
var ErrFacts = errors.New("outcome rules: inconsistent facts")

// kernel is the kernel's state after a block.
type kernel struct {
	exists bool
	epoch  string
	set    []Verifier
	used   map[string]bool
	sets   map[string][]Verifier // epoch to the set in force during it; a key for every epoch the kernel has had
	proofs map[string]bool       // anchor and txHash
}

func usedKey(kind uint8, txHash string) string { return string(rune('0'+kind)) + txHash }

func (k *kernel) apply(e Event) {
	switch {
	case e.Create != nil:
		k.exists, k.epoch, k.set = true, "0", e.Create.Set
	case e.Control != nil:
		next := make([]Verifier, 0, len(k.set)+len(e.Control.Add))
		for _, v := range append(append([]Verifier{}, k.set...), e.Control.Add...) {
			gone := false
			for _, r := range e.Control.Remove {
				gone = gone || r == v.Address
			}
			if !gone {
				next = append(next, v)
			}
		}
		k.set, k.epoch = next, e.Control.NewEpoch
		k.used[usedKey(2, e.Control.TxHash)] = true
	case e.Run != nil:
		k.used[usedKey(1, e.Run.TxHash)] = true
	case e.Proof != nil:
		k.proofs[e.Proof.Anchor+"/"+e.Proof.TxHash] = true
	}
	if k.exists {
		k.sets[k.epoch] = k.set
	}
}

// inForce is C9: the last release valid at time t. Before the first release, the first one.
func inForce(rs []Release, t uint64) Release {
	r := rs[0]
	for _, x := range rs {
		if x.ValidFrom <= t {
			r = x
		}
	}
	return r
}

// releaseRow is the release's row of a verifier: address and code hash must both match (C5).
func (r Release) releaseRow(v Verifier) (Row, bool) {
	for _, w := range r.Rows {
		if w.Adapter == v.Address && w.CodeHash == v.CodeHash {
			return w, true
		}
	}
	return Row{}, false
}

func (r Release) holdsAll(set []Verifier) bool {
	for _, v := range set {
		if _, ok := r.releaseRow(v); !ok {
			return false
		}
	}
	return true
}

// Decide is C1 to C5.
func Decide(f Facts) (Decision, error) {
	if len(f.Releases) == 0 || f.Leg.TxHash == "" || f.Leg.Kind != 1 && f.Leg.Kind != 2 {
		return Decision{}, ErrFacts
	}
	for i := 1; i < len(f.Releases); i++ {
		if f.Releases[i].ValidFrom <= f.Releases[i-1].ValidFrom {
			return Decision{}, ErrFacts
		}
	}
	k := &kernel{used: map[string]bool{}, sets: map[string][]Verifier{}, proofs: map[string]bool{}}
	for i, b := range f.Blocks {
		if i > 0 && (b.Number != f.Blocks[i-1].Number+1 || b.Time < f.Blocks[i-1].Time) {
			return Decision{}, ErrFacts
		}
		rel := inForce(f.Releases, b.Time)
		for _, e := range b.Events {
			if e.Create != nil && k.exists || (e.Control != nil || e.Run != nil) && !k.exists {
				return Decision{}, ErrFacts
			}
			// C1. The log of our transaction hash decides, wherever it stands against the floor of C2.
			var txHash, leaf, by string
			switch {
			case e.Run != nil && f.Leg.Kind == 1:
				txHash, leaf, by = e.Run.TxHash, e.Run.Leaf, e.Run.Verifier
			case e.Control != nil && f.Leg.Kind == 2:
				txHash, leaf, by = e.Control.TxHash, e.Control.Leaf, e.Control.Verifier
			}
			if txHash == f.Leg.TxHash {
				if leaf != f.Leg.Leaf {
					return Decision{Hold: holdForeignLeaf}, nil
				}
				return decideExecuted(b, rel, k.set, by), nil
			}
			k.apply(e)
		}
		// C2. The floor: the leg was on Accumulate, and the kernel has code.
		if !k.exists || b.Time < f.Leg.Time {
			continue
		}
		if reason := dead(f, k, rel, b.Time); reason != "" {
			d := Decision{Status: NotExecuted, Reason: reason, Block: b.Number}
			d.Authorization, d.Adapter = authorization(f.Leg, k, rel)
			return d, nil
		}
	}
	switch {
	case !k.exists:
		return Decision{Hold: holdKernelNotDeployed}, nil
	case f.Leg.NotAfter > f.Leg.Time+MaxWindow:
		return Decision{Hold: holdWindowTooFar}, nil
	}
	return Decision{Hold: holdOpen}, nil
}

// dead names the first reason, in the fixed order, for which the leg can never run after a block with this state and time.
func dead(f Facts, k *kernel, rel Release, now uint64) string {
	_, had := k.sets[f.Leg.Epoch]
	if had && k.epoch != f.Leg.Epoch {
		return EpochMoved // an epoch is a hash chain: it never comes back
	}
	// C4. The predecessor can no longer run: its window closed, and nobody in the set that will judge it for as long as this
	// leg can run would take its hash under other fields.
	if p := f.Predecessor; f.Leg.AfterTx != "" && p != nil && p.Time <= p.NotAfter && now > p.NotAfter &&
		!k.used[usedKey(1, f.Leg.AfterTx)] && k.epoch == f.Leg.Epoch && rel.holdsAll(k.set) {
		return AfterTxUnused
	}
	if now > f.Leg.NotAfter {
		return WindowPassed
	}
	return ""
}

// decideExecuted is C5 for an executed leg: the verifier the kernel names, by address and by the code hash in the set.
func decideExecuted(b Block, rel Release, set []Verifier, by string) Decision {
	d := Decision{Status: Executed, Block: b.Number, Authorization: VerifierNotInRelease}
	for _, v := range set {
		if v.Address != by {
			continue
		}
		if row, ok := rel.releaseRow(v); ok {
			d.Authorization, d.Adapter = ProvenOnChain, row.Adapter
		}
	}
	return d
}

// authorization is C5 for a leg that did not run: the set in force during the leg's epoch, or the present set when the kernel has
// not had that epoch.
func authorization(l Leg, k *kernel, rel Release) (string, string) {
	set, had := k.sets[l.Epoch]
	if !had {
		set = k.set
	}
	for _, row := range rel.Rows {
		for _, v := range set {
			if v.Address == row.Adapter && v.CodeHash == row.CodeHash && k.proofs[row.Anchor+"/"+l.TxHash] {
				return ProvenOnChain, row.Adapter
			}
		}
	}
	if !rel.holdsAll(set) {
		return VerifierNotInRelease, ""
	}
	return NotProvenOnChain, ""
}

// Effect verdicts (C11).
const (
	Met               = "met"
	Unmet             = "unmet"
	Unprovable        = "unprovable"
	NoEffectDeclared  = "no_effect_declared"
	EffectNotExecuted = "not_executed"
	OnlySlotsDeclared = "only_slots_declared"
)

// Effect is one declaration with what the chain shows for it. An event declaration (Slot false) has Seen: the event is in the leg's
// own receipt, or the on-chain asserter passed. A slot declaration has Seen: the slot holds the value in the state after the
// deciding block.
type Effect struct {
	Slot bool `json:"slot,omitempty"`
	Seen bool `json:"seen"`
}

// SlotReport says what a declared slot holds at the end of the deciding block. It is no verdict on the leg: a later transaction of
// the same block may have written the slot.
type SlotReport struct {
	Index      int  `json:"index"`
	AtBlockEnd bool `json:"equalAtBlockEnd"`
}

// EffectResult is core.effects.
type EffectResult struct {
	Verdict string       `json:"verdict"`
	Which   []int        `json:"which"`
	Slots   []SlotReport `json:"slots"`
}

// Effects is C11. direct: the transaction called the kernel itself.
func Effects(executed, direct bool, declared []Effect) EffectResult {
	r := EffectResult{Which: []int{}, Slots: []SlotReport{}}
	if !executed {
		r.Verdict = EffectNotExecuted
		return r
	}
	events := 0
	for i, e := range declared {
		if e.Slot {
			r.Slots = append(r.Slots, SlotReport{Index: i, AtBlockEnd: e.Seen})
			continue
		}
		events++
		if !e.Seen {
			r.Which = append(r.Which, i)
		}
	}
	switch {
	case len(declared) == 0:
		r.Verdict = NoEffectDeclared
	case events == 0:
		r.Verdict = OnlySlotsDeclared
	case !direct:
		r.Verdict, r.Which = Unprovable, []int{}
	case len(r.Which) > 0:
		r.Verdict = Unmet
	default:
		r.Verdict = Met
	}
	return r
}
