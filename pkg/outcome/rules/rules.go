// Package rules is the canonical choice of certen-exec-result/1 (C07 DESIGN.md, draft 6, rules C1 to C7, C9 and C11) as
// pure functions over chain facts: which block decides a kernel leg, what it decides, what may be said about its
// authorisation and effects, which release judges it (list.go), and which header steps its evidence holds (steps.go). Nothing here reads a chain; callers pass facts of final blocks only.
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
	holdBlockTimeInvalid  = "block_time_invalid"
	holdNextEpoch         = "awaiting_next_epoch"
	holdEffectsUnfrozen   = "effects_format_unfrozen"
	holdReleaseListOld    = "release_list_old"
	holdProvidersDisagree = "providers_disagree"
)

// MaxWindow is the kernel's and derivation's seven days, in seconds.
const MaxWindow = 7 * 24 * 3600

// Verifier is a member of a kernel's verifier set. The zero value is an empty slot: address zero and code hash zero.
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

// Slots are the kernel's four verifier slots with their code hashes: storage slots 2 to 5 and 6 to 9, by index.
type Slots [4]Verifier

// Create is the kernel's deployment with its launch set, in the order of the constructor's arguments. Its epoch is "0".
type Create struct {
	Set []Verifier `json:"set"`
}

// Control is a ControlApplied with the VerifierAdded and VerifierRemoved logs before it in the same call, in log order. The order
// matters: an added verifier takes the first empty slot of that moment.
type Control struct {
	TxHash   string   `json:"txHash"`
	Leaf     string   `json:"leaf"`
	Verifier string   `json:"verifier"`
	NewEpoch string   `json:"newEpoch"`
	Salt     string   `json:"salt,omitempty"` // not in the log: from the leg's payload, or the word of the input that gives NewEpoch
	Changes  []Change `json:"changes,omitempty"`
}

// Change is one VerifierAdded (Add) or VerifierRemoved (Remove, the address). Exactly one is set.
type Change struct {
	Add    *Verifier `json:"add,omitempty"`
	Remove string    `json:"remove,omitempty"`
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
	Number uint64 `json:"number"`
	Hash   string `json:"hash,omitempty"`
	Time   uint64 `json:"time"`
	// ChainEpoch is the epoch of the chain itself, where it has them (Leg.ByEpoch): the upper 32 bits of the header's nonce.
	ChainEpoch uint64  `json:"chainEpoch,omitempty"`
	Events     []Event `json:"events,omitempty"`
}

// Release is one release of the release list; Rows are in the release's own order. Asserter is the effect asserter it names.
type Release struct {
	ValidFrom uint64 `json:"validFrom"`
	Rows      []Row  `json:"rows"`
	Asserter  string `json:"asserter,omitempty"`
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
	// ByEpoch: on the leg's chain the block time may run back where one epoch of the chain ends and the next starts, and nowhere
	// else (chain 2017, Adiri).
	ByEpoch bool `json:"byEpoch,omitempty"`
}

// Facts are everything the decision depends on.
type Facts struct {
	Leg      Leg       `json:"leg"`
	Releases []Release `json:"releases"` // the valid ones, in the order of the list (list.go), no two with one ValidFrom
	Blocks   []Block   `json:"blocks"`   // consecutive, final, from the kernel's creation or before it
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
	set    Slots
	used   map[string]bool
	sets   map[string]Slots // epoch to the set in force during it; a key for every epoch the kernel has had
	proofs map[string]bool  // anchor and txHash
}

func usedKey(kind uint8, txHash string) string { return string(rune('0'+kind)) + txHash }

func (s Slots) index(address string) int {
	for i, v := range s {
		if v.Address == address {
			return i
		}
	}
	return -1
}

// change is the kernel's _add and _remove: add takes the first empty slot, remove empties the slot it finds. It reports false for
// a change the kernel would have refused.
func (s *Slots) change(c Change) bool {
	switch {
	case c.Add != nil && c.Remove == "" && c.Add.Address != "" && s.index(c.Add.Address) < 0 && s.index("") >= 0:
		s[s.index("")] = *c.Add
	case c.Add == nil && c.Remove != "" && s.index(c.Remove) >= 0:
		s[s.index(c.Remove)] = Verifier{}
	default:
		return false
	}
	return true
}

// apply reports false for an event that the kernel cannot have logged in this state.
func (k *kernel) apply(e Event) bool {
	switch {
	case e.Create != nil:
		k.exists, k.epoch = true, "0"
		if len(e.Create.Set) == 0 {
			return false
		}
		for _, v := range e.Create.Set {
			if !k.set.change(Change{Add: &v}) {
				return false
			}
		}
	case e.Control != nil:
		for _, c := range e.Control.Changes {
			if !k.set.change(c) {
				return false
			}
		}
		k.epoch = e.Control.NewEpoch
		k.used[usedKey(2, e.Control.TxHash)] = true
	case e.Run != nil:
		k.used[usedKey(1, e.Run.TxHash)] = true
	case e.Proof != nil:
		k.proofs[e.Proof.Anchor+"/"+e.Proof.TxHash] = true
	}
	if k.exists {
		k.sets[k.epoch] = k.set
	}
	return true
}

// inForce is C9: the release with the latest validFrom at or before t. When there is none, the first of the LIST, not the one with
// the lowest validFrom: a later entry may name an earlier time, and the answer for a block before both must not change then.
func inForce(rs []Release, t uint64) Release {
	best := -1
	for i, x := range rs {
		if x.ValidFrom <= t && (best < 0 || x.ValidFrom > rs[best].ValidFrom) {
			best = i
		}
	}
	return rs[max(best, 0)]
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

func (r Release) holdsAll(set Slots) bool {
	for _, v := range set {
		if _, ok := r.releaseRow(v); !ok && v != (Verifier{}) {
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
	for i, r := range f.Releases {
		for _, x := range f.Releases[:i] {
			if x.ValidFrom == r.ValidFrom {
				return Decision{}, ErrFacts
			}
		}
	}
	if f.Leg.ByEpoch {
		for i, b := range f.Blocks {
			if i > 0 && b.ChainEpoch != f.Blocks[i-1].ChainEpoch && b.ChainEpoch != f.Blocks[i-1].ChainEpoch+1 {
				return Decision{}, ErrFacts
			}
		}
	}
	k := newKernel()
	hold := ""   // the state of a leg whose first candidate could not be taken
	was := false // the block before was dead for good, or nobody can say yet
	for i, b := range f.Blocks {
		if i > 0 && b.Number != f.Blocks[i-1].Number+1 {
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
				return decideExecuted(b, rel, by), nil
			}
			if !k.apply(e) {
				return Decision{}, ErrFacts
			}
		}
		// C2. The floor: the leg was on Accumulate, and the kernel has code. D is a block that passes after one that does not.
		reason := ""
		if k.exists && b.Time >= f.Leg.Time {
			reason = dead(f.Leg, k, b.Time)
		}
		// On a chain with epochs the time of the next epoch decides whether the leg is dead for good.
		again, waiting := false, false
		if reason != "" && reason != EpochMoved && f.Leg.ByEpoch {
			again, waiting = nextEpoch(f, i)
		}
		first := reason != "" && !again && !was
		was = reason != "" && !again
		// A leg that is held goes on: its own log still decides, and so does a moved epoch, which no block time can undo.
		if !first || hold != "" && reason != EpochMoved {
			continue
		}
		if waiting {
			hold = holdNextEpoch
			continue
		}
		// Only D and its parent count: an earlier pair cannot be seen by a writer that does not read every block. The first block of
		// a chain epoch may be earlier than its parent.
		if i > 0 && b.Time < f.Blocks[i-1].Time && (!f.Leg.ByEpoch || b.ChainEpoch == f.Blocks[i-1].ChainEpoch) {
			hold = holdBlockTimeInvalid
			continue
		}
		d := Decision{Status: NotExecuted, Reason: reason, Block: b.Number}
		d.Authorization, d.Adapter = authorization(f.Leg, k, rel)
		return d, nil
	}
	switch {
	case hold != "":
		return Decision{Hold: hold}, nil
	case !k.exists:
		return Decision{Hold: holdKernelNotDeployed}, nil
	case f.Leg.NotAfter > f.Leg.Time+MaxWindow:
		return Decision{Hold: holdWindowTooFar}, nil
	}
	return Decision{Hold: holdOpen}, nil
}

// nextEpoch looks from block i, after which the leg is dead by the time, to the first block of the next epoch of the chain. again: that
// block is early enough for the leg to run, or comes before the leg, so block i is not dead for good. waiting: it is not there yet.
func nextEpoch(f Facts, i int) (again, waiting bool) {
	for _, b := range f.Blocks[i:] {
		if b.ChainEpoch > f.Blocks[i].ChainEpoch {
			return !f.Leg.timeUp(b.Time), false
		}
	}
	return false, true
}

// timeUp says that at this time the leg was on Accumulate and its window had passed.
func (l Leg) timeUp(now uint64) bool { return now >= l.Time && now > l.NotAfter }

// left says that the kernel has had the epoch and is in a later one.
func (k *kernel) left(epoch string) bool {
	_, had := k.sets[epoch]
	return had && k.epoch != epoch
}

// dead names why the leg can never run after a block with this state and time, or is empty. It is a function of the state and the
// time alone, so one block has one answer.
func dead(l Leg, k *kernel, now uint64) string {
	if k.left(l.Epoch) {
		return EpochMoved // an epoch is a hash chain: it never comes back
	}
	if now <= l.NotAfter {
		return ""
	}
	// C4. It says only that the kernel holds no EXECUTE under the hash afterTx; what that hash names is not looked at.
	if l.AfterTx != "" && !k.used[usedKey(1, l.AfterTx)] {
		return AfterTxUnused
	}
	return WindowPassed
}

// decideExecuted is C5 for an executed leg: the verifier the kernel's log names is a row's adapter. The kernel itself checked that
// it was in the set and had the code hash it was added with; the release pins the code at that address.
func decideExecuted(b Block, rel Release, by string) Decision {
	for _, row := range rel.Rows {
		if row.Adapter == by {
			return Decision{Status: Executed, Block: b.Number, Authorization: ProvenOnChain, Adapter: by}
		}
	}
	return Decision{Status: Executed, Block: b.Number, Authorization: VerifierNotInRelease}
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

// Effect is one declaration with what the chain shows for it. Seen: the event is in the leg's own receipt. A slot declaration (Slot)
// is never judged: a later transaction of the same block may have written the slot.
type Effect struct {
	Slot bool `json:"slot,omitempty"`
	Seen bool `json:"seen"`
}

// EffectResult is core.effects.
type EffectResult struct {
	Verdict string `json:"verdict"`
	Which   []int  `json:"which"`
}

// EntryEffects is what an entry may say today, with the state that holds the leg when it may say nothing. asserter: the batch names
// the release's effect asserter. How such a batch is read is certen-effects/1, which is not written; until it is frozen no verdict
// of Effects may reach an entry.
func EntryEffects(executed, asserter bool) (EffectResult, string) {
	if executed && asserter {
		return EffectResult{}, holdEffectsUnfrozen
	}
	return Effects(executed, true, nil), ""
}

// Effects is C11. direct: the transaction called the kernel itself, with the canonical encoding of its arguments.
func Effects(executed, direct bool, declared []Effect) EffectResult {
	r := EffectResult{Which: []int{}}
	if !executed {
		r.Verdict = EffectNotExecuted
		return r
	}
	events := 0
	for i, e := range declared {
		if e.Slot {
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
