// Package lifecycle says how far a kernel payment is, in the words that readers of intent_lifecycle know (C07 WP8, DESIGN 2.1 and 2.2).
//
// It is a view and no table: every answer is made from the outcome worker's own rows when it is asked for. So it holds for payments that existed
// before it, it changes in the same write as a leg's phase, and it can never say anything else than the worker does. It reads no validator and nothing
// that a validator can write.
package lifecycle

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// States of a leg: those of kernel_intent_legs. A leg that this worker does not serve (Midnight) has none, because nobody here knows it.
const (
	Certifying = "certifying"
	Settling   = "settling"
	Settled    = "settled"
	Expired    = "expired"
)

// Status words of intent_lifecycle.
const (
	InProcess      = "in_process"
	IsSettling     = "settling"
	ProofPending   = "executed_proof_pending"
	Complete       = "complete"
	Partial        = "complete_partial"
	HasExpired     = "expired"
	ExecutionMode  = "kernel_v1"
	IntentIDPrefix = "kernel:"
)

// Leg is a leg of a kernel payment, and what is known of its proof. CoreSHA256 and FileSHA256 are set only once it is proven.
type Leg struct {
	LegIndex    int    `json:"leg_index"`
	ChainID     string `json:"chain_id"`
	Kernel      string `json:"kernel,omitempty"`
	Phase       string `json:"phase"` // the worker's word, or `waiting` for a leg that it has and cannot say anything of yet; empty: it does not have the leg
	HoldReason  string `json:"hold_reason,omitempty"`
	Status      string `json:"status,omitempty"` // executed or not_executed, as the worker reads it now; certain when the state is settled or expired
	Reason      string `json:"reason,omitempty"`
	EVMTx       string `json:"evm_tx,omitempty"`
	WriteBackTx string `json:"write_back_tx,omitempty"`
	CoreSHA256  string `json:"core_sha256,omitempty"`
	FileSHA256  string `json:"file_sha256,omitempty"`
	// Effects is what the evidence says of the effects that the batch declared. Like the hashes it is set only once the leg is proven.
	Effects *Effects `json:"effects,omitempty"`
	Final   bool     `json:"-"` // the block that decides is certain
	// Corrections are what the worker found out after the evidence was finished, the last one at the end. The fields above say what holds now: the newest outcome
	// of the lines, with its own evidence, and write_back_tx is the entry that says it, or empty while there is none.
	Corrections []Correction `json:"corrections,omitempty"`
	// First is what the fields above said before the first correction. It stands only when another outcome holds now.
	First *Outcome `json:"first_outcome,omitempty"`
	// Unsettled: the chain has replaced a block that the outcome above rests on, and the worker does not know yet what holds.
	Unsettled bool `json:"unsettled,omitempty"`
}

// Effects is a verdict on declared effects. Unmet are the places of those in the declaration, from 0, that the chain does not show.
type Effects struct {
	Verdict     string `json:"verdict"`
	Declaration string `json:"declaration,omitempty"` // its hash
	Unmet       []int  `json:"unmet,omitempty"`
	Why         string `json:"why,omitempty"` // nothing can be said
}

func effects(s store.State) (*Effects, error) {
	if s.Effect == "" {
		return nil, nil
	}
	out := &Effects{Verdict: s.Effect, Declaration: s.Declaration, Why: s.Why}
	if s.Unmet != "" {
		for _, x := range strings.Split(s.Unmet, ",") {
			n, err := strconv.Atoi(x)
			if err != nil {
				return nil, fmt.Errorf("the unmet effects of a leg cannot be read: %.100q", s.Unmet)
			}
			out.Unmet = append(out.Unmet, n)
		}
	}
	return out, nil
}

// Outcome is an outcome of a leg with its proof.
type Outcome struct {
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	EVMTx       string `json:"evm_tx,omitempty"`
	WriteBackTx string `json:"write_back_tx,omitempty"`
	CoreSHA256  string `json:"core_sha256,omitempty"`
	FileSHA256  string `json:"file_sha256,omitempty"`
}

// correct puts what holds now in the place of the leg's first outcome. entry is the hash of the leg's first entry, and rows are
// the others that the store knows on the account.
func (l *Leg) correct(lines []store.Correction, core, entry string, rows []store.WriteBack) {
	own := store.State{Evidence: core, Status: l.Status, Reason: l.Reason, Tx: l.EVMTx, File: l.FileSHA256}
	is := store.Stand(own, lines)
	l.Unsettled = !is.Stands
	first, says, by := l.WriteBackTx, core, l.WriteBackTx // the last entry that counts on the account: what it says, and where it is
	if i := slices.IndexFunc(rows, func(c store.WriteBack) bool { return c.EntryHash == entry }); i >= 0 {
		first, says = "", rows[i].Evidence // the first entry was written late, and says another outcome than the leg's own
	}
	if end := store.ChainEnd(entry, rows); end != nil {
		says, by = end.Evidence, end.Tx
	}
	if says != is.Now.Evidence {
		by = ""
	}
	if is.Now.Evidence == own.Evidence {
		l.WriteBackTx = by // the first outcome holds, maybe again. What stands beside its core may have been made anew; the entry names the core, and so fits both files
		if l.FileSHA256 != "" {
			l.FileSHA256 = is.Now.File
		}
		return
	}
	l.First = &Outcome{l.Status, l.Reason, l.EVMTx, first, l.CoreSHA256, l.FileSHA256}
	l.Status, l.Reason, l.EVMTx, l.WriteBackTx = is.Now.Status, is.Now.Reason, is.Now.Tx, by
	if l.CoreSHA256 != "" { // it is proven
		l.CoreSHA256, l.FileSHA256 = is.Now.Evidence, is.Now.File
	}
}

// Correction is a line under a finished leg: the chain has replaced a block that its evidence rests on (block_replaced), has it again (block_restored), or gives
// this outcome now, with evidence of its own (outcome).
type Correction struct {
	At          time.Time `json:"at"`
	About       string    `json:"about"`
	BlockNumber string    `json:"block_number"`
	BlockHash   string    `json:"block_hash"`
	FoundHash   string    `json:"found_hash,omitempty"`
	Status      string    `json:"status,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	EVMTx       string    `json:"evm_tx,omitempty"`
	CoreSHA256  string    `json:"core_sha256,omitempty"`
	FileSHA256  string    `json:"file_sha256,omitempty"`
}

// MarshalJSON adds the state and whether the leg is proven, so that no reader has to know the phases.
func (l Leg) MarshalJSON() ([]byte, error) {
	type plain Leg
	return json.Marshal(struct {
		plain
		State  string `json:"state,omitempty"`
		Proven bool   `json:"proven"`
	}{plain(l), l.State(), l.Proven()})
}

// Proven says that the leg's evidence exists and that the separate verifier has verified it. A leg that is held is not proven, whatever it was before:
// the store does not say why the gate or the writer stopped.
func (l Leg) Proven() bool {
	return slices.Contains([]string{"verified", "writing", "written"}, l.Phase) && l.CoreSHA256 != "" && l.FileSHA256 != ""
}

// State is the leg's word of kernel_intent_legs.
func (l Leg) State() string {
	built := slices.Contains([]string{"evidence_built", "verified", "writing", "written"}, l.Phase)
	switch {
	case l.Phase == "":
		return ""
	case l.Status != "" && (l.Final || built):
		if l.Status == "executed" {
			return Settled
		}
		return Expired
	case l.Status != "" || l.Phase == "seen":
		return Settling
	}
	return Certifying
}

// Payment is a kernel payment. At is when Accumulate executed it, Found when the worker got it, Updated when a leg last changed.
type Payment struct {
	TxHash    string // bare
	Principal string // the data account of the kernel
	At        time.Time
	Found     time.Time
	Updated   time.Time
	Legs      []Leg // all of the signed transaction, in their order
}

// IntentID is its id in intent_lifecycle.
func (p Payment) IntentID() string { return IntentIDPrefix + p.TxHash }

// ADI is the identity of the account that pays.
func (p Payment) ADI() string {
	adi, _, _ := strings.Cut(strings.TrimPrefix(p.Principal, "acc://"), "/")
	return "acc://" + adi
}

// Of says whether name is the payment's identity or account. Accumulate's names have no case, and a path of HTTP loses one slash of acc://.
func (p Payment) Of(name string) bool {
	plain := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if rest, ok := strings.CutPrefix(s, "acc:"); ok {
			s = strings.TrimLeft(rest, "/")
		}
		return strings.TrimRight(s, "/")
	}
	name = plain(name)
	return name != "" && (name == plain(p.Principal) || name == plain(p.ADI()))
}

// Chains are the chains of its legs, each once.
func (p Payment) Chains() []string {
	out := []string{}
	for _, l := range p.Legs {
		if !slices.Contains(out, l.ChainID) {
			out = append(out, l.ChainID)
		}
	}
	return out
}

// Proven says that every leg is.
func (p Payment) Proven() bool {
	return len(p.Legs) > 0 && !slices.ContainsFunc(p.Legs, func(l Leg) bool { return !l.Proven() })
}

// Count is the number of legs in a state.
func (p Payment) Count(state string) (n int) {
	for _, l := range p.Legs {
		if l.State() == state {
			n++
		}
	}
	return n
}

// Status is the word of intent_lifecycle, and its message when something did not run. `complete` needs the entry on Accumulate of every leg, as for a
// legacy intent, and not only the chain's answer. A leg that nobody here knows keeps the payment open.
func (p Payment) Status() (status, message string) {
	settled, expired := p.Count(Settled), p.Count(Expired)
	if settled+expired < len(p.Legs) || len(p.Legs) == 0 {
		if p.Count(Settling)+settled+expired > 0 {
			return IsSettling, ""
		}
		return InProcess, ""
	}
	if slices.ContainsFunc(p.Legs, func(l Leg) bool { return l.Phase != "written" }) {
		if settled == 0 {
			return IsSettling, "" // that it did not run is known, and not written yet
		}
		return ProofPending, ""
	}
	var why []string
	for _, l := range p.Legs {
		if l.State() == Expired {
			why = append(why, fmt.Sprintf("leg%d@%s=%s", l.LegIndex, l.ChainID, l.Reason))
		}
	}
	switch {
	case expired == 0:
		return Complete, ""
	case settled == 0:
		return HasExpired, "kernel_expired: " + strings.Join(why, "; ")
	}
	return Partial, "kernel_partial: " + strings.Join(why, "; ")
}

// Ended is when it got its last status, or nil while it is open or its proof is.
func (p Payment) Ended() *time.Time {
	if s, _ := p.Status(); s == Complete || s == Partial || s == HasExpired {
		at := p.Updated
		return &at
	}
	return nil
}
