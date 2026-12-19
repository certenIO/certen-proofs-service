// Made by tools/lift from pkg/kernel/outcome/outcome.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package outcome

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/lift/pkg/kernel/intents"
)

// Leg states (the same strings as intents).
const (
	Certifying = intents.StateCertifying
	Settling   = intents.StateSettling
	Settled    = intents.StateSettled
	Expired    = intents.StateExpired
	Refused    = intents.StateRefused
)

// Expired reasons (INTENT_WIRE section 4).
const (
	ReasonWindowPassed        = intents.ReasonWindowPassed
	ReasonEpochMoved          = "epoch_moved"
	ReasonAfterTxUnused       = intents.ReasonAfterTxUnused
	ReasonExecutedAfterWindow = intents.ReasonExecutedAfterWindow
)

// Attempt outcomes (kernel_leg_attempts.outcome).
const (
	AttemptSent             = "sent"
	AttemptMined            = "mined"
	AttemptReverted         = "attempt_reverted"
	AttemptEstimateReverted = "estimate_reverted"
	AttemptSendFailed       = "send_failed"
)

// IsOpen reports whether a state is not terminal.
func IsOpen(state string) bool { return state == Certifying || state == Settling }

// SettledLog is an Executed (kind 1) or ControlApplied (kind 2) log of the kernel with topic1 = the intent's txHash.
type SettledLog struct {
	EVMTx   [32]byte
	Block   uint64
	Leaf    [32]byte
	Removed bool
}

// ChainView reads one chain at chosen blocks. Every read that decides a terminal state is made at the finalized
// block it names.
type ChainView interface {
	// Finalized is the chain's finalized block number and its timestamp (seconds).
	Finalized(ctx context.Context) (number, time uint64, err error)
	IsUsed(ctx context.Context, kernel [20]byte, kind uint8, txHash [32]byte, block uint64) (bool, error)
	Epoch(ctx context.Context, kernel [20]byte, block uint64) ([32]byte, error)
	// SettledLogs are the kernel's logs of the event for kind with topic1 = txHash in blocks up to toBlock.
	SettledLogs(ctx context.Context, kernel [20]byte, kind uint8, txHash [32]byte, toBlock uint64) ([]SettledLog, error)
}

// LegRecord is what is kept for one leg.
type LegRecord struct {
	TxHash    [32]byte
	Index     int
	Principal string
	Leg       derivation.Leg // zero ChainID when the index did not parse
	Leaf      [32]byte
	State     string
	Reason    string
	// Settlement, when settled.
	SettledTx    [32]byte
	SettledBlock uint64
}

// ErrForeignLeaf means a log with topic1 = txHash carries another leaf: the kernel would never emit it for this
// leg, so the reading is wrong somewhere; the leg is left open and the error surfaced.
var ErrForeignLeaf = errors.New("kernel outcome: a settlement log carries a leaf other than the local one")

// ErrNoCode means the leg's kernel address holds no contract at the block read: nothing there can use the leg, emit
// its log or answer epoch.
var ErrNoCode = errors.New("kernel outcome: no contract at the leg's kernel address")

// Evaluate reads the chain and returns the leg's next state. Terminal legs are returned unchanged.
func Evaluate(ctx context.Context, v ChainView, l LegRecord) (LegRecord, error) {
	if !IsOpen(l.State) {
		return l, nil
	}
	fin, finTime, err := v.Finalized(ctx)
	if err != nil {
		return l, err
	}
	// The kernel marks txHash used in the same transaction that emits its Executed / ControlApplied log, so a leg
	// that is not used at the finalized block has no settlement log at or before it: logs are searched only once
	// it is used (an unrelayed leg costs no log query).
	used, err := v.IsUsed(ctx, l.Leg.Kernel, l.Leg.Kind, l.TxHash, fin)
	if errors.Is(err, ErrNoCode) {
		// No contract at the kernel address at the finalized block: the leg is unused there, and so is afterTx (read
		// at the same address). It stays open while the window lasts (a contract may yet be deployed there) and
		// expires on the same rule as an unused leg once the finalized block's time passes notAfter.
		if finTime <= l.Leg.NotAfter {
			return l, nil
		}
		l.State, l.Reason = Expired, ReasonWindowPassed
		if l.Leg.AfterTx != ([32]byte{}) {
			l.Reason = ReasonAfterTxUnused
		}
		return l, nil
	}
	if err != nil {
		return l, err
	}
	if used {
		logs, err := v.SettledLogs(ctx, l.Leg.Kernel, l.Leg.Kind, l.TxHash, fin)
		if err != nil {
			return l, err
		}
		for _, g := range logs {
			if g.Removed || g.Block > fin {
				continue
			}
			if g.Leaf != l.Leaf {
				return l, ErrForeignLeaf
			}
			l.State, l.Reason, l.SettledTx, l.SettledBlock = Settled, "", g.EVMTx, g.Block
			return l, nil
		}
		// Used at a finalized block but its log not found yet: never expire it; the log is read again next time.
		return l, nil
	}
	ep, err := v.Epoch(ctx, l.Leg.Kernel, fin)
	if err != nil {
		return l, err
	}
	if ep != l.Leg.Epoch {
		l.State, l.Reason = Expired, ReasonEpochMoved
		return l, nil
	}
	if finTime > l.Leg.NotAfter {
		if l.Leg.AfterTx != ([32]byte{}) {
			prevUsed, err := v.IsUsed(ctx, l.Leg.Kernel, derivation.KindExecute, l.Leg.AfterTx, fin)
			if err != nil {
				return l, err
			}
			if !prevUsed {
				l.State, l.Reason = Expired, ReasonAfterTxUnused
				return l, nil
			}
		}
		l.State, l.Reason = Expired, ReasonWindowPassed
		return l, nil
	}
	return l, nil
}

// Summary is the intent_lifecycle row's summary values.
type Summary struct {
	Status       string // in_process | settling | complete | failed | expired | complete_partial
	FailureClass string // "refused" only when Status is failed
	ErrorMessage string
}

// Summarize applies INTENT_WIRE section 4's lifecycle table to the legs of one intent.
func Summarize(legs []LegRecord) Summary {
	sorted := append([]LegRecord(nil), legs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	var nCert, nSettling, nSettled, nExpired, nRefused int
	for _, l := range sorted {
		switch l.State {
		case Certifying:
			nCert++
		case Settling:
			nSettling++
		case Settled:
			nSettled++
		case Expired:
			nExpired++
		case Refused:
			nRefused++
		}
	}
	switch {
	case len(sorted) == 0:
		return Summary{Status: "in_process"}
	case nSettling > 0:
		return Summary{Status: "settling"}
	case nCert > 0:
		return Summary{Status: "in_process"}
	case nSettled == len(sorted):
		return Summary{Status: "complete"}
	case nRefused == len(sorted):
		return Summary{Status: "failed", FailureClass: "refused", ErrorMessage: sorted[0].Reason}
	case nSettled == 0:
		var parts []string
		for _, l := range sorted {
			if l.State == Expired {
				parts = append(parts, fmt.Sprintf("%s=%s", legName(l), l.Reason))
			}
		}
		return Summary{Status: "expired", ErrorMessage: "kernel_expired: " + strings.Join(parts, "; ")}
	default:
		var parts []string
		for _, l := range sorted {
			if l.State != Settled {
				parts = append(parts, fmt.Sprintf("%s=%s:%s", legName(l), l.State, l.Reason))
			}
		}
		return Summary{Status: "complete_partial", ErrorMessage: "kernel_partial: " + strings.Join(parts, "; ")}
	}
}

// legName is "<index>@<chainId>" (or the index alone when the leg's chain is unknown).
func legName(l LegRecord) string {
	if l.Leg.ChainID == nil {
		return fmt.Sprintf("leg%d", l.Index)
	}
	return fmt.Sprintf("leg%d@%s", l.Index, l.Leg.ChainID)
}
