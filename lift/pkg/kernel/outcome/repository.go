package outcome

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// DB is the part of *sql.DB the repository uses.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
}

// Repository persists leg state (kernel_intent_legs), attempts (kernel_leg_attempts) and the summary
// (intent_lifecycle), as migration 00032 defines them.
type Repository struct{ DB DB }

// IntentID is the intent_lifecycle.intent_id of a kernel intent.
func IntentID(txHash [32]byte) string { return "kernel:" + hex.EncodeToString(txHash[:]) }

func nullBytes(b []byte, zeroIsNull bool) interface{} {
	if zeroIsNull {
		allZero := true
		for _, x := range b {
			if x != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return nil
		}
	}
	return b
}

const upsertLeg = `
INSERT INTO kernel_intent_legs (tx_hash, leg_index, principal, chain_id, kernel, kind, leaf, epoch, not_before, not_after,
                                after_tx, state, reason, settled_evm_tx, settled_block, created_at, updated_at)
VALUES ($1, $2, $3, $4::numeric, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16)
ON CONFLICT (tx_hash, leg_index) DO UPDATE SET
    state          = EXCLUDED.state,
    reason         = EXCLUDED.reason,
    settled_evm_tx = EXCLUDED.settled_evm_tx,
    settled_block  = EXCLUDED.settled_block,
    updated_at     = EXCLUDED.updated_at
WHERE kernel_intent_legs.state IN ('certifying', 'settling')`

// SaveLeg writes a leg. A terminal row is never changed again.
func (r *Repository) SaveLeg(ctx context.Context, l LegRecord) error {
	var chain, kernel, kind, leaf, epoch, nb, na, after interface{}
	if l.Leg.ChainID != nil {
		chain = l.Leg.ChainID.String()
		kernel = l.Leg.Kernel[:]
		kind = int16(l.Leg.Kind)
		epoch = l.Leg.Epoch[:]
		nb, na = int64(l.Leg.NotBefore), int64(l.Leg.NotAfter)
		after = nullBytes(l.Leg.AfterTx[:], true)
		if l.State != Refused {
			leaf = l.Leaf[:]
		}
	}
	var reason, stx, sblk interface{}
	if l.State == Expired || l.State == Refused {
		reason = l.Reason
	}
	if l.State == Settled {
		stx, sblk = l.SettledTx[:], int64(l.SettledBlock)
	}
	_, err := r.DB.ExecContext(ctx, upsertLeg, l.TxHash[:], l.Index, l.Principal, chain, kernel, kind, leaf, epoch, nb, na,
		after, l.State, reason, stx, sblk, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("kernel leg %x/%d: %w", l.TxHash[:8], l.Index, err)
	}
	return nil
}

const insertAttempt = `
INSERT INTO kernel_leg_attempts (tx_hash, leg_index, chain_id, outcome, evm_tx_hash, gas_limit, error, relayer)
VALUES ($1, $2, $3::numeric, $4, $5, $6, $7, $8)`

// Attempt is one relay attempt.
type Attempt struct {
	TxHash   [32]byte
	LegIndex int
	ChainID  *big.Int
	Outcome  string
	EVMTx    [32]byte
	GasLimit uint64
	Error    string
	Relayer  string
}

// RecordAttempt appends an attempt.
func (r *Repository) RecordAttempt(ctx context.Context, a Attempt) error {
	var evm, gas, errText interface{}
	if a.EVMTx != ([32]byte{}) {
		evm = a.EVMTx[:]
	}
	if a.GasLimit > 0 {
		gas = int64(a.GasLimit)
	}
	if a.Error != "" {
		errText = a.Error
	}
	_, err := r.DB.ExecContext(ctx, insertAttempt, a.TxHash[:], a.LegIndex, a.ChainID.String(), a.Outcome, evm, gas, errText, a.Relayer)
	return err
}

const upsertSummary = `
INSERT INTO intent_lifecycle (intent_id, accum_tx_hash, status, error_message, failure_class, target_chains, leg_count,
                              legs_completed, legs_failed, execution_mode, in_process_at, settling_at, completed_at,
                              failed_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'kernel_v1', $10, $11, $12, $13, $14, $14)
ON CONFLICT (intent_id) DO UPDATE SET
    status         = EXCLUDED.status,
    error_message  = EXCLUDED.error_message,
    failure_class  = EXCLUDED.failure_class,
    target_chains  = EXCLUDED.target_chains,
    leg_count      = EXCLUDED.leg_count,
    legs_completed = EXCLUDED.legs_completed,
    legs_failed    = EXCLUDED.legs_failed,
    in_process_at  = COALESCE(intent_lifecycle.in_process_at, EXCLUDED.in_process_at),
    settling_at    = COALESCE(EXCLUDED.settling_at, intent_lifecycle.settling_at),
    completed_at   = COALESCE(intent_lifecycle.completed_at, EXCLUDED.completed_at),
    failed_at      = COALESCE(intent_lifecycle.failed_at, EXCLUDED.failed_at),
    updated_at     = EXCLUDED.updated_at
WHERE intent_lifecycle.status NOT IN ('complete', 'failed', 'expired', 'complete_partial')`

// SummaryArgs are the values WriteSummary writes, exposed for tests and logs.
func SummaryArgs(txHash [32]byte, legs []LegRecord, now time.Time) (Summary, []interface{}) {
	s := Summarize(legs)
	var chains []string
	seen := map[string]bool{}
	completed, failed := 0, 0
	for _, l := range legs {
		if l.Leg.ChainID != nil && !seen[l.Leg.ChainID.String()] {
			seen[l.Leg.ChainID.String()] = true
			chains = append(chains, l.Leg.ChainID.String())
		}
		switch l.State {
		case Settled:
			completed++
		case Expired, Refused:
			failed++
		}
	}
	var errMsg, class, inProc, settling, done, failedAt interface{}
	if s.ErrorMessage != "" {
		errMsg = s.ErrorMessage
	}
	if s.FailureClass != "" {
		class = s.FailureClass
	}
	inProc = now
	switch s.Status {
	case "settling":
		settling = now
	case "complete", "complete_partial", "expired":
		done = now
	case "failed":
		failedAt = now
	}
	return s, []interface{}{IntentID(txHash), hex.EncodeToString(txHash[:]), s.Status, errMsg, class, pqTextArray(chains),
		len(legs), completed, failed, inProc, settling, done, failedAt, now}
}

// WriteSummary writes the intent_lifecycle summary of the legs. A terminal summary is never reopened.
func (r *Repository) WriteSummary(ctx context.Context, txHash [32]byte, legs []LegRecord) (Summary, error) {
	s, args := SummaryArgs(txHash, legs, time.Now().UTC())
	if _, err := r.DB.ExecContext(ctx, upsertSummary, args...); err != nil {
		return s, fmt.Errorf("kernel intent %x lifecycle: %w", txHash[:8], err)
	}
	return s, nil
}

// SaveCandidate records a recognized kernel intent before its legs are certified (migration 00034): Resume finds it
// after a restart even though discovery does not see its block again. Recording it twice changes nothing.
func (r *Repository) SaveCandidate(ctx context.Context, txHash [32]byte, principal string) error {
	_, err := r.DB.ExecContext(ctx, `INSERT INTO kernel_intent_candidates (tx_hash, principal) VALUES ($1, $2)
		ON CONFLICT (tx_hash) DO NOTHING`, txHash[:], principal)
	if err != nil {
		return fmt.Errorf("kernel intent %x candidate: %w", txHash[:8], err)
	}
	return nil
}

// CandidateCertified marks the intent's legs stored: from here Resume reloads its open legs, not the candidate.
func (r *Repository) CandidateCertified(ctx context.Context, txHash [32]byte) error {
	_, err := r.DB.ExecContext(ctx, `UPDATE kernel_intent_candidates SET certified_at = now()
		WHERE tx_hash = $1 AND certified_at IS NULL`, txHash[:])
	if err != nil {
		return fmt.Errorf("kernel intent %x candidate: %w", txHash[:8], err)
	}
	return nil
}

// WaitingCandidates are up to limit recognized intents whose legs were never stored, oldest first.
func (r *Repository) WaitingCandidates(ctx context.Context, limit int) ([]Candidate, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT tx_hash, principal FROM kernel_intent_candidates
		WHERE certified_at IS NULL ORDER BY discovered_at LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		var tx []byte
		var c Candidate
		if err := rows.Scan(&tx, &c.Principal); err != nil {
			return nil, err
		}
		if len(tx) != 32 {
			return nil, fmt.Errorf("kernel intent candidate: a %d-byte transaction hash", len(tx))
		}
		copy(c.TxHash[:], tx)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Candidate is a recognized kernel intent waiting for its legs to be stored.
type Candidate struct {
	TxHash    [32]byte
	Principal string
}

const selectOpen = `
SELECT tx_hash, leg_index, principal, chain_id::text, kernel, kind, leaf, epoch, not_before, not_after, after_tx, state
FROM kernel_intent_legs WHERE state IN ('certifying', 'settling') ORDER BY updated_at LIMIT $1`

// OpenLegs loads up to limit open legs (to resume after a restart).
func (r *Repository) OpenLegs(ctx context.Context, limit int) ([]LegRecord, error) {
	rows, err := r.DB.QueryContext(ctx, selectOpen, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LegRecord
	for rows.Next() {
		var (
			tx, kernel, leaf, epoch, after []byte
			chain                          sql.NullString
			kind                           sql.NullInt16
			nb, na                         sql.NullInt64
			l                              LegRecord
		)
		if err := rows.Scan(&tx, &l.Index, &l.Principal, &chain, &kernel, &kind, &leaf, &epoch, &nb, &na, &after, &l.State); err != nil {
			return nil, err
		}
		copy(l.TxHash[:], tx)
		if chain.Valid {
			l.Leg.ChainID, _ = new(big.Int).SetString(chain.String, 10)
		}
		copy(l.Leg.Kernel[:], kernel)
		l.Leg.Kind = uint8(kind.Int16)
		copy(l.Leaf[:], leaf)
		copy(l.Leg.Epoch[:], epoch)
		l.Leg.NotBefore, l.Leg.NotAfter = uint64(nb.Int64), uint64(na.Int64)
		copy(l.Leg.AfterTx[:], after)
		out = append(out, l)
	}
	return out, rows.Err()
}

// LegsOf loads every leg of one intent (for the summary).
func (r *Repository) LegsOf(ctx context.Context, txHash [32]byte) ([]LegRecord, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT leg_index, chain_id::text, state, COALESCE(reason, '') FROM kernel_intent_legs WHERE tx_hash = $1`, txHash[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LegRecord
	for rows.Next() {
		var l LegRecord
		var chain sql.NullString
		if err := rows.Scan(&l.Index, &chain, &l.State, &l.Reason); err != nil {
			return nil, err
		}
		l.TxHash = txHash
		if chain.Valid {
			l.Leg.ChainID, _ = new(big.Int).SetString(chain.String, 10)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// InFlight is relayer's latest "sent" attempt on the leg that has no later row (mined or reverted) for the same EVM
// transaction: the transaction it sent and has not seen mined.
func (r *Repository) InFlight(ctx context.Context, txHash [32]byte, legIndex int, relayer string) ([32]byte, bool, error) {
	rows, err := r.DB.QueryContext(ctx, selectInFlight, txHash[:], legIndex, relayer)
	if err != nil {
		return [32]byte{}, false, err
	}
	defer rows.Close()
	var h [32]byte
	if !rows.Next() {
		return h, false, rows.Err()
	}
	var b []byte
	if err := rows.Scan(&b); err != nil {
		return h, false, err
	}
	if len(b) != 32 {
		return h, false, errors.New("kernel_leg_attempts: evm_tx_hash is not 32 bytes")
	}
	copy(h[:], b)
	return h, true, rows.Err()
}

const selectInFlight = `
SELECT a.evm_tx_hash FROM kernel_leg_attempts a
WHERE a.tx_hash = $1 AND a.leg_index = $2 AND a.relayer = $3 AND a.outcome = 'sent'
  AND NOT EXISTS (SELECT 1 FROM kernel_leg_attempts b
                  WHERE b.tx_hash = a.tx_hash AND b.leg_index = a.leg_index AND b.evm_tx_hash = a.evm_tx_hash
                    AND b.outcome <> 'sent')
ORDER BY a.id DESC LIMIT 1`

// pqTextArray renders a text[] literal ({a,b}); chain ids are decimal digits, so no quoting is needed.
func pqTextArray(xs []string) string {
	s := "{"
	for i, x := range xs {
		if i > 0 {
			s += ","
		}
		s += x
	}
	return s + "}"
}
