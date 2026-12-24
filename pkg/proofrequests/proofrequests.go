// Package proofrequests ends the proof requests that this service takes in (POST /api/v1/proofs/request), without a validator (C07-A11).
//
// A request is completed when a proof artifact of its transaction exists, or when its transaction is a kernel payment and every leg of it is proven,
// which the outcome worker's database says. It fails at its deadline when neither place knows the transaction. A source that cannot be asked
// decides nothing: the request waits.
//
// The validators run a fulfiller of their own (independant_validator pkg/proofrequests), which knows no kernel payment and takes up a failed request
// again. Only one of the two may run, so this one is off until PROOF_REQUESTS=on.
package proofrequests

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// Leg is a leg of a kernel payment, and what is known of its proof. CoreSHA256 and FileSHA256 are set once it is proven.
type Leg struct {
	LegIndex   int    `json:"leg_index"`
	ChainID    string `json:"chain_id"`
	Phase      string `json:"phase"`            // the worker's word, or `waiting` for a leg that it has and cannot say anything of yet; empty: it does not have the leg
	Status     string `json:"status,omitempty"` // executed or not_executed, once its block is decided
	Reason     string `json:"reason,omitempty"`
	EVMTx      string `json:"evm_tx,omitempty"`
	CoreSHA256 string `json:"core_sha256,omitempty"`
	FileSHA256 string `json:"file_sha256,omitempty"`
}

// Proven says that the leg's evidence exists and that the separate verifier has verified it.
func (l Leg) Proven() bool {
	return slices.Contains([]string{"verified", "writing", "written"}, l.Phase) && l.CoreSHA256 != "" && l.FileSHA256 != ""
}

// Kernel reads the outcome worker's database, with a login that may read kernel_leg_outcomes and needs nothing else.
type Kernel struct{ DB *sql.DB }

var bareHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Legs are all legs of a kernel payment in their order, or none when the worker has none of the transaction. How many there are is read from the
// signed transaction, so one that the worker does not serve stands there as well.
func (k Kernel) Legs(ctx context.Context, tx string) ([]Leg, error) {
	hash := database.TransactionHashKey(tx)
	if !bareHash.MatchString(hash) {
		return nil, nil
	}
	rows, err := k.DB.QueryContext(ctx, `SELECT leg_index, chain_id::text, COALESCE(phase, 'waiting'), COALESCE(status, ''), COALESCE(reason, ''), COALESCE(evm_tx, ''), COALESCE(evidence_sha256, ''), COALESCE(file_sha256, ''), accumulate_record
		FROM kernel_leg_outcomes WHERE tx_hash = $1 ORDER BY leg_index`, "0x"+hash)
	if err != nil {
		return nil, fmt.Errorf("the outcome worker's database: %w", err)
	}
	defer rows.Close()
	var out []Leg
	for rows.Next() {
		var l Leg
		var raw []byte
		if err := rows.Scan(&l.LegIndex, &l.ChainID, &l.Phase, &l.Status, &l.Reason, &l.EVMTx, &l.CoreSHA256, &l.FileSHA256, &raw); err != nil {
			return nil, fmt.Errorf("the outcome worker's database: %w", err)
		}
		if out == nil {
			var r accumulate.Record
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, fmt.Errorf("the record of %s: %w", hash, err)
			}
			in, err := accumulate.Open(r.Transaction)
			if err != nil {
				return nil, fmt.Errorf("the record of %s: %w", hash, err)
			}
			for i, g := range in.Legs {
				out = append(out, Leg{LegIndex: i, ChainID: g.ChainID.String()})
			}
		}
		if l.LegIndex >= len(out) || out[l.LegIndex].ChainID != l.ChainID {
			return nil, fmt.Errorf("leg %d of %s is not one of the signed transaction", l.LegIndex, hash)
		}
		if !l.Proven() {
			l.CoreSHA256, l.FileSHA256 = "", ""
		}
		out[l.LegIndex] = l
	}
	return out, rows.Err()
}

// Requests is what is needed of database.RequestRepository, and Artifacts of database.ProofArtifactRepository.
type (
	Requests interface {
		GetOpenRequestsAfter(ctx context.Context, after *database.ProofRequest, limit int) ([]*database.ProofRequest, error)
		MarkCompleted(ctx context.Context, request, proof uuid.UUID) error
		MarkKernelCompleted(ctx context.Context, request uuid.UUID) error
		MarkEndedFailed(ctx context.Context, request uuid.UUID, why string) error
	}
	Artifacts interface {
		GetProofByTxHash(ctx context.Context, tx string) (*database.ProofArtifact, error)
		GetProofsByAccount(ctx context.Context, account string, limit, offset int) ([]database.ProofSummary, error)
	}
	// Payments is Kernel.
	Payments interface {
		Legs(ctx context.Context, tx string) ([]Leg, error)
	}
)

// Fulfiller ends requests.
type Fulfiller struct {
	Requests  Requests
	Artifacts Artifacts
	Payments  Payments
	OnDemand  time.Duration // how long an on-demand request may wait for a transaction that nobody knows
	OnCadence time.Duration // and an on-cadence one
	Now       func() time.Time
	Log       *log.Logger
}

const page = 100

// Run ends requests until ctx is done.
func (f *Fulfiller) Run(ctx context.Context, every time.Duration) {
	for ctx.Err() == nil {
		if err := f.Round(ctx); err != nil && ctx.Err() == nil {
			f.Log.Printf("proof requests: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// Round looks at every open request once. One that cannot be judged keeps no other waiting.
func (f *Fulfiller) Round(ctx context.Context) error {
	var after *database.ProofRequest
	var bad error
	failed := 0
	for ctx.Err() == nil {
		list, err := f.Requests.GetOpenRequestsAfter(ctx, after, page)
		if err != nil {
			return err
		}
		for _, r := range list {
			if err := f.end(ctx, r); err != nil && !errors.Is(err, database.ErrRequestNotFound) { // not found: someone else ended it
				if failed++; bad == nil {
					bad = fmt.Errorf("request %s: %w", r.RequestID, err)
				}
			}
		}
		if len(list) < page {
			break
		}
		after = list[len(list)-1]
	}
	if failed > 1 {
		return fmt.Errorf("%d requests could not be judged, the first: %w", failed, bad)
	}
	return bad
}

func (f *Fulfiller) end(ctx context.Context, r *database.ProofRequest) error {
	why := "no proof of the account was made"
	switch {
	case r.AccumTxHash.Valid && r.AccumTxHash.String != "":
		proof, err := f.Artifacts.GetProofByTxHash(ctx, r.AccumTxHash.String)
		if err != nil {
			return err
		}
		if proof != nil {
			return f.Requests.MarkCompleted(ctx, r.RequestID, proof.ProofID)
		}
		legs, err := f.Payments.Legs(ctx, r.AccumTxHash.String)
		if err != nil {
			return err
		}
		if len(legs) > 0 {
			var unseen []string
			open := false
			for _, l := range legs {
				if l.Phase == "" {
					unseen = append(unseen, fmt.Sprintf("leg %d on chain %s", l.LegIndex, l.ChainID))
				}
				open = open || !l.Proven() && l.Phase != ""
			}
			if len(unseen) == 0 && !open {
				return f.Requests.MarkKernelCompleted(ctx, r.RequestID)
			}
			// A leg that the worker has ends: it runs, or its window passes. So a request for it waits, however long that takes.
			if len(unseen) == 0 || open {
				return nil
			}
			why = "a kernel payment, and nothing is known here of the proof of its " + strings.Join(unseen, ", ")
			break
		}
		why = "no proof of the transaction was made, and it is no kernel payment that the outcome worker knows"
	case r.AccountURL.Valid && r.AccountURL.String != "":
		proofs, err := f.Artifacts.GetProofsByAccount(ctx, r.AccountURL.String, 1, 0)
		if err != nil {
			return err
		}
		if len(proofs) > 0 && !proofs[0].CreatedAt.Before(r.RequestedAt) {
			return f.Requests.MarkCompleted(ctx, r.RequestID, proofs[0].ProofID)
		}
	}
	wait := f.OnDemand
	if r.RequestType == database.RequestTypeOnCadence {
		wait = f.OnCadence
	}
	if f.Now().Sub(r.RequestedAt) <= wait {
		return nil
	}
	return f.Requests.MarkEndedFailed(ctx, r.RequestID, fmt.Sprintf("%s within %s of the request", why, wait))
}
