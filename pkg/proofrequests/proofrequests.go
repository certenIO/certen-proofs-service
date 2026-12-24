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
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// Leg is a leg of a kernel payment, and what is known of its proof.
type Leg = lifecycle.Leg

// Kernel reads the kernel payments of the outcome worker's database.
type Kernel struct{ *lifecycle.Reader }

// Legs are all legs of a kernel payment. The transaction may be given by its hash or by its id.
func (k Kernel) Legs(ctx context.Context, tx string) ([]Leg, error) {
	return k.Reader.Legs(ctx, database.TransactionHashKey(tx))
}

// Payment is the kernel payment, or nil when the worker has none of that hash or id.
func (k Kernel) Payment(ctx context.Context, tx string) (*lifecycle.Payment, error) {
	return k.Reader.Payment(ctx, database.TransactionHashKey(tx))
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

// Why a request for a transaction fails. The second is for those only who may see the payment: see AsUnknown.
const (
	unknown  = "no proof of the transaction was made, and it is no kernel payment that the outcome worker knows"
	unproven = "a kernel payment, and nothing is known here of the proof of its "
)

// Fails says when a request for a transaction that nobody knows fails, and with what words. It is what `end` does.
func (f *Fulfiller) Fails(class database.RequestType, asked time.Time) (at time.Time, why string) {
	wait := f.wait(class)
	return asked.Add(wait), within(unknown, wait)
}

// AsUnknown gives the words of a failure as if the transaction were unknown.
func AsUnknown(why string) string {
	if i := strings.LastIndex(why, " within "); i >= 0 && strings.HasPrefix(why, unproven) {
		return unknown + why[i:]
	}
	return why
}

func (f *Fulfiller) wait(class database.RequestType) time.Duration {
	if class == database.RequestTypeOnCadence {
		return f.OnCadence
	}
	return f.OnDemand
}

func within(why string, wait time.Duration) string {
	return fmt.Sprintf("%s within %s of the request", why, wait)
}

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
			why = unproven + strings.Join(unseen, ", ")
			break
		}
		why = unknown
	case r.AccountURL.Valid && r.AccountURL.String != "":
		proofs, err := f.Artifacts.GetProofsByAccount(ctx, r.AccountURL.String, 1, 0)
		if err != nil {
			return err
		}
		if len(proofs) > 0 && !proofs[0].CreatedAt.Before(r.RequestedAt) {
			return f.Requests.MarkCompleted(ctx, r.RequestID, proofs[0].ProofID)
		}
	}
	wait := f.wait(r.RequestType)
	if f.Now().Sub(r.RequestedAt) <= wait {
		return nil
	}
	return f.Requests.MarkEndedFailed(ctx, r.RequestID, within(why, wait))
}
