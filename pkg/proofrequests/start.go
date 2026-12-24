package proofrequests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	_ "github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// FromEnv reads the settings. PROOF_REQUESTS is `on` or empty (off); OUTCOME_DATABASE_URL is the outcome worker's database, with a login that
// reads. The kernel payments are given whenever that is set, the fulfiller only when it is on. Neither is an error of a service without them.
func FromEnv(ctx context.Context, env func(string) string, repos *database.Repositories, logger *log.Logger) (*Fulfiller, *Kernel, error) {
	on, address := env("PROOF_REQUESTS"), env("OUTCOME_DATABASE_URL")
	if on != "" && on != "on" {
		return nil, nil, fmt.Errorf("PROOF_REQUESTS is `on` or not set, and not %q", on)
	}
	if address == "" {
		if on != "" {
			return nil, nil, errors.New("PROOF_REQUESTS=on needs OUTCOME_DATABASE_URL: without it a request for a kernel payment would fail as unknown")
		}
		return nil, nil, nil
	}
	db, err := sql.Open("postgres", address)
	if err != nil {
		return nil, nil, errors.New("OUTCOME_DATABASE_URL cannot be read") // the error of the driver may hold the password
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxLifetime(time.Minute)
	payments := &Kernel{&lifecycle.Reader{DB: db}}
	if on == "" {
		return nil, payments, nil
	}
	f := &Fulfiller{Requests: repos.Requests, Artifacts: repos.ProofArtifacts, Payments: payments, Now: time.Now, Log: logger}
	for name, x := range map[string]struct {
		to    *time.Duration
		usual time.Duration
	}{"PROOF_REQUEST_ON_DEMAND_DEADLINE": {&f.OnDemand, 30 * time.Minute}, "PROOF_REQUEST_CADENCE_DEADLINE": {&f.OnCadence, 24 * time.Hour}} {
		*x.to = x.usual
		if v := env(name); v != "" {
			if *x.to, err = time.ParseDuration(v); err != nil || *x.to < time.Minute {
				db.Close()
				return nil, nil, fmt.Errorf("%s must be a duration of at least 1m, and not %q", name, v)
			}
		}
	}
	// A wrong table or login is told at the start and not by requests that wait for ever.
	if _, err := payments.Legs(ctx, fmt.Sprintf("%064d", 0)); err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("PROOF_REQUESTS=on: %w", err)
	}
	return f, payments, nil
}
