package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/pgopen"
	"github.com/certen/proofs-service/pkg/proofrequests"
	"github.com/certen/proofs-service/pkg/startcheck"
)

// startChecks are the questions whether what the settings name belongs together (VR C14-A11). ACCUM_GENESIS names the Accumulate network of this service; empty: Kermit. Its
// nodes are those of IDENTITY_ACCUMULATE_NODES, and without them nobody can say whose records a database has. DATABASE_FROM_BEFORE_RESET is for the databases that are kept
// after a reset of the network: it is ACCUM_GENESIS once more, so that it holds for that one network only.
func startChecks(env func(string) string, shared *sql.DB, payments *proofrequests.Kernel, identities *identity.Service) ([]startcheck.Check, error) {
	want, err := accumulate.WantedGenesis("ACCUM_GENESIS", env("ACCUM_GENESIS"))
	if err != nil {
		return nil, err
	}
	kept := strings.ToLower(strings.TrimSpace(env("DATABASE_FROM_BEFORE_RESET")))
	if kept != "" && kept != want {
		return nil, errors.New("DATABASE_FROM_BEFORE_RESET is not the network of ACCUM_GENESIS")
	}
	var all []startcheck.Check
	var nodes []accumulate.Node
	if identities != nil {
		nodes = identities.Nodes
		all = accumulate.NetworkChecks("IDENTITY_ACCUMULATE_NODES", nodes, want)
	}
	add := func(setting, what string, records func(context.Context) ([]string, error)) {
		all = append(all, startcheck.Check{Setting: setting, Ask: func(ctx context.Context) error {
			names, err := records(ctx)
			if pgopen.Refused(err) {
				return startcheck.Wrong("%v", err)
			}
			if err != nil || len(nodes) == 0 || kept != "" {
				return err
			}
			if err := accumulate.KnowsAny(ctx, nodes, want, what, names); err != nil {
				return fmt.Errorf("%w (a database that is kept after a reset is named in DATABASE_FROM_BEFORE_RESET)", err)
			}
			return nil
		}})
	}
	if shared != nil {
		add("DATABASE_URL", "payments and proofs", func(ctx context.Context) ([]string, error) {
			newest, err := pgopen.Texts(ctx, shared, `(SELECT accum_tx_hash FROM intent_lifecycle WHERE accum_tx_hash IS NOT NULL AND created_at < now() - interval '10 minutes' ORDER BY created_at DESC LIMIT 6)
				UNION (SELECT accum_tx_hash FROM proof_artifacts WHERE accum_tx_hash IS NOT NULL AND created_at < now() - interval '10 minutes' ORDER BY created_at DESC LIMIT 6)`)
			if len(newest) < 3 { // too few to say anything: the network can have refused one, or not have it in a block yet
				return nil, err
			}
			for i := range newest {
				newest[i] = database.TransactionHashKey(newest[i])
			}
			return accumulate.Transactions(newest), err
		})
	}
	if payments != nil {
		add("OUTCOME_DATABASE_URL", "payments", func(ctx context.Context) ([]string, error) {
			if _, err := payments.Legs(ctx, fmt.Sprintf("%064d", 0)); err != nil { // every table and column that the pages need
				return nil, err
			}
			newest, err := pgopen.Texts(ctx, payments.DB, `SELECT tx_hash FROM kernel_leg_outcomes GROUP BY tx_hash ORDER BY max(created_at) DESC LIMIT 3`)
			return accumulate.Transactions(newest), err
		})
	}
	if identities != nil {
		add("IDENTITY_DATABASE_URL", "key pages", func(ctx context.Context) ([]string, error) { return identities.Newest(ctx, 3) })
	}
	return all, nil
}
