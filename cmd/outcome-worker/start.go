package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/verify"
	"github.com/certen/proofs-service/pkg/startcheck"
)

// payments are the newest payments of a database.
type payments interface {
	Newest(ctx context.Context, n int) ([]string, error)
}

// startChecks are the questions whether what the config names belongs together (VR C14-A11): the chain behind each provider, the Accumulate network behind each node, the
// release list, the database, and the secret of the gateway. The writer's key is held against its key page by accwrite.New, and the tables by store.OpenPostgres.
func startChecks(c Config, db payments, secret string) ([]startcheck.Check, error) {
	want, err := accumulate.WantedGenesis("accumulateGenesis", c.AccumulateGenesis)
	if err != nil {
		return nil, fmt.Errorf("the config: %w", err)
	}
	raw, err := os.ReadFile(c.ReleaseList)
	if err != nil {
		return nil, fmt.Errorf("refusing to start: releaseList: %w", err)
	}
	read := release.Parse
	if c.DraftEffects != "" {
		read = release.ParseDraft
	}
	list, err := read(raw)
	if err != nil {
		return nil, fmt.Errorf("refusing to start: releaseList: %w", err)
	}
	all := accumulate.NetworkChecks("accumulate", c.Accumulate, want)
	for _, n := range c.Accumulate {
		all = append(all, startcheck.Check{Setting: "accumulate", Ask: n.CometOnNetwork},
			startcheck.Check{Setting: "releaseList", Ask: func(ctx context.Context) error { return listOf(ctx, list, n) }})
	}
	some := len(c.Chains) == 0
	for _, x := range c.Chains {
		for _, r := range list {
			some = some || len(r.On(x.ID)) > 0
		}
		for _, p := range x.Providers {
			all = append(all, startcheck.Check{Setting: fmt.Sprintf("chains[%d].providers", x.ID), Ask: func(ctx context.Context) error { return chain.Identify(ctx, x.ID, x.Pin, p) }})
		}
	}
	if !some {
		return nil, errors.New("refusing to start: releaseList: it has no contract on any chain of the config")
	}
	all = append(all, startcheck.Check{Setting: "OUTCOME_DATABASE_URL", Ask: func(ctx context.Context) error {
		newest, err := db.Newest(ctx, 3)
		if err != nil {
			return err
		}
		return accumulate.KnowsAny(ctx, c.Accumulate, want, "payments", accumulate.Transactions(newest))
	}})
	if c.Gateway != "" {
		all = append(all, startcheck.Check{Setting: "OUTCOME_SERVICE_TOKEN_SECRET", Ask: func(ctx context.Context) error { return status.Known(ctx, c.Gateway, secret) }})
	}
	if c.VerifierSocket != "" {
		v, err := program(c, func(string, ...any) {})
		if err != nil {
			return nil, err
		}
		if r, ok := v.(verify.Remote); ok {
			all = append(all, startcheck.Check{Setting: "verifierSocket", Ask: r.Same})
		}
	}
	return all, nil
}

// listOf holds the release list against the chains of one Accumulate node: its light clients follow at least one of them, and from a header which that chain has. A list for
// another network, or for the network before its reset, starts from headers that are not there. A node that has the header no more says nothing about it.
func listOf(ctx context.Context, list release.List, n accumulate.Node) error {
	parts, err := n.Partitions(ctx)
	if err != nil || len(parts) == 0 {
		return err
	}
	bvns, ours := 0, false
	for name, at := range parts {
		if strings.HasSuffix(name, ".Directory") {
			continue // no light client follows it
		}
		bvns++
		sum := sha256.Sum256([]byte(name))
		hash, seen := "0x"+hex.EncodeToString(sum[:]), map[string]bool{}
		for _, r := range list {
			for _, d := range r.Deployments {
				if !strings.EqualFold(d.ChainIDHash, hash) {
					continue
				}
				ours = true
				if seen[d.Checkpoint.Height] {
					continue
				}
				seen[d.Checkpoint.Height] = true
				height, err := strconv.ParseUint(d.Checkpoint.Height, 10, 64)
				if err != nil {
					return startcheck.Wrong("release %s: the first header of a light client has no height", r.ID)
				}
				if t, err := at(ctx, height); err == nil && strconv.FormatInt(t.Unix(), 10) != d.Checkpoint.TimeSeconds {
					return startcheck.Wrong("release %s begins at a header %d of %s that the chain of %s does not have: the list is of another network, or from before a reset", r.ID, height, name, n.Operator)
				}
			}
		}
	}
	if bvns > 0 && !ours {
		return startcheck.Wrong("no light client of it follows a chain of the Accumulate node of %s: the list is of another network", n.Operator)
	}
	return nil
}

// noStore stands for a database that could not be opened: the table of `check` says why.
type noStore struct{ err error }

func (n noStore) Newest(context.Context, int) ([]string, error) {
	var away net.Error
	if errors.As(n.err, &away) || errors.Is(n.err, context.DeadlineExceeded) {
		return nil, n.err
	}
	return nil, startcheck.Wrong("%v", n.err)
}

// check asks all that a start asks, once, and prints the answers. It takes no lock, changes nothing and starts nothing, so it may run beside the worker.
func check(ctx context.Context, c Config, out io.Writer) error {
	var db payments
	opening, stop := context.WithTimeout(ctx, startPatience.One)
	p, err := store.OpenPostgres(opening, os.Getenv("OUTCOME_DATABASE_URL"))
	stop()
	if err != nil {
		db = noStore{err}
	} else {
		defer p.Close()
		db = p
	}
	all, err := startChecks(c, db, os.Getenv("OUTCOME_SERVICE_TOKEN_SECRET"))
	if err != nil {
		return err
	}
	if code := startcheck.Table(ctx, all, startPatience, out); code != startcheck.AllRight {
		return startcheck.Exit(code)
	}
	return nil
}

// startPatience is a variable for the tests.
var startPatience = startcheck.Usual

// begin runs do when nothing that the config names is wrong. What gave no answer is asked again beside do, which ends when it turns out to be wrong.
func begin(ctx context.Context, all []startcheck.Check, say func(string, ...any), do func(context.Context) error) error {
	silent, err := startcheck.Ask(ctx, all, startPatience, say)
	if err != nil {
		return err
	}
	ctx, end := context.WithCancel(ctx)
	defer end()
	asked := make(chan error, 1)
	go func() {
		err := startcheck.Later(ctx, silent, startPatience, startLater, say)
		if err != nil {
			end()
		}
		asked <- err
	}()
	err = do(ctx)
	end()
	if wrong := <-asked; wrong != nil {
		return wrong
	}
	return err
}

// startLater is the time between two looks at what gave no answer at the start.
var startLater = time.Minute
