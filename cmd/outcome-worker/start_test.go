package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/verify"
	"github.com/certen/proofs-service/pkg/startcheck"
)

type newest []string

func (n newest) Newest(context.Context, int) ([]string, error) { return n, nil }

// Each wrong thing ends the start under its own name, and what gives no answer does not (VR C14-A11).
func TestTheStartRefusesWhatIsWrong(t *testing.T) {
	startPatience = startcheck.Patience{For: 2 * time.Second, One: time.Second, Pause: 50 * time.Millisecond}
	defer func() { startPatience = startcheck.Usual }()
	for name, x := range map[string]struct {
		edit func(*world)
		conf func(*Config)
		want []string // nothing: it starts
	}{
		"all is right":                {nil, nil, nil},
		"the third provider is wrong": {func(w *world) { w.chain = 11155111 }, nil, []string{"chains[84532].providers", "of z serves chain 11155111, not 84532"}},
		"the same id, other blocks":   {func(w *world) { w.fork = true }, nil, []string{"chains[84532].providers", "another chain with the id 84532"}},
		"the third provider is away":  {func(w *world) { w.away = true }, nil, nil},
		"another Accumulate network":  {func(w *world) { w.genesis = mainnet }, nil, []string{"accumulate: ", "the main network (b166048d9c3c)", "is for Kermit (5cd146ba4ba4)"}},
		"that network is wanted":      {func(w *world) { w.genesis = mainnet }, func(c *Config) { c.AccumulateGenesis = mainnet }, nil},
		"no genesis":                  {nil, func(c *Config) { c.AccumulateGenesis = "kermit" }, []string{"accumulateGenesis is not 64 hex digits"}},
		"CometBFT of another network": {func(w *world) { w.comet = "MainNet.BVN1" }, nil, []string{"accumulate: ", "MainNet.BVN1"}},
		"a list for other chains":     {func(w *world) { w.comet = "DevNet.BVN2" }, nil, []string{"releaseList: ", "follows a chain of the Accumulate node"}},
		"only the Directory":          {func(w *world) { w.comet = "DevNet.Directory" }, nil, nil},
		"a list from before a reset":  {func(w *world) { w.headerTime++ }, nil, []string{"releaseList: ", "before a reset"}},
		"a list for no chain of ours": {nil, func(c *Config) { c.Chains[0].ID = 5 }, []string{"releaseList: it has no contract on any chain"}},
		"no list":                     {nil, func(c *Config) { c.ReleaseList += "x" }, []string{"releaseList: "}},
		"another network's database":  {func(w *world) { w.known = false }, nil, []string{"OUTCOME_DATABASE_URL: ", "none of the 2 newest payments"}},
		"the gateway's other secret":  {func(w *world) { w.token, w.said = 401, `{"message":"Invalid service token: signature-mismatch"}` }, nil, []string{"OUTCOME_SERVICE_TOKEN_SECRET: "}},
		"a clock that is off":         {func(w *world) { w.token, w.said = 401, `{"message":"Invalid service token: stale"}` }, nil, nil},
		"a gateway that is down":      {func(w *world) { w.token = 503 }, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := world{genesis: kermit, network: "DevNet", comet: "DevNet.BVN1", headerTime: 1700000000, known: true, chain: 84532, token: 200}
			if x.edit != nil {
				x.edit(&w)
			}
			c := w.config(t)
			if x.conf != nil {
				x.conf(&c)
			}
			var log bytes.Buffer
			ran := false
			all, err := startChecks(c, newest{"0x" + strings.Repeat("ab", 32), paid}, "the-s3cret")
			if err == nil {
				err = begin(context.Background(), all, func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }, func(context.Context) error { ran = true; return nil })
			}
			if (err == nil) != (x.want == nil) || ran != (err == nil) {
				t.Fatalf("ran %v: %v\n%s", ran, err, log.String())
			}
			for _, w := range x.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%v does not say %q", err, w)
				}
			}
			if strings.Contains(fmt.Sprint(err)+log.String(), "s3cret") {
				t.Errorf("a secret is told: %v\n%s", err, log.String())
			}
		})
	}
}

// The running program ends when what gave no answer at the start turns out to be wrong.
func TestWhatIsWrongLaterEndsTheRun(t *testing.T) {
	was := startLater
	startPatience, startLater = startcheck.Patience{For: 50 * time.Millisecond, One: 50 * time.Millisecond, Pause: time.Millisecond}, 10*time.Millisecond
	defer func() { startPatience, startLater = startcheck.Usual, was }()
	from := time.Now().Add(200 * time.Millisecond)
	all := []startcheck.Check{{Setting: "accumulate", Ask: func(context.Context) error {
		if time.Now().Before(from) {
			return errors.New("away")
		}
		return startcheck.Wrong("another network")
	}}}
	ran := false
	err := begin(context.Background(), all, t.Logf, func(ctx context.Context) error { ran = true; <-ctx.Done(); return nil })
	if !ran || err == nil || !strings.Contains(err.Error(), "accumulate: another network") {
		t.Fatal(ran, err)
	}
	own := errors.New("its own end")
	if err := begin(context.Background(), nil, t.Logf, func(context.Context) error { return own }); !errors.Is(err, own) {
		t.Fatal(err)
	}
}

// A verifier's container with another release list than the worker's is told at the start.
func TestTheVerifiersContainerIsTheWorkers(t *testing.T) {
	dir, err := os.MkdirTemp("", "v")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	list, socket := filepath.Join(dir, "l"), filepath.Join(dir, "s")
	if err := os.WriteFile(list, []byte("list"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := verify.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	p := verify.Program{File: list, Hash: "0x01", Releases: list, Timeout: time.Second}
	go func() { _ = verify.Serve(ctx, l, p, func(string, ...any) {}) }()
	for releases, wrong := range map[string]bool{evidence.Hash([]byte("list")): false, evidence.Hash([]byte("other")): true} {
		if err := (verify.Remote{Socket: socket, Hash: "0x01", Releases: releases, Timeout: time.Second}).Same(ctx); startcheck.IsWrong(err) != wrong || !wrong && err != nil {
			t.Errorf("%v: %v", wrong, err)
		}
	}
}
