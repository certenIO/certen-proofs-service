// Command outcome-worker says of kernel legs, with evidence, whether they ran or can never run. With "writer" in the config it also writes the permanent
// entry of each leg to Accumulate; without, nothing.
//
//	outcome-worker leg --config FILE --chain ID --kernel ADDR --kind N --tx HASH [--out DIR]   one leg, without a database
//	outcome-worker add --config FILE --chain ID --kernel ADDR --kind N --tx HASH               put a leg into the database
//	outcome-worker run --config FILE                                                           all legs of the database, until stopped
//	outcome-worker check --config FILE                                                         asks once all that `run` asks at its start, prints the answers and starts nothing:
//	                                                                                              exit code 0 all right, 1 something is wrong, 2 something gave no answer
//	outcome-worker rule --config FILE --chain ID --kernel ADDR --kind N --tx HASH --entry HASH --ruling same_outcome|entry_wrong --operator NAME --reason TEXT [--evidence FILE]
//	                                                                                              what an operator says of an entry on the account that is not the worker's
//	outcome-worker rule --config FILE --chain ID --kernel ADDR --kind N --tx HASH --ruling evidence_holds --holds HASH [--against HASH] --operator NAME --reason TEXT
//	                                                                                              which one of two judgements of a leg holds that contradict each other, by the hash of its evidence;
//	                                                                                              or that the first one holds, which the gateway has refused
//	outcome-worker verifier --socket FILE --file FILE --release-list FILE [--node FILE]         the separate verifier, in a container without a network
//	outcome-worker close --config FILE --subject TEXT --operator NAME --reason TEXT                end the alarm of one subject, as the report names it
//
// add, run, check and rule take the database from OUTCOME_DATABASE_URL.
package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/accwrite"
	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/effects"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/feed"
	final "github.com/certen/proofs-service/pkg/outcome/finality"
	"github.com/certen/proofs-service/pkg/outcome/numbers"
	"github.com/certen/proofs-service/pkg/outcome/rebuild"
	"github.com/certen/proofs-service/pkg/outcome/reconcile"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/serve"
	listed "github.com/certen/proofs-service/pkg/outcome/served"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/verify"
	"github.com/certen/proofs-service/pkg/outcome/worker"
	"github.com/certen/proofs-service/pkg/startcheck"
	"github.com/certen/proofs-service/pkg/strictjson"
)

// Config is the file. The URLs may hold keys, so they are never printed.
type Config struct {
	ReleaseList string `json:"releaseList"` // a file of the form certen-release-list/1, or with draftEffects also /2
	// DraftEffects is "certen-effects/1" to judge what the signers of a batch declared, by that format, which is a DRAFT. Then the release list may be a
	// certen-release-list/2 that names effect asserters. Entries are for ever, so it belongs on test networks only until the format is frozen, and the
	// separate verifier must know both formats, or it lets no leg through. Missing: off, and a list that names an asserter is refused.
	DraftEffects string            `json:"draftEffects"`
	Accumulate   []accumulate.Node `json:"accumulate"`
	// AccumulateGenesis is the network that all of it is for: the first entry of the chain `bpt` of acc://dn.acme/ledger, 64 hex digits. Missing: Kermit. A node of
	// another network ends the start (startChecks).
	AccumulateGenesis string `json:"accumulateGenesis"`
	// AccumulateOperators is how many operators' nodes must give the same transaction and time before a leg goes into the database. Missing: 2.
	// 1 is for a network whose nodes all belong to one party, where a second address of the same party shows nothing more.
	AccumulateOperators *int `json:"accumulateOperators"`
	// ApproversFrom are the addresses of savers (approvers_live.py serve), such as "http://approvers:8093". They hold the states of the accounts that approvals rest on, which an
	// Accumulate node without state history shows for about a second only. They are asked before the nodes, and nothing that they say is believed. Missing: only the nodes are asked, and
	// where these keep no past state the evidence does not name who approved.
	ApproversFrom []string `json:"approversFrom"`
	Chains        []struct {
		ID uint64 `json:"chainId"`
		// From is a block not after the first kernel, anchor and light client of the releases.
		From uint64 `json:"from"`
		// Pin is a final block that the operator of this service knows to be on the chain. Where the code pins the genesis, that counts.
		Pin       *chain.Pin       `json:"pin"`
		Providers []chain.Provider `json:"providers"`
		// RequestsPerSecond is how many requests a second go to each of the providers for this chain, from 0.1 to 1000. Free nodes count them for all that runs at this
		// address, so what is taken here the relayer does not have. A slow rate makes outcomes late and loses none. Missing: 2, and 10 on Adiri. The proofs of finality
		// have a rate of their own. For Arbitrum (421614, 42161) set 5: its nodes keep a state for about 34 seconds, and at 2 a payment that names slots of 16 accounts
		// takes the share of the early proofs for 40, so that others beside it lose theirs.
		RequestsPerSecond *float64 `json:"requestsPerSecond"`
		// Salts are of kernels that were made in a way that no node shows. A wrong one does nothing: the kernel's address proves it.
		Salts map[common.Address]common.Hash `json:"salts"`
		// FinalityHours after its block a verified leg must have evidence of finality level 3, or a person is called. Missing: the measured bound of the
		// chain (package finality, Bounds). 0: nobody watches that.
		FinalityHours *uint32 `json:"finalityHours"`
	} `json:"chains"`
	// ServedElsewhere are the chains whose legs another writer serves: {"chainId": 6436001, "by": "midnight-attestor-writer"}. A leg on one of them is
	// named in the report and otherwise left alone. A chain that stands neither here nor in chains is refused, with an alarm.
	ServedElsewhere []feed.Other `json:"servedElsewhere"`
	// ServedList is the list of who is served, as it is written on Accumulate (certen-served-list/1, package served): {"account", "file"}. The nodes and the number of
	// operators are those above. A payment that ran through a verifier which no version in force while it was under way has is held, with an alarm, until a person names it in "accepted"
	// ({"chainId", "txHash", "why"}). Missing: every
	// verifier of the releases counts.
	ServedList *listed.Config `json:"servedList"`
	// Payments are the lists that say which payments there are. Without one, legs come in by "add" only.
	Payments []feed.List `json:"payments"`
	// Verifier is the file of the separate verifier's program. Its hash is a part of the version: what one verifier has refused waits for another one.
	Verifier string `json:"verifier"`
	// VerifierNode is the program that runs it, such as /usr/bin/node. "": the file runs by itself.
	VerifierNode string `json:"verifierNode"`
	// VerifierSocket is the unix socket behind which `outcome-worker verifier` runs it in a container without a network. "": it runs beside this worker.
	VerifierSocket string `json:"verifierSocket"`
	// Writer is who writes the entries, where, and for which chains. Missing: nobody, and the worker ends at the evidence.
	Writer *accwrite.Config `json:"writer"`
	// Finality adds the proofs that the blocks of finished legs are final. Missing: nobody makes them, and each leg stays at finality level 1.
	Finality *final.Config `json:"finality"`
	// Gateway hears how far each leg is, when it is set (https://host), and may be asked for a list of payments. Its credential is in OUTCOME_SERVICE_TOKEN_SECRET.
	Gateway string `json:"gateway"`
	// Report is the file that says, twice a minute, what a person must look at: for the watch that calls one.
	Report string `json:"report"`
	// Evidence is the address, such as ":8092", on which the verified evidence is given to the gateway (package serve), and the numbers for Prometheus at /metrics (package numbers). It belongs on an inner network. Missing: closed.
	Evidence string `json:"evidenceListen"`
}

// every is the time between two looks.
const every = 30 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := command(ctx, os.Args[1:], os.Stdout, every); err != nil {
		var code startcheck.Exit
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, "outcome-worker:", err)
		os.Exit(1)
	}
}

func command(ctx context.Context, args []string, out io.Writer, every time.Duration) error {
	if len(args) > 0 && args[0] == "verifier" {
		return serveVerifier(ctx, args[1:], out)
	}
	if len(args) == 0 || args[0] != "leg" && args[0] != "add" && args[0] != "run" && args[0] != "check" && args[0] != "rule" && args[0] != "close" && args[0] != "rebuild" {
		return errors.New("say leg, add, run, check, rule, close, rebuild or verifier")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := f.String("config", "", "the config file")
	var k store.Key
	var kind uint
	var dir string
	if args[0] != "run" && args[0] != "check" && args[0] != "close" && args[0] != "rebuild" {
		f.Uint64Var(&k.ChainID, "chain", 0, "the chain's id")
		f.StringVar(&k.Kernel, "kernel", "", "the kernel's address")
		f.UintVar(&kind, "kind", 1, "1 EXECUTE, 2 CONTROL")
		f.StringVar(&k.TxHash, "tx", "", "the hash of the Accumulate transaction")
	}
	if args[0] == "leg" {
		f.StringVar(&dir, "out", "", "the folder for the files (default: outcome-<tx>)")
	}
	var r store.Ruling
	var file, holds, rival string
	if args[0] == "rule" {
		f.StringVar(&r.EntryTx, "entry", "", "the hash of the transaction that holds the entry")
		f.StringVar(&r.Ruling, "ruling", "", "same_outcome or entry_wrong, of an entry; or "+evidenceHolds)
		f.StringVar(&r.Operator, "operator", "", "who says so")
		f.StringVar(&r.Reason, "reason", "", "why")
		f.StringVar(&file, "evidence", "", "the entry's evidence, a file of the form zkev-file/1")
		f.StringVar(&holds, "holds", "", "with "+evidenceHolds+": the hash of the evidence that holds, as the alarm says it")
		f.StringVar(&rival, "against", "", "with "+evidenceHolds+": the hash of the evidence against which it holds, when more than one contradicts it")
	}
	var genesis bool
	if args[0] == "rebuild" {
		f.BoolVar(&genesis, "from-genesis", false, "make the rows of all finished legs anew from what is kept beside them; it must be said")
	}
	var about string
	if args[0] == "close" {
		f.StringVar(&about, "subject", "", "what the alarm is about, as the report says it")
		f.StringVar(&r.Operator, "operator", "", "who ends it")
		f.StringVar(&r.Reason, "reason", "", "why")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() > 0 || kind > 2 {
		return errors.New("arguments that are not understood")
	}
	k.Kind, k.Kernel, k.TxHash = uint8(kind), strings.ToLower(k.Kernel), "0x"+strings.TrimPrefix(strings.ToLower(k.TxHash), "0x")

	var c Config
	raw, err := os.ReadFile(*config)
	if err != nil {
		return err
	}
	if err := strictjson.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("the config: %w", err)
	}
	need := operators(c)
	if need < 1 {
		return errors.New("the config: accumulateOperators is the number of operators that must agree, so at least 1")
	}
	if need == 1 {
		fmt.Fprintln(out, "NOTE: the config takes the word of one Accumulate operator for a leg's transaction and time.")
	}
	if err := accumulate.Check(c.Accumulate); err != nil {
		return fmt.Errorf("the config: %w", err)
	}
	if c.ServedList != nil {
		if err := c.ServedList.Check(); err != nil {
			return fmt.Errorf("the config: %w", err)
		}
	}
	if err := authority.CheckSavers(c.ApproversFrom); err != nil {
		return fmt.Errorf("the config: %w", err)
	}
	if err := feed.Check(c.Payments, c.Gateway != ""); err != nil {
		return fmt.Errorf("the config: %w", err)
	}
	var own []uint64
	for _, x := range c.Chains {
		own = append(own, x.ID)
	}
	if err := feed.CheckOthers(c.ServedElsewhere, own); err != nil {
		return fmt.Errorf("the config: %w", err)
	}
	if by := elsewhere(c)[k.ChainID]; by != "" {
		return fmt.Errorf("the legs of chain %d are served by %s, not by this worker", k.ChainID, by)
	}
	if c.VerifierSocket != "" && c.Verifier == "" {
		return errors.New("the config: with verifierSocket, verifier names the same program as in the verifier's container, for its hash")
	}
	if c.Writer != nil && c.Verifier == "" {
		return errors.New("the config: a writer needs the separate verifier, for nothing is written without its word")
	}
	if c.Finality != nil && c.Verifier == "" {
		return errors.New("the config: finality needs the separate verifier, for no file is kept without its word")
	}
	if args[0] == "rule" && (r.Ruling == evidenceHolds || holds != "" || rival != "") {
		holds = "0x" + strings.TrimPrefix(strings.ToLower(holds), "0x")
		if rival != "" {
			rival = "0x" + strings.TrimPrefix(strings.ToLower(rival), "0x")
		}
		if r.Ruling != evidenceHolds || r.EntryTx != "" || file != "" || holds == "0x" || c.Verifier == "" {
			return errors.New("the ruling " + evidenceHolds + " wants --holds and no entry, and the separate verifier in the config")
		}
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		say := func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
		v, err := program(c, say)
		if err != nil {
			return err
		}
		return decide(ctx, c, p, v, k, holds, rival, r.Operator, r.Reason, say)
	}
	if args[0] == "rule" {
		if r.Key, r.EntryTx = k, "0x"+strings.TrimPrefix(strings.ToLower(r.EntryTx), "0x"); c.Writer == nil {
			return errors.New("the config has no writer")
		}
		var evidence []byte
		if file != "" {
			if evidence, err = os.ReadFile(file); err != nil {
				return err
			}
		}
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		say := func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
		return rule(ctx, c, p, r, evidence, say)
	}
	if args[0] == "close" {
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		return end(ctx, c, p, about, r.Operator, r.Reason, func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) })
	}
	if args[0] == "rebuild" {
		if !genesis || c.Verifier == "" {
			return errors.New("rebuild wants --from-genesis, and the separate verifier in the config, which reads the outcomes out of the evidence")
		}
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		if err := p.Alone(ctx); err != nil {
			return err
		}
		return rows(ctx, c, p, func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) })
	}
	if args[0] == "check" {
		return check(ctx, c, out)
	}
	if args[0] == "run" {
		if build() == "" {
			return errors.New("this program does not know the commit it was made from, so no refusal would ever wait for another version: build it in the repository, or with -ldflags '-X main.commit=...'")
		}
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		if err := p.Alone(ctx); err != nil {
			return err
		}
		checks, err := startChecks(c, p, os.Getenv("OUTCOME_SERVICE_TOKEN_SECRET"))
		if err != nil {
			return err
		}
		return begin(ctx, checks, log.New(out, "", log.LstdFlags|log.LUTC).Printf, func(ctx context.Context) error { return run(ctx, c, p, out, every) })
	}

	l, err := find(ctx, c, k)
	if err != nil {
		return err
	}
	if args[0] == "add" {
		if l.Operators < need {
			return fmt.Errorf("the Accumulate nodes of %d operators gave the transaction, and the config wants %d", l.Operators, need)
		}
		p, err := store.OpenPostgres(ctx, os.Getenv("OUTCOME_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer p.Close()
		return p.AddLeg(ctx, l)
	}
	if l.Operators < need {
		fmt.Fprintf(out, "NOTE: the Accumulate nodes of %d operators gave the transaction and its time. The config wants %d, and an entry would need them.\n", l.Operators, need)
	}
	fmt.Fprintln(out, "NOTE: the release list is read from a file, not from Accumulate. An entry would need the account.")
	if dir == "" {
		dir = "outcome-" + k.TxHash[2:10]
	}
	w, err := open(ctx, c, store.NewMemory(), k.ChainID, func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) })
	if err != nil {
		return err
	}
	return one(ctx, w, l, dir, out, every)
}

// operators is how many must give the same transaction.
func operators(c Config) int {
	if c.AccumulateOperators != nil {
		return *c.AccumulateOperators
	}
	return 2
}

// elsewhere gives the name of the writer that serves a chain in place of this worker.
func elsewhere(c Config) map[uint64]string {
	out := map[uint64]string{}
	for _, x := range c.ServedElsewhere {
		out[x.ChainID] = x.By
	}
	return out
}

// served is the store, but for the approvers, of whom the worker may have a newer answer, and for what storage slots held.
type served struct {
	serve.Source
	w *worker.Worker
	n *numbers.Numbers // nil: none
}

func (s served) Metrics() http.Handler {
	if s.n == nil {
		return nil
	}
	return s.n.Handler()
}

func (s served) Approvers(ctx context.Context, file string) (store.Approvers, error) {
	return s.w.Approvers(ctx, file)
}

// Slots asks the chains, and only the worker knows them.
func (s served) Slots(ctx context.Context, core string, k store.Key, want map[common.Address][]common.Hash) (store.Block, map[common.Address]map[common.Hash]common.Hash, error) {
	return s.w.Slots(ctx, core, k, want)
}

// give serves the evidence in s on an address, until the returned function is called.
func give(address string, s store.Store, w *worker.Worker, n *numbers.Numbers, say func(string, ...any)) (stop func(), err error) {
	source, ok := s.(serve.Source)
	if !ok {
		return nil, errors.New("this store cannot give evidence")
	}
	return serve.Start(address, served{source, w, n}, say)
}

// run looks at the legs of the store and tells the gateway, until ctx ends.
func run(ctx context.Context, c Config, s store.Store, out io.Writer, every time.Duration) error {
	say := log.New(out, "", log.LstdFlags|log.LUTC).Printf
	w, err := open(ctx, c, s, 0, say)
	if err != nil {
		return err
	}
	say("this is outcome-worker %s", w.Build)
	w.Operators, w.Ends = operators(c), map[uint64]string{}
	for _, x := range c.Chains {
		if c.Verifier != "" {
			w.Ends[x.ID] = store.Verified
		}
		if c.Writer != nil && slices.Contains(c.Writer.Chains, x.ID) {
			w.Ends[x.ID] = store.Written
		}
		if w.Chains[x.ID].FinalityWithin == 0 {
			say("chain %d: nobody watches when its legs get evidence of finality level 3 (finalityHours)", x.ID)
		}
	}
	if c.ServedList != nil {
		w.Served = listed.New(*c.ServedList, c.Accumulate, operators(c), say)
		w.ReadServed(ctx) // before the first leg is judged
		reading, stop := context.WithCancel(ctx)
		read := make(chan struct{})
		go func() {
			defer close(read)
			for {
				select {
				case <-reading.Done():
					return
				case <-time.After(10 * every): // five minutes
					w.ReadServed(reading)
				}
			}
		}()
		defer func() { stop(); <-read }() // before the store is closed
	}
	w.Level3 = final.Level3(s)
	source, ok := s.(numbers.Source)
	if !ok {
		return errors.New("this store cannot be counted")
	}
	counted := &numbers.Numbers{Source: source, Ends: w.Ends, Writes: c.Writer != nil, Beats: w.Beats, Log: say}
	for _, x := range c.Chains {
		counted.Chains = append(counted.Chains, x.ID)
	}
	if len(c.Payments) == 0 {
		say("no list of payments in the config: legs come in by `outcome-worker add` only")
	} else {
		f := &feed.Feed{Lists: c.Payments, Need: operators(c), Serves: map[uint64]bool{}, Elsewhere: elsewhere(c), Store: s, Log: say, Now: time.Now,
			Read: func(ctx context.Context, hash [32]byte) (accumulate.Record, int, error) {
				return accumulate.Read(ctx, c.Accumulate, hash)
			}}
		if slices.ContainsFunc(c.Payments, func(l feed.List) bool { return l.Gateway }) {
			if f.Gateway, err = status.Payments(c.Gateway, os.Getenv("OUTCOME_SERVICE_TOKEN_SECRET")); err != nil {
				return err
			}
		}
		for id := range w.Chains {
			f.Serves[id] = true
		}
		if f.Before, err = before(c.Report); err != nil {
			say("the report of the last run cannot be read, so a leg that another writer serves is named again only when a list names its payment: %v", err)
		}
		w.Others = f.Others
		feeding, stop := context.WithCancel(ctx)
		fed := make(chan struct{})
		go func() { f.Run(feeding, every); close(fed) }()
		defer func() { stop(); <-fed }() // before the store is closed
	}
	var v worker.Verifier
	if c.Verifier == "" {
		say("no verifier in the config: evidence stays unverified, so no leg becomes `verified`")
	} else {
		if v, err = program(c, say); err != nil {
			return err
		}
		gating, stop := context.WithCancel(ctx)
		gated := make(chan struct{})
		go func() { defer close(gated); w.Gates(gating, v, every) }()
		defer func() { stop(); <-gated }() // before the store is closed
	}
	{
		looking, stop := context.WithCancel(ctx)
		looked := make(chan struct{})
		r := reconciler(c, w, v, s, say, every)
		go func() { defer close(looked); r.Run(looking) }()
		defer func() { stop(); <-looked }() // before the store is closed
	}
	if c.Finality == nil {
		say("no finality in the config: every leg stays at finality level 1")
	} else {
		stop, err := finish(ctx, c, w, v, s, counted, say, every)
		if err != nil {
			return err
		}
		defer stop() // before the store is closed
	}
	if c.Writer != nil {
		for _, id := range c.Writer.Chains {
			if w.Chains[id] == nil {
				return fmt.Errorf("the config opens chain %d for the writer, and has no such chain", id)
			}
		}
		x, err := accwrite.New(ctx, accwrite.Writer{Config: *c.Writer, Nodes: c.Accumulate, Store: s, Log: say, Name: w.Build, Beat: func() { w.Beat("writer") },
			Gate: func(ctx context.Context, l store.Leg) (*worker.Verified, error) { return w.Gate(ctx, v, l) },
			Recheck: func(ctx context.Context, l store.Leg, s store.State) (*worker.Verified, error) {
				return w.Recheck(ctx, v, l, s)
			}})
		if err != nil {
			return err
		}
		w.OneOperatorNetwork = c.Writer.OneOperatorNetwork
		w.Beat("writer")
		writing, stop := context.WithCancel(ctx)
		wrote := make(chan struct{})
		go func() { defer close(wrote); x.Run(writing, every) }()
		defer func() { stop(); <-wrote }() // before the store is closed
	}
	if c.Report != "" {
		reporting, stop := context.WithCancel(ctx)
		reported := make(chan struct{})
		go func() { defer close(reported); report(reporting, w, c.Report, every) }()
		defer func() { stop(); <-reported }() // before the store is closed
	}
	if c.Evidence != "" { // who gives no evidence is asked for no slots, and probes nothing
		counted.Probe, counted.ProbeNewest = w.Probed, w.ProbedNewest
		probing, end := context.WithCancel(ctx)
		probed := make(chan struct{})
		go func() { defer close(probed); w.ProbeStates(probing, worker.ProbeEvery) }()
		defer func() { end(); <-probed }()
		early := make(chan struct{})
		go func() { defer close(early); w.EarlySlots(probing) }()
		defer func() { end(); <-early }() // before the store is closed
		stop, err := give(c.Evidence, s, w, counted, say)
		if err != nil {
			return fmt.Errorf("evidenceListen: %w", err)
		}
		defer stop() // before the store is closed
	}
	if c.Gateway == "" {
		say("no gateway in the config: the status messages wait in the store")
		return w.Run(ctx, every)
	}
	sender, err := status.NewSender(c.Gateway, os.Getenv("OUTCOME_SERVICE_TOKEN_SECRET"), s, say)
	if err != nil {
		return err
	}
	ended := make(chan struct{})
	go func() { sender.Run(ctx, every); close(ended) }()
	err = w.Run(ctx, every)
	<-ended // before the store is closed
	return err
}

// reconciler holds the evidence of finished legs against the chains again, with the config's chains and verifier. Without a verifier (v is nil) it calls a person
// and corrects nothing.
func reconciler(c Config, w *worker.Worker, v worker.Verifier, s store.Store, say func(string, ...any), every time.Duration) *reconcile.Reconciler {
	r := &reconcile.Reconciler{Store: s, Serves: map[uint64]bool{}, Replaced: w.Replaced, Trouble: w.Trouble, Log: say, Beat: func() { w.Beat("reconcile") },
		News: func(l store.Leg, was store.State, now store.Change, number int) ([][]byte, error) {
			return worker.Correction(l, was, now, number, "")
		},
		Upheld: func(ctx context.Context, l store.Leg, is store.State, entryTx string) ([][]byte, error) {
			return worker.Upheld(ctx, s, l, is, entryTx)
		},
		Header: func(ctx context.Context, id, number uint64) (*types.Header, error) {
			return w.Chains[id].Header(ctx, number)
		},
		Again: func(ctx context.Context, l store.Leg, keep []byte) (store.State, []byte, error) {
			ctx, stop := context.WithCancel(ctx) // ends the connections of open
			defer stop()
			empty := store.NewMemory() // nothing that was kept has a say
			// Who approved says nothing about the outcome, and was read while the nodes had the state: it goes into the new file.
			if raw, err := s.Approval(ctx, l.TxHash); err == nil {
				if err := empty.PutApproval(ctx, l.TxHash, raw); err != nil {
					return store.State{}, nil, err
				}
			} else if !errors.Is(err, store.ErrAbsent) {
				say("%s: who approved it is not read from the store: %v", worker.Subject(l.Key), err)
			}
			x, err := open(ctx, c, empty, l.ChainID, say)
			if err != nil {
				return store.State{}, nil, err
			}
			if err := empty.AddLeg(ctx, l); err != nil {
				return store.State{}, nil, err
			}
			x.Keep = keep
			for {
				is, err := x.Judge(ctx, l)
				if errors.Is(err, worker.ErrCore) { // asking again changes nothing
					return store.State{}, nil, err
				}
				if err == nil && is.Phase == store.Built {
					file, err := empty.File(ctx, is.File)
					return is, file, err
				}
				select {
				case <-ctx.Done():
					return store.State{}, nil, errors.Join(fmt.Errorf("the chain gives no outcome: %q %s", is.Phase, is.Hold), err)
				case <-time.After(every):
				}
			}
		}}
	for id := range w.Chains {
		r.Serves[id] = true
	}
	if v != nil {
		r.Rests = func(ctx context.Context, file []byte, l store.Leg, is store.State) ([]worker.Rests, error) {
			return w.Rests(ctx, v, file, l, is)
		}
	}
	return r
}

// finish starts what brings finished legs to their highest finality, and gives the function that ends it.
func finish(ctx context.Context, c Config, w *worker.Worker, v worker.Verifier, s store.Store, n *numbers.Numbers, say func(string, ...any), every time.Duration) (stop func(), err error) {
	nodes := map[uint64][]string{}
	for _, x := range c.Chains {
		if final.Bounds[x.ID] == 0 {
			say("chain %d has no rule of finality: its legs stay at level 1", x.ID)
			continue
		}
		n.Rises = append(n.Rises, x.ID)
		for _, p := range x.Providers {
			if strings.HasPrefix(p.URL, "http") {
				nodes[x.ID] = append(nodes[x.ID], p.URL)
			}
		}
	}
	library, err := final.NewLibrary(*c.Finality, nodes, s.Captures(), func(ctx context.Context, id uint64, h *types.Header) (*ethproof.Block, error) {
		return w.Chains[id].Block(ctx, h)
	}, say)
	if err != nil {
		return nil, err
	}
	pins, err := final.Pins(c.Finality.Pins)
	if err != nil {
		return nil, err
	}
	if n.PinsEnd, err = final.End(pins); err != nil {
		return nil, err
	}
	live, err := final.NewLive(*c.Finality)
	if err != nil {
		return nil, err
	}
	w.Beat("pins")
	keeper := &final.Keeper{Store: s, Maker: library, Build: w.Build, Builders: cmp.Or(c.Finality.Builders, 2), Log: say, Beat: func() { w.Beat("finality") }, Replaced: w.Replaced, Looked: n.Looked, Chains: n.Rises,
		Header: func(ctx context.Context, id, number uint64) (*types.Header, error) {
			return w.Chains[id].Header(ctx, number)
		},
		Rests: func(ctx context.Context, file []byte, l store.Leg, is store.State) ([]worker.Rests, error) {
			return w.Rests(ctx, v, file, l, is)
		}}
	w.Beat("finality")
	ctx, end := context.WithCancel(ctx)
	watched, kept := library.Watch(ctx), make(chan struct{})
	go func() { defer close(kept); keeper.Run(ctx, max(every, time.Minute)) }()
	pinned := make(chan struct{})
	go func() {
		defer close(pinned)
		w.Pins(ctx, slices.DeleteFunc(live.Chains(), func(id uint64) bool { return nodes[id] == nil }), live.Unpinned)
	}()
	return func() { end(); <-kept; <-pinned; watched() }, nil
}

// patience is how long the verifier may take for one answer. It needs three seconds, and with proofs of finality in the file up to a minute and a half for each
// epoch of Adiri (V2_SPEC_S7 8.1).
var patience = 5 * time.Minute

// program is the separate verifier as the config names it.
func program(c Config, say func(string, ...any)) (worker.Verifier, error) {
	raw, err := os.ReadFile(c.Verifier)
	if err != nil {
		return nil, fmt.Errorf("the verifier: %w", err)
	}
	if c.VerifierSocket != "" {
		list, err := os.ReadFile(c.ReleaseList)
		if err != nil {
			return nil, err
		}
		say("the verifier runs behind %s", c.VerifierSocket)
		return verify.Remote{Socket: c.VerifierSocket, Hash: evidence.Hash(raw), Releases: evidence.Hash(list), Timeout: 2*patience + 30*time.Second}, nil // it is run twice
	}
	p := verify.Program{Node: c.VerifierNode, File: c.Verifier, Hash: evidence.Hash(raw), Releases: c.ReleaseList, Timeout: patience, Apart: verify.Apart()}
	if !p.Apart {
		say("this machine lets us start no program without a network, and the config has no verifierSocket: the verifier has the network of this worker")
	}
	return p, nil
}

// serveVerifier is the whole of the verifier's container: no config, no secret, no database.
func serveVerifier(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("verifier", flag.ContinueOnError)
	socket := f.String("socket", "", "the unix socket to answer on")
	node := f.String("node", "", "the program that runs the verifier, such as /usr/bin/node; empty: it runs by itself")
	file := f.String("file", "", "the verifier's program")
	list := f.String("release-list", "", "the release list")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 || *socket == "" || *file == "" || *list == "" {
		return errors.New("verifier needs --socket, --file and --release-list")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	if _, err := os.Stat(*list); err != nil {
		return err
	}
	if up := networks(); up != "" {
		return fmt.Errorf("this container has the network %s: give it none (network_mode: none)", up)
	}
	l, err := verify.Listen(*socket)
	if err != nil {
		return err
	}
	say := log.New(out, "", log.LstdFlags|log.LUTC).Printf
	say("verifier %s on %s", evidence.Hash(raw), *socket)
	return verify.Serve(ctx, l, verify.Program{Node: *node, File: *file, Hash: evidence.Hash(raw), Releases: *list, Timeout: patience}, say)
}

// networks names a network interface with an address that leads out of the machine; "" when there is none. A variable for the tests, which run on machines
// that have one.
var networks = func() string {
	all, err := net.Interfaces()
	if err != nil {
		return "that cannot be told: " + err.Error()
	}
	for _, i := range all {
		if at, _ := i.Addrs(); i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && len(at) > 0 {
			return i.Name
		}
	}
	return ""
}

// rows makes the lifecycle rows anew: see the package rebuild.
func rows(ctx context.Context, c Config, s store.Store, say func(string, ...any)) error {
	v, err := program(c, say)
	if err != nil {
		return err
	}
	r, err := rebuild.Rebuild(ctx, s, v)
	if err != nil {
		return err
	}
	say("%d finished legs, %d of their rows were made anew; %d legs are not finished, and the rounds of the worker go on with them", r.Finished, r.Changed, r.Open)
	return nil
}

// evidenceHolds is the ruling on two judgements of a leg that contradict each other.
const evidenceHolds = "evidence_holds"

// decide keeps a person's word which evidence of a leg holds: see reconcile.Rule. The running worker goes on by it.
func decide(ctx context.Context, c Config, s store.Store, v worker.Verifier, k store.Key, evidence, rival, operator, reason string, say func(string, ...any)) error {
	ctx, stop := context.WithCancel(ctx) // ends the connections of open
	defer stop()
	w, err := open(ctx, c, s, k.ChainID, say)
	if err != nil {
		return err
	}
	legs, err := s.All(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(legs, func(l store.Leg) bool { return l.Key == k })
	if i < 0 {
		return errors.New("the database has no such leg")
	}
	err = reconciler(c, w, v, s, say, every).Rule(ctx, legs[i], evidence, rival, operator, reason, func(ctx context.Context, core string) (store.State, []byte, error) {
		_, file, err := w.FileOf(ctx, core)
		if err != nil {
			return store.State{}, nil, err
		}
		is, err := w.Reread(ctx, v, legs[i], file)
		if err != nil {
			return store.State{}, nil, err
		}
		is.Final = true
		file, err = s.File(ctx, is.File) // the one that the verifier has taken
		return is, file, err
	})
	if err != nil {
		return err
	}
	say("%s: the evidence %s holds, says %s", worker.Subject(k), evidence, operator)
	return nil
}

func rule(ctx context.Context, c Config, s store.Store, r store.Ruling, evidence []byte, say func(string, ...any)) error {
	v, err := program(c, say)
	if err != nil {
		return err
	}
	w, err := accwrite.New(ctx, accwrite.Writer{Config: *c.Writer, Nodes: c.Accumulate, Store: s, Log: say})
	if err != nil {
		return err
	}
	if err := w.Rule(ctx, r, v, evidence); err != nil {
		return err
	}
	say("%s: entry %s: %s, says %s", worker.Subject(r.Key), r.EntryTx, r.Ruling, r.Operator)
	return nil
}

// end ends the alarms of one subject by the word of a person, with a reason. A hash that is no payment never raises one again, and that needs as many
// operators as a payment does. What goes on for another reason is reported again: a person can end an alarm, and not its cause.
func end(ctx context.Context, c Config, s store.Store, subject, operator, reason string, say func(string, ...any)) error {
	all, err := s.Troubles(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(all, func(x store.InTrouble) bool { return x.Subject == subject }) {
		return fmt.Errorf("there is no trouble with %q", subject)
	}
	tx, payment := strings.CutPrefix(subject, "payment ")
	if payment {
		hash, err := hex.DecodeString(tx)
		if err != nil || len(hash) != 32 {
			return errors.New("the subject names no transaction")
		}
		n, err := accumulate.NoIntent(ctx, c.Accumulate, [32]byte(hash))
		if err != nil {
			return fmt.Errorf("it is a payment, and its alarm ends when it is taken: %w", err)
		}
		if n < operators(c) {
			return fmt.Errorf("the nodes of %d operators say that it is no payment, and the config wants %d", n, operators(c))
		}
	}
	if err := s.CloseAlarm(ctx, subject, operator, reason, payment); err != nil {
		return err
	}
	say("ALARM ENDED %s: by %s: %s", subject, operator, reason)
	return nil
}

// mostReport is the size of a report that is read again.
const mostReport = 32 << 20

// before gives the legs that another writer serves, from the report of the last run: names only, for the feed reads each payment from Accumulate.
func before(path string) ([]store.Elsewhere, error) {
	f, err := os.Open(path)
	if path == "" || errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, mostReport+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > mostReport {
		return nil, errors.New("it is larger than 32 MiB")
	}
	var last struct {
		Others []store.Elsewhere `json:"servedElsewhere"`
	}
	if err := json.Unmarshal(raw, &last); err != nil {
		return nil, err
	}
	for _, e := range last.Others {
		if b, err := hex.DecodeString(e.Tx); err != nil || len(b) != 32 || hex.EncodeToString(b) != e.Tx {
			return nil, errors.New("one of its legs has no transaction hash")
		}
	}
	return last.Others, nil
}

// report writes the worker's report, now and again. When it cannot, the file grows old, and that calls a person as well.
func report(ctx context.Context, w *worker.Worker, path string, every time.Duration) {
	for ctx.Err() == nil {
		raw, err := w.Report(ctx)
		if err == nil {
			err = os.WriteFile(path+".new", raw, 0o644)
		}
		if err == nil {
			err = os.Rename(path+".new", path)
		}
		if err != nil && ctx.Err() == nil {
			w.Log("the report: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// open makes a worker for the chains of the config, or for one of them when only is not 0.
func open(ctx context.Context, c Config, s store.Store, only uint64, say func(string, ...any)) (*worker.Worker, error) {
	raw, err := os.ReadFile(c.ReleaseList)
	if err != nil {
		return nil, err
	}
	verifier := "none"
	if c.Verifier != "" {
		program, err := os.ReadFile(c.Verifier)
		if err != nil {
			return nil, fmt.Errorf("the verifier: %w", err)
		}
		verifier = evidence.Hash(program)
	}
	w := &worker.Worker{Chains: map[uint64]*worker.Chain{}, Store: s, Log: say,
		Build: fmt.Sprintf("%s, releases %s, verifier %s", build(), evidence.Hash(raw), verifier), // the release list judges as well
		Payload: func(ctx context.Context, txHash [32]byte) ([]byte, error) {
			return accumulate.Transaction(ctx, c.Accumulate, txHash)
		},
		Capture: approvals(c)}
	read := release.Parse
	switch c.DraftEffects {
	case "":
	case effects.Format:
		read, w.DraftEffects = release.ParseDraft, true
		say("declared effects are judged by %s, which is a DRAFT", effects.Format)
	default:
		return nil, fmt.Errorf("the config: draftEffects is %q or missing", effects.Format)
	}
	if w.Releases, err = read(raw); err != nil {
		return nil, fmt.Errorf("the release list: %w", err)
	}
	for _, x := range c.Chains {
		if only != 0 && x.ID != only {
			continue
		}
		if w.Chains[x.ID] != nil || x.From == 0 {
			return nil, fmt.Errorf("chain %d stands twice in the config, or has no first block", x.ID)
		}
		to, err := chain.Dial(ctx, x.ID, x.Pin, x.Providers)
		if err != nil {
			return nil, err
		}
		context.AfterFunc(ctx, to.Close)
		rate := chain.DefaultRate(x.ID)
		if x.RequestsPerSecond != nil {
			rate = *x.RequestsPerSecond
		}
		if err := to.Rate(rate); err != nil {
			return nil, fmt.Errorf("the config: %w", err)
		}
		// For one leg a wrong chain is the end. Else it is found in each round, and a chain that is away keeps no other waiting.
		if only != 0 {
			if err := to.CheckPin(ctx); err != nil {
				return nil, err
			}
		}
		w.Chains[x.ID] = &worker.Chain{Chain: to, From: x.From, Salts: x.Salts, FinalityWithin: final.Bounds[x.ID]}
		if x.FinalityHours != nil {
			w.Chains[x.ID].FinalityWithin = time.Duration(*x.FinalityHours) * time.Hour
		}
		if x.ID == chain.Adiri {
			pins, err := finality.EmbeddedPins()
			if err != nil {
				return nil, err
			}
			w.Chains[x.ID].Committee = worker.NewAdiriCommittee(x.Providers[0].URL, pins)
		}
	}
	if len(w.Chains) == 0 {
		return nil, errors.New("the config has no such chain")
	}
	return w, nil
}

// commit is set by a build outside of the repository.
var commit string

// build names the commit that this program was made from, and says when there were changes beside it. "": nobody knows.
func build() string {
	out, changed := commit, ""
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, x := range b.Settings {
			switch {
			case x.Key == "vcs.revision" && out == "":
				out = x.Value
			case x.Key == "vcs.modified" && x.Value == "true":
				changed = "+changed"
			}
		}
	}
	if out == "" {
		return ""
	}
	return out + changed
}

// find reads the transaction from Accumulate and gives its leg with this key.
func find(ctx context.Context, c Config, k store.Key) (store.Leg, error) {
	hash, err := hex.DecodeString(k.TxHash[2:])
	if err != nil || len(hash) != 32 {
		return store.Leg{}, errors.New("--tx is not a transaction hash")
	}
	record, operators, err := accumulate.Read(ctx, c.Accumulate, [32]byte(hash))
	if err != nil {
		return store.Leg{}, err
	}
	return legOf(record, operators, k)
}

// legOf is the leg of the transaction with this key.
func legOf(record accumulate.Record, operators int, k store.Key) (store.Leg, error) {
	in, err := accumulate.Open(record.Transaction)
	if err != nil {
		return store.Leg{}, err
	}
	for i, g := range in.Legs {
		if g.ChainID.IsUint64() && worker.Key(g, in.TxHash) == k {
			if g.NotAfter > status.MaxNumber {
				return store.Leg{}, fmt.Errorf("the window of this leg ends at %d: no status of it can be told", g.NotAfter)
			}
			return store.Leg{Key: k, Index: i, Operators: operators, Record: record}, nil
		}
	}
	return store.Leg{}, errors.New("the transaction has no leg with this chain, kernel and kind")
}

// one looks at a leg until its evidence is finished, and writes the files into dir: the core and its segments by their hashes, and all of it
// with the additions as evidence.json.
func one(ctx context.Context, w *worker.Worker, l store.Leg, dir string, out io.Writer, every time.Duration) error {
	if err := w.Store.AddLeg(ctx, l); err != nil {
		return err
	}
	var was store.State
	for {
		is, err := w.Judge(ctx, l)
		switch {
		case err != nil && ctx.Err() == nil:
			fmt.Fprintln(out, "no answer yet:", err)
		case err == nil && is != was:
			raw, err := json.MarshalIndent(is, "", "  ")
			if err != nil {
				return err
			}
			if was = is; is == (store.State{}) {
				raw = []byte("the leg can still run")
			}
			fmt.Fprintf(out, "%s\n", raw)
		}
		if is.Phase == store.Built {
			break
		}
		select {
		case <-ctx.Done():
			return errors.New("stopped without an answer")
		case <-time.After(every):
		}
	}
	whole, err := w.Store.File(ctx, was.File)
	if err != nil {
		return err
	}
	var parts struct {
		Core     json.RawMessage
		Segments []string
	}
	if err := json.Unmarshal(whole, &parts); err != nil {
		return err
	}
	files := map[string][]byte{"evidence.json": whole, was.Evidence + ".json": parts.Core}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, s := range parts.Segments {
		raw, err := hex.DecodeString(s[2:])
		if err != nil {
			return err
		}
		files[evidence.Hash(raw)+".json"] = raw
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "%s: %d files in %s\n", was.Status, len(files), dir)
	return nil
}
