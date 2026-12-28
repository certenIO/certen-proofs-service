// Copyright 2026 Certen Protocol
//
// blockproofcheck — prove every entry of real blocks exactly as a settlement in them would be proven
// (ethproof.CheckBlock: the agreed header, the agreed transaction and receipt encodings re-deriving the header's roots,
// and every entry's inclusion proofs built and verified).
//
// A settlement can only be proven if every transaction and receipt of its block can be encoded. A chain upgrade that
// adds a transaction type, or changes one, makes every block holding it unprovable: a settlement in such a block is
// recorded settled_unproven and is not attested or written back until its block can be proven and the member is repaired
// (repair). This command finds such blocks before a settlement depends on one.
//
// Two modes:
//
//	range   blockproofcheck -chain-id 421614 -from N -to M      (or -blocks FILE, one number per line)
//	        proves each block once (with retries for unread blocks) and exits:
//	          0  every block proven
//	          1  at least one block CANNOT be proven (named, with its error) — stop the line
//	          3  every block read was proven, but some could not be read (providers did not answer or agree)
//
//	follow  blockproofcheck -follow -chains 11155111,84532,421614 -metrics-addr :9464
//	        the production canary: proves every new finalized block of each chain as it finalizes, for ever, and
//	        exports Prometheus metrics. A block that cannot be proven is logged with its error and counted
//	        (certen_blockproof_refused_total); a block not yet read stays pending and is asked again, never skipped
//	        (certen_blockproof_pending_blocks). -every 84532=20 follows a fast chain by every 20th block, for providers that
//	        cannot carry them all beside the payments; the others are counted (certen_blockproof_passed_over_total).
//
// Providers: -rpcs, or every provider configured for the chain (ethrpc.EndpointsForChainID). At least
// ethrpc.MinAgreeingProviders independent hosts are required.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/ethrpc"
)

// Exit codes of range mode.
const (
	exitProven  = 0
	exitRefused = 1
	exitUnread  = 3
	exitUsage   = 2
)

// result is one block's outcome.
type result struct {
	number uint64
	check  *ethproof.BlockCheck
	err    error // nil: proven; errors.Is(err, ethproof.ErrUnread): not read; otherwise: cannot be proven
}

func (r result) refused() bool { return r.err != nil && !errors.Is(r.err, ethproof.ErrUnread) }

// checkWithRetries checks one block, asking again while it is unread, up to attempts times.
func checkWithRetries(ctx context.Context, src ethproof.NumberedSource, n uint64, attempts int, backoff time.Duration) result {
	var r result
	for a := 1; a <= attempts; a++ {
		c, err := ethproof.CheckBlock(ctx, src, n)
		r = result{number: n, check: c, err: err}
		if err == nil || !errors.Is(err, ethproof.ErrUnread) || ctx.Err() != nil {
			return r
		}
		select {
		case <-ctx.Done():
			return r
		case <-time.After(backoff * time.Duration(a)):
		}
	}
	return r
}

// checkAll checks numbers with workers in parallel and returns the results in the order of numbers.
func checkAll(ctx context.Context, src ethproof.NumberedSource, numbers []uint64, workers, attempts int, backoff time.Duration,
	each func(result)) []result {
	if workers < 1 {
		workers = 1
	}
	out := make([]result, len(numbers))
	jobs := make(chan int)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				r := checkWithRetries(ctx, src, numbers[i], attempts, backoff)
				out[i] = r
				if each != nil {
					mu.Lock()
					each(r)
					mu.Unlock()
				}
			}
		}()
	}
	for i := range numbers {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

// summary is what a range established.
type summary struct {
	proven, refused, unread, entries int
	types                            map[uint8]int
	refusals, unreads                []result
}

func summarize(rs []result) summary {
	s := summary{types: map[uint8]int{}}
	for _, r := range rs {
		switch {
		case r.err == nil && r.check != nil:
			s.proven++
			s.entries += r.check.Entries
			for t, n := range r.check.Types {
				s.types[t] += n
			}
		case r.refused():
			s.refused++
			s.refusals = append(s.refusals, r)
		default:
			s.unread++
			s.unreads = append(s.unreads, r)
		}
	}
	return s
}

func (s summary) exitCode() int {
	switch {
	case s.refused > 0:
		return exitRefused
	case s.unread > 0:
		return exitUnread
	default:
		return exitProven
	}
}

func (s summary) typesString() string {
	keys := make([]int, 0, len(s.types))
	for t := range s.types {
		keys = append(keys, int(t))
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, t := range keys {
		parts[i] = fmt.Sprintf("0x%x:%d", t, s.types[uint8(t)])
	}
	return strings.Join(parts, " ")
}

// =============================================================================
// follow mode
// =============================================================================

var (
	mBlocksProven = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "blocks_proven_total", Help: "Finalized blocks every entry of which was proven"}, []string{"chain_id"})
	mEntriesProven = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "entries_proven_total", Help: "Transactions proven, by EIP-2718 type"}, []string{"chain_id", "tx_type"})
	mRefused = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "refused_total", Help: "Finalized blocks that CANNOT be proven: a settlement in one would be recorded settled_unproven"}, []string{"chain_id"})
	mUnreadAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "unread_total", Help: "Block checks the providers did not answer or agree on (the block stays pending)"}, []string{"chain_id"})
	mPending = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "pending_blocks", Help: "Finalized blocks not yet proven or refused"}, []string{"chain_id"})
	mProvenThrough = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "proven_through_block", Help: "Every finalized block up to this height is proven, refused or passed over (-every)"}, []string{"chain_id"})
	mPassedOver = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "passed_over_total", Help: "Finalized blocks not checked, because the chain is followed by every n-th block (-every)"}, []string{"chain_id"})
	mFinalized = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "finalized_block", Help: "The agreed finalized height last read"}, []string{"chain_id"})
	mLastCycle = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "certen", Subsystem: "blockproof",
		Name: "last_cycle_timestamp_seconds", Help: "When a cycle last read the finalized height"}, []string{"chain_id"})
)

func registerMetrics(reg prometheus.Registerer) {
	reg.MustRegister(mBlocksProven, mEntriesProven, mRefused, mUnreadAttempts, mPending, mProvenThrough, mPassedOver, mFinalized, mLastCycle)
}

// follower proves every finalized block of one chain from start on.
type follower struct {
	chainID int64
	src     ethproof.NumberedSource
	// one are the chain's providers read one at a time (ethproof.CheckBlockFromOne), rotating per block: a block costs one
	// provider's reads, not every provider's, so following every block does not starve the validators that share the
	// providers. Empty: every block is checked through src (agreed).
	one      []*rpc.Client
	workers  int
	attempts int
	backoff  time.Duration
	maxBatch int
	logf     func(format string, args ...interface{})
	every    uint64 // check the heights divisible by it and count the others as passed over; 0 and 1: every height

	next    uint64          // the lowest height never yet handed to a check
	pending map[uint64]bool // heights handed out and not yet proven or refused
}

func (f *follower) label() string { return strconv.FormatInt(f.chainID, 10) }

// finalized is the agreed finalized height.
func (f *follower) finalized(ctx context.Context) (uint64, error) {
	h, err := f.src.HeaderByNumber(ctx, big.NewInt(int64(rpc.FinalizedBlockNumber)))
	if err != nil {
		return 0, err
	}
	return h.Number.Uint64(), nil
}

// step reads the finalized height and checks the pending blocks plus up to maxBatch new ones. It returns the results.
func (f *follower) step(ctx context.Context) ([]result, error) {
	fin, err := f.finalized(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain %d finalized height: %w", f.chainID, err)
	}
	mFinalized.WithLabelValues(f.label()).Set(float64(fin))
	mLastCycle.WithLabelValues(f.label()).SetToCurrentTime()
	if f.pending == nil {
		f.pending = map[uint64]bool{}
	}
	if f.next == 0 {
		f.next = fin
	}
	for n := f.next; n <= fin && len(f.pending) < f.maxBatch; n++ {
		f.next = n + 1
		if f.every > 1 && n%f.every != 0 {
			mPassedOver.WithLabelValues(f.label()).Inc()
			continue
		}
		f.pending[n] = true
	}
	numbers := make([]uint64, 0, len(f.pending))
	for n := range f.pending {
		numbers = append(numbers, n)
	}
	sort.Slice(numbers, func(i, j int) bool { return numbers[i] < numbers[j] })
	rs := f.checkAll(ctx, numbers)
	for _, r := range rs {
		switch {
		case r.err == nil && r.check != nil:
			delete(f.pending, r.number)
			mBlocksProven.WithLabelValues(f.label()).Inc()
			for t, n := range r.check.Types {
				mEntriesProven.WithLabelValues(f.label(), fmt.Sprintf("0x%x", t)).Add(float64(n))
			}
		case r.refused():
			delete(f.pending, r.number)
			mRefused.WithLabelValues(f.label()).Inc()
			f.logf("🚨 [BLOCKPROOF] chain %d block %d CANNOT be proven - a settlement in it would stall: %v", f.chainID, r.number, r.err)
		default:
			mUnreadAttempts.WithLabelValues(f.label()).Inc()
			f.logf("⏳ [BLOCKPROOF] chain %d block %d not read (stays pending): %v", f.chainID, r.number, r.err)
		}
	}
	mPending.WithLabelValues(f.label()).Set(float64(len(f.pending)))
	through := f.next - 1
	for n := range f.pending {
		if n-1 < through {
			through = n - 1
		}
	}
	mProvenThrough.WithLabelValues(f.label()).Set(float64(through))
	return rs, nil
}

// checkAll checks numbers in parallel: through one rotating provider when the follower has them, confirming any refusal
// through the agreeing providers before it counts; otherwise through the agreeing providers.
func (f *follower) checkAll(ctx context.Context, numbers []uint64) []result {
	if len(f.one) == 0 {
		return checkAll(ctx, f.src, numbers, f.workers, f.attempts, f.backoff, nil)
	}
	out := make([]result, len(numbers))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, f.workers))
	for i, n := range numbers {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, n uint64) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = f.checkOne(ctx, n)
		}(i, n)
	}
	wg.Wait()
	return out
}

// checkOne checks block n through one provider (the block's turn in the rotation, then the others while it is unread),
// and confirms a refusal through the agreeing providers: one provider's answer never counts as a block that cannot be
// proven. A provider whose bodies fail where the agreed bodies prove is logged by name and the block counts as proven.
func (f *follower) checkOne(ctx context.Context, n uint64) result {
	var last result
	turn := int(n / max(1, f.every)) // the checked blocks take turns: their heights are all multiples of every
	for k := 0; k < len(f.one); k++ {
		c := f.one[(turn+k)%len(f.one)]
		chk, err := ethproof.CheckBlockFromOne(ctx, c, n)
		last = result{number: n, check: chk, err: err}
		if err == nil {
			return last
		}
		if errors.Is(err, ethproof.ErrUnread) {
			continue
		}
		confirmed := checkWithRetries(ctx, f.src, n, f.attempts, f.backoff)
		if confirmed.err == nil {
			f.logf("⚠️ [BLOCKPROOF] chain %d block %d: one provider's bodies did not prove (%v), the agreed bodies do - that provider "+
				"is wrong, not the block", f.chainID, n, err)
		}
		return confirmed
	}
	return last
}

// =============================================================================
// main
// =============================================================================

func endpoints(chainID int64, flagged string) []string {
	if flagged != "" {
		return ethrpc.ParseEndpoints(strings.Split(flagged, ",")...)
	}
	return ethrpc.EndpointsForChainID(chainID, "")
}

// maxEvery: with more, a chain would count as watched and hardly a block of it would be checked (Base: one in about three minutes).
const maxEvery = 1000

// parseEvery reads "84532=20,421614=20": chains of the list, each once, each with a whole number from 1 to maxEvery.
func parseEvery(s string, chains map[int64]bool) (map[int64]uint64, error) {
	out := map[int64]uint64{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		c, n, _ := strings.Cut(part, "=")
		id, err := strconv.ParseInt(c, 10, 64)
		every, err2 := strconv.ParseUint(n, 10, 32)
		if err != nil || err2 != nil || every == 0 || every > maxEvery {
			return nil, fmt.Errorf("-every: %q is not <chain id>=<number from 1 to %d>", part, maxEvery)
		}
		if _, twice := out[id]; twice || !chains[id] {
			return nil, fmt.Errorf("-every: chain %d stands twice, or is not in -chains", id)
		}
		out[id] = every
	}
	return out, nil
}

func readBlockList(path string) ([]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, err := strconv.ParseUint(line, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a block number", path, line)
		}
		out = append(out, n)
	}
	return out, sc.Err()
}

func main() {
	chainID := flag.Int64("chain-id", 0, "range mode: the chain")
	chains := flag.String("chains", "", "follow mode: comma-separated chain ids")
	rpcs := flag.String("rpcs", "", "range mode: comma-separated provider URLs (default: the chain's configured providers)")
	from := flag.Uint64("from", 0, "range mode: first block")
	to := flag.Uint64("to", 0, "range mode: last block")
	blocks := flag.String("blocks", "", "range mode: file of block numbers, one per line")
	follow := flag.Bool("follow", false, "follow mode: prove every new finalized block of each -chains chain")
	workers := flag.Int("workers", 4, "blocks checked in parallel")
	attempts := flag.Int("attempts", 5, "checks of an unread block before it is reported unread (range) or retried next cycle (follow)")
	timeout := flag.Duration("timeout", 30*time.Second, "per-provider read timeout")
	poll := flag.Duration("poll", 30*time.Second, "follow mode: time between cycles")
	maxBatch := flag.Int("max-batch", 2000, "follow mode: most blocks checked in one cycle")
	every := flag.String("every", "", "follow mode: chains followed by every n-th block, such as 84532=20,421614=20 (default: every block)")
	metricsAddr := flag.String("metrics-addr", ":9464", "follow mode: Prometheus /metrics listen address")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	if *follow {
		os.Exit(runFollow(ctx, logger, *chains, *every, *workers, *attempts, *timeout, *poll, *maxBatch, *metricsAddr))
	}
	if *every != "" {
		logger.Print("-every goes with -follow")
		os.Exit(exitUsage)
	}
	os.Exit(runRange(ctx, logger, *chainID, *rpcs, *from, *to, *blocks, *workers, *attempts, *timeout))
}

func runRange(ctx context.Context, logger *log.Logger, chainID int64, rpcs string, from, to uint64, blocks string, workers, attempts int,
	timeout time.Duration) int {
	if chainID == 0 {
		logger.Print("range mode needs -chain-id")
		return exitUsage
	}
	var numbers []uint64
	switch {
	case blocks != "":
		var err error
		if numbers, err = readBlockList(blocks); err != nil {
			logger.Print(err)
			return exitUsage
		}
	case to >= from && to > 0:
		for n := from; n <= to; n++ {
			numbers = append(numbers, n)
		}
	default:
		logger.Print("range mode needs -from/-to or -blocks")
		return exitUsage
	}
	src, err := ethrpc.NewAgreeingReader(ctx, chainID, endpoints(chainID, rpcs), timeout)
	if err != nil {
		logger.Printf("chain %d providers: %v", chainID, err)
		return exitUsage
	}
	logger.Printf("chain %d: checking %d blocks through %v with %d workers", chainID, len(numbers), src.Hosts(), workers)
	start := time.Now()
	done := 0
	rs := checkAll(ctx, src, numbers, workers, attempts, 2*time.Second, func(r result) {
		done++
		if r.refused() {
			logger.Printf("🚨 block %d CANNOT be proven: %v", r.number, r.err)
		}
		if done%1000 == 0 {
			logger.Printf("… %d/%d blocks (%.1f/s)", done, len(numbers), float64(done)/time.Since(start).Seconds())
		}
	})
	s := summarize(rs)
	for _, r := range s.unreads {
		logger.Printf("⏳ block %d NOT READ: %v", r.number, r.err)
	}
	logger.Printf("chain %d: %d blocks: %d proven (%d entries; types %s), %d CANNOT be proven, %d not read; %s",
		chainID, len(numbers), s.proven, s.entries, s.typesString(), s.refused, s.unread, time.Since(start).Round(time.Second))
	if ctx.Err() != nil {
		logger.Print("interrupted")
		return exitUnread
	}
	return s.exitCode()
}

func runFollow(ctx context.Context, logger *log.Logger, chains, every string, workers, attempts int, timeout, poll time.Duration, maxBatch int,
	metricsAddr string) int {
	if chains == "" {
		logger.Print("follow mode needs -chains")
		return exitUsage
	}
	listed := map[int64]bool{}
	for _, part := range strings.Split(chains, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
			listed[id] = true
		}
	}
	sample, err := parseEvery(every, listed)
	if err != nil {
		logger.Print(err)
		return exitUsage
	}
	registerMetrics(prometheus.DefaultRegisterer)
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	srv := &http.Server{Addr: metricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("metrics listener: %v", err)
		}
	}()
	var wg sync.WaitGroup
	for _, part := range strings.Split(chains, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil {
			logger.Printf("-chains: %q is not a chain id", part)
			return exitUsage
		}
		src, err := ethrpc.NewAgreeingReader(ctx, id, endpoints(id, ""), timeout)
		if err != nil {
			logger.Printf("chain %d providers: %v", id, err)
			return exitUsage
		}
		var one []*rpc.Client
		for _, u := range endpoints(id, "") {
			c, err := rpc.DialContext(ctx, u)
			if err != nil {
				logger.Printf("chain %d provider %s: %v", id, ethrpc.ProviderHosts([]string{u}), err)
				continue
			}
			one = append(one, c)
		}
		f := &follower{chainID: id, src: src, one: one, workers: workers, attempts: attempts, backoff: 2 * time.Second, maxBatch: maxBatch,
			logf: logger.Printf, every: sample[id]}
		logger.Printf("following chain %d through %v, one block of every %d", id, src.Hosts(), max(1, sample[id]))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				rs, err := f.step(ctx)
				if err != nil {
					logger.Printf("⏳ [BLOCKPROOF] %v", err)
				} else if len(rs) > 0 {
					s := summarize(rs)
					logger.Printf("[BLOCKPROOF] chain %d: %d proven, %d refused, %d pending; through %d", f.chainID, s.proven, s.refused,
						len(f.pending), f.next-1)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(poll):
				}
			}
		}()
	}
	wg.Wait()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	return exitProven
}
