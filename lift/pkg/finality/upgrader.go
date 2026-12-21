// Copyright 2026 Certen Protocol

package finality

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/envvar"
	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/metrics"
)

// LegRef names a stored proof's leg cheaply: its stored proof (one leg per proof_artifacts row), the chain it settled on and the
// newest bundle the source listed for it. The leg's binding D0 is computed from its Settlement block, not carried here.
type LegRef struct {
	ProofID string
	Chain   uint64
	// BundleID names the newest bundle of the proof at listing time ("" for a source that does not name bundles). LegSettlement
	// reads exactly that bundle, and the upgrader remembers "this bundle holds no execution proof" against it, so a bundle that
	// was examined is not fetched again until the proof has a newer one.
	BundleID string
}

// LegSource lists the settled legs the worker upgrades and loads one leg's L6 evidence on demand.
type LegSource interface {
	// SettledLegs returns up to limit legs in the source's own order, continuing after the leg `after` (the proof id the previous
	// page ended with; empty for the first page). The database source lists every proof that has a bundle, newest first, so a
	// backlog of old legs does not stand in front of a new one, and names each proof's newest bundle in LegRef.BundleID. A source
	// may leave out legs that are certainly complete (a finalized addendum exists).
	SettledLegs(ctx context.Context, after string, limit int) ([]LegRef, error)
	// LegSettlement loads the leg's settlement with its L6 evidence (Settlement.Included) from the bundle LegRef.BundleID names (the
	// newest when it is empty). A leg whose L6 evidence cannot
	// be read is a Named state, not a zero value.
	LegSettlement(ctx context.Context, ref LegRef) (Settlement, error)
}

// AddendumStore is the append-only store of addenda (pkg/database.FinalityAddendaRepository). It has no update or delete.
type AddendumStore interface {
	// Append extends the leg's chain by one addendum, under the proof's lock, and stores it only if the registered Kind
	// verifies the evidence (V2_SPEC_S7 2.4; see PlanAppend). It returns the stored addendum. A refused build is the verifier's
	// named state and leaves nothing; a second addendum at a stored level is level_already_present; a lost race that could
	// not be retried is finality_append_conflict.
	Append(ctx context.Context, req AppendRequest) (Addendum, error)
	// Chain returns a proof's addenda, ascending by seq.
	Chain(ctx context.Context, proofID string) ([]Addendum, error)
}

// Recorder receives the upgrader's metrics; MetricsRecorder is the Prometheus one.
type Recorder interface {
	Appended(chain uint64, level Level)
	BuildFailed(chain uint64, code string)
	Pending(chain uint64, reached Level)
	ChainBroken(chain uint64)
	LegsAt(chain uint64, level Level, n int)
	Pass(d time.Duration, finished time.Time)
}

// StatusRecorder is the optional half of a Recorder that counts builder status rows (certen_finality_status_total).
type StatusRecorder interface {
	Status(chain uint64, target Level, state string)
	StatusWriteFailed(chain uint64)
}

// HoldRecorder is the optional half of a Recorder that counts the asks the upgrader HELD instead of failing: a state of the
// environment class (state_class.go), such as a recorded capture gap, which is no failure of the leg and so is not in BuildFailed.
type HoldRecorder interface {
	BuildHeld(chain uint64, code string)
}

// GapRecorder is the optional half of a Recorder that reports the legs the upgrader holds back for want of evidence, so that
// "quiet" is a number someone can alert on and not an absence.
type GapRecorder interface {
	// LegsWithoutSettlement is the number of legs of the chain whose newest bundle holds no execution proof (quiet, not failed).
	LegsWithoutSettlement(chain uint64, n int)
	// UnrecordedSettlements is the number of legs attempted in the last pass whose evidence was served while the proof row has
	// no settlement_tx_hash or settlement_block_number yet.
	UnrecordedSettlements(n int)
	// LegsWithoutProver is the number of listed legs of a chain for which no prover is registered (counted as no_prover, not attempted).
	LegsWithoutProver(chain uint64, n int)
}

// MetricsRecorder reports to pkg/metrics (the series are listed in pkg/metrics/finality_metrics.go).
type MetricsRecorder struct{}

func (MetricsRecorder) Appended(chain uint64, l Level) {
	metrics.IncFinalityAppended(chain, l.String())
}
func (MetricsRecorder) BuildFailed(chain uint64, c string) { metrics.IncFinalityBuildFailure(chain, c) }
func (MetricsRecorder) BuildHeld(chain uint64, c string)   { metrics.IncFinalityBuildHeld(chain, c) }
func (MetricsRecorder) Pending(chain uint64, l Level)      { metrics.IncFinalityPending(chain, l.String()) }
func (MetricsRecorder) ChainBroken(chain uint64)           { metrics.IncFinalityChainBroken(chain) }
func (MetricsRecorder) LegsAt(chain uint64, l Level, n int) {
	metrics.SetFinalityLegs(chain, l.String(), n)
}
func (MetricsRecorder) Pass(d time.Duration, t time.Time) { metrics.ObserveFinalityPass(d, t) }
func (MetricsRecorder) Status(chain uint64, target Level, state string) {
	metrics.IncFinalityStatus(chain, target.String(), state)
}
func (MetricsRecorder) StatusWriteFailed(chain uint64) { metrics.IncFinalityStatusWriteFailure(chain) }

// MinPoll is the floor of every polling interval of the upgrader: a configured value below it is raised to it, so no
// configuration makes the worker a tight loop (V2_SPEC_S7 8.3).
const MinPoll = time.Second

// UpgraderConfig bounds the worker. Zero values take the defaults.
type UpgraderConfig struct {
	Concurrency  int           // legs processed at once (default 4)
	Interval     time.Duration // between passes (default 60s, at least MinPoll)
	PageSize     int           // legs listed per source call (default 200)
	BuildTimeout time.Duration // one prover's Build or one verified Append (default 5m); a call that ignores its context is abandoned at this deadline
	// PendingRetry is the bounded polling interval of a level whose prover states NO eta (default 2m, at least MinPoll): the
	// V2_SPEC_S7 8.3 constant that keeps such a level from being polled in a tight loop. A level WITH an eta is not asked
	// before it, whatever this value is.
	PendingRetry time.Duration
	// HeaderRetry is how often a leg whose stored execution proof has no block header is read again (default 10m, at least MinPoll): the
	// header is reconstructed in the background (pkg/finality/legacyhdr) and kept in the capture store, and a bundle that was examined
	// without one is NOT remembered against its bundle id (as a bundle without an execution proof is), because the row can appear
	// without the bundle changing.
	HeaderRetry  time.Duration
	FailureRetry time.Duration // next ask of a level after its FIRST named build failure or refusal (default 5m, at least MinPoll)
	// MaxFailureRetry caps the exponential back-off of a (leg, level) that keeps failing (default 6h): the n-th consecutive failure
	// waits FailureRetry*2^(n-1), never more than this. A leg whose evidence cannot be built inside BuildTimeout (RB12-F1) is asked
	// ever less often and its status row says when it is asked next.
	MaxFailureRetry time.Duration
	// SuspectSlots bounds how many of the Concurrency slots legs with a failed earlier attempt (suspects) may hold at once (default
	// Concurrency/2, at least 1), so a backlog of legs that time out can never take every slot from a leg that has not failed.
	SuspectSlots int
	// Memory is the per-process budget of the builders' in-flight working sets (EnvMemoryBudget; default DefaultMemoryBudget). Every build
	// runs under it: a reservation it cannot cover is the named state finality_memory_budget_exceeded. New attempts also wait while the
	// Go heap in use is above HeapGate(budget) (a pass-level state, logged and counted), so the process cannot be driven to the host's
	// OOM killer by legs it has not started yet.
	Memory *MemoryBudget
	// GaugeEvery is how often the memory gauges (heap in use, budget, reserved) are refreshed between passes (default 5s): a pass lasts as
	// long as its slowest leg, and an alert on the heap must not wait for it.
	GaugeEvery time.Duration
	// HeapInUse reads the Go heap in use (default: runtime.MemStats.HeapInuse, sampled at most once a second); GC is run (default
	// runtime.GC) once before a pass is held back, because the figure may be garbage that has not been collected. Tests replace both.
	HeapInUse   func() uint64
	GC          func()
	BrokenRetry time.Duration // next attempt after a stored chain failed verification (default 1h, at least MinPoll)
	// StoreTimeout bounds every call to the leg source, the addendum store's reads and the status store; a call that ignores
	// its context is abandoned at the deadline (default 30s), so a hung database stalls neither the pass nor shutdown.
	StoreTimeout time.Duration
	// Status receives the builder status rows (V2_SPEC_S7 2.7: pending / unavailable / refused / not applicable / verified,
	// each with the level reached, the next level and the eta). Nil keeps the status in logs and metrics only.
	Status BuilderStatusStore
	// DisabledChains are the chains whose per-chain switch is off: their legs are not loaded or attempted, announced once as
	// the named state finality_upgrader_disabled. Launch fills it from CERTEN_FINALITY_CHAIN_<id>_ENABLED when it is nil.
	DisabledChains map[uint64]bool
	// DisabledReasons names why a chain in DisabledChains is off when the cause is not its CERTEN_FINALITY_CHAIN_<id>_ENABLED
	// switch: a missing provider setting (the runtime wiring, RB11-B2B2b) is announced with its own finality_upgrader_disabled
	// state naming that setting. A chain without an entry is announced as its switch (ChainSwitchState).
	DisabledReasons map[uint64]*StateError
	Logf            func(format string, args ...any)
	Now             func() time.Time
	Jitter          func(time.Duration) time.Duration // spreads retries across validators that share one database
	Recorder        Recorder
}

func (c UpgraderConfig) withDefaults() UpgraderConfig {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.PageSize <= 0 {
		c.PageSize = 200
	}
	def(&c.Interval, 60*time.Second)
	def(&c.BuildTimeout, 5*time.Minute)
	def(&c.StoreTimeout, 30*time.Second)
	def(&c.PendingRetry, 2*time.Minute)
	def(&c.HeaderRetry, 10*time.Minute)
	def(&c.FailureRetry, 5*time.Minute)
	def(&c.BrokenRetry, time.Hour)
	def(&c.MaxFailureRetry, 6*time.Hour)
	def(&c.GaugeEvery, 5*time.Second)
	if c.Memory == nil {
		c.Memory = NewMemoryBudget(DefaultMemoryBudget)
	}
	if c.HeapInUse == nil {
		hs := &heapSampler{every: time.Second}
		c.HeapInUse = hs.read
		if c.GC == nil {
			c.GC = func() { runtime.GC(); hs.reset() }
		}
	}
	if c.GC == nil {
		c.GC = runtime.GC
	}
	if c.SuspectSlots <= 0 {
		c.SuspectSlots = c.Concurrency / 2
	}
	if c.SuspectSlots < 1 {
		c.SuspectSlots = 1
	}
	if c.SuspectSlots > c.Concurrency {
		c.SuspectSlots = c.Concurrency
	}
	for _, d := range []*time.Duration{&c.Interval, &c.PendingRetry, &c.HeaderRetry, &c.FailureRetry, &c.BrokenRetry} {
		if *d < MinPoll {
			*d = MinPoll
		}
	}
	if c.MaxFailureRetry < c.FailureRetry {
		c.MaxFailureRetry = c.FailureRetry
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	// no line the worker logs carries a credential: provider and transport text reaches these lines through error values, and the
	// formatted line is redacted as a whole (pkg/ethrpc, the one sanitiser)
	c.Logf = ethrpc.RedactingLogf(c.Logf)
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Jitter == nil {
		c.Jitter = func(d time.Duration) time.Duration {
			if d <= 0 {
				return d
			}
			return d + time.Duration(rand.Int63n(int64(d)/5+1))
		}
	}
	if c.Recorder == nil {
		c.Recorder = MetricsRecorder{}
	}
	return c
}

// Upgrader is the background worker that appends the strongest finality level now buildable to each settled leg's addendum
// chain and re-schedules the leg until its chain reaches the chain's top level. It runs beside settlement, attestation and
// write-back and shares nothing with them: it reads stored proofs, calls provers under deadlines, and appends to its own
// table. Nothing it does can delay or fail a settlement, an attestation or a write-back, and every failure of its own is a
// named state in a log line, a metric and a builder status row.
//
// Scheduling (V2_SPEC_S7 8.3): each (leg, level) has its own earliest next ask. A level whose prover stated an eta is not
// asked before the eta (jitter only adds time); a level with no eta is asked at PendingRetry, a bounded interval that is
// never below MinPoll. A leg that holds one level while waiting for another is therefore not asked about the waiting level
// each time the other level's schedule falls due.
type Upgrader struct {
	src   LegSource
	store AddendumStore
	reg   *Registry
	pins  *Pins
	cfg   UpgraderConfig

	mu          sync.Mutex
	next        map[string]time.Time   // proof id -> earliest next attempt of any level
	levelAt     map[levelKey]time.Time // (proof id, target level) -> earliest next ask of the provers for that level
	disabled    map[uint64]bool        // chains announced as switched off
	complete    map[string]Level       // proof id -> level it completed at (skipped from now on)
	stand       map[string]legStand    // proof id -> where its chain stood at the last attempt, for the gauges
	noProver    map[uint64]bool        // chains already announced as having no registered prover
	noComponent *bundleMemo            // proofs whose listed bundle was examined and holds no execution proof (bounded by noComponentMemoCap)
	quiet       map[string]uint64      // proof id -> chain, for the legs that are quiet because their bundle holds no execution proof
	unrecorded  map[string]uint64      // proof id -> chain, for the legs whose settlement evidence was last served before the proof row recorded the settlement
	noProverAt  map[uint64]bool        // chains whose no-prover gauge is currently non-zero (reset when they drop out)
	fails       map[levelKey]int       // (proof id, level) -> consecutive failed asks (the back-off exponent); a leg with any is a suspect
	heldAge     map[levelKey]uint64    // (proof id, level) -> the memory-budget age of a build that was held (refused after its wait): its next attempt keeps it (RB12-GO-INT D3)
	inflight    map[string]bool        // proof ids whose attempt is running (a suspect's attempt outlives the pass that started it)
	late        PassReport             // results of detached attempts that finished after their pass returned, merged into the next report

	slots   chan struct{} // the Concurrency slots, shared by every pass
	suspect chan struct{} // the SuspectSlots a suspect must also hold
	bg      sync.WaitGroup

	gcAt     time.Time // when the memory gate last collected
	heapHigh bool      // whether the heap in use was at or above half of the gate at the last pass

	// the counts Run last announced (Run is the only writer)
	lastNoSettlement, lastUnrecorded int
}

type levelKey struct {
	id    string
	level Level
}

type legStand struct {
	chain uint64
	level Level
}

// NewUpgrader builds the worker; it starts nothing.
func NewUpgrader(src LegSource, store AddendumStore, reg *Registry, pins *Pins, cfg UpgraderConfig) (*Upgrader, error) {
	if src == nil || store == nil || reg == nil {
		return nil, errors.New("finality: an upgrader needs a leg source, an addendum store and a registry")
	}
	c := cfg.withDefaults()
	return &Upgrader{
		src: src, store: store, reg: reg, pins: pins, cfg: c,
		slots: make(chan struct{}, c.Concurrency), suspect: make(chan struct{}, c.SuspectSlots),
		next: map[string]time.Time{}, levelAt: map[levelKey]time.Time{}, disabled: map[uint64]bool{},
		complete: map[string]Level{}, stand: map[string]legStand{}, noProver: map[uint64]bool{},
		noComponent: newBundleMemo(noComponentMemoCap), quiet: map[string]uint64{}, unrecorded: map[string]uint64{}, noProverAt: map[uint64]bool{},
		fails: map[levelKey]int{}, heldAge: map[levelKey]uint64{}, inflight: map[string]bool{},
	}, nil
}

// PassReport counts what one pass did.
type PassReport struct {
	Listed       int // legs the source returned
	NotDue       int // skipped: scheduled for later
	Complete     int // legs at the top level of their chain (not attempted)
	Attempts     int
	Appended     int // addenda appended
	Pending      int // attempts that ended in finality_pending
	Failed       int // attempts that ended in another named state
	Broken       int // legs whose stored chain failed verification (nothing appended)
	Conflict     int // appends another validator won
	NoProver     int // legs of a chain with no registered prover: not loaded, not verified, not scheduled (logged once per chain)
	Disabled     int // legs of a chain whose per-chain switch is off (finality_upgrader_disabled, logged once per chain)
	Unusable     int // legs whose L6 evidence could not be loaded
	NoSettlement int // legs whose L6 evidence is unavailable (finality_included_unavailable): not a failure, not logged per leg; a bundle with no execution proof is not read again until the proof has a newer bundle, one whose execution proof lacks only its block header is read again every HeaderRetry
	Unrecorded   int // attempted legs whose settlement evidence was served while the proof row has no settlement_tx_hash or settlement_block_number yet
	Deferred     int // suspect legs (an earlier ask failed) left for the next pass because every suspect slot was taken
	MemoryHeld   int // due legs not started because the heap in use was above the memory gate (finality_memory_budget_exceeded, what=attempt)
	BuildHeld    int // attempts whose build the environment could not serve now - the memory budget even after waiting for a release (finality_memory_budget_exceeded), a recorded capture gap (l1_capture_gap), see state_class.go: holds, not failures
	InFlight     int // legs skipped because an attempt started by an earlier pass is still running
	// SourceErr is a failure listing legs (the pass ended early).
	SourceErr error
}

// Run passes every Interval until ctx is cancelled, and returns when the pass in flight has stopped.
func (u *Upgrader) Run(ctx context.Context) {
	u.publishMemory(0) // the budget and heap gauges exist from the start, not from the end of the first pass
	go u.publishMemoryEvery(ctx)
	t := time.NewTimer(0)
	defer t.Stop()
	defer u.bg.Wait() // the attempts a pass detached stop with ctx (each is bounded by BuildTimeout and by ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rep := u.runPass(ctx, true)
		if rep.SourceErr != nil && ctx.Err() == nil {
			u.cfg.Logf("[FINALITY] pass could not list settled legs: %v", rep.SourceErr)
		}
		if rep.Appended > 0 || rep.Failed > 0 || rep.Broken > 0 || rep.Unusable > 0 {
			u.cfg.Logf("[FINALITY] pass: listed=%d attempts=%d appended=%d pending=%d failed=%d broken=%d conflict=%d unusable=%d complete=%d no_settlement=%d unrecorded=%d no_prover=%d deferred=%d in_flight=%d memory_held=%d build_held=%d heap_in_use=%d",
				rep.Listed, rep.Attempts, rep.Appended, rep.Pending, rep.Failed, rep.Broken, rep.Conflict, rep.Unusable, rep.Complete, rep.NoSettlement, rep.Unrecorded, rep.NoProver, rep.Deferred, rep.InFlight, rep.MemoryHeld, rep.BuildHeld, u.cfg.HeapInUse())
		}
		u.announceGaps(rep)
		t.Reset(u.cfg.Interval)
	}
}

// publishMemoryEvery keeps the memory gauges current on a ticker of its own until ctx ends (RB12-F12: they were written only at the end of
// a pass and read 0 for as long as a pass lasted).
func (u *Upgrader) publishMemoryEvery(ctx context.Context) {
	t := time.NewTicker(u.cfg.GaugeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.publishMemory(0)
		}
	}
}

// RunOnce makes one pass over the settled legs and returns when every attempt it started has finished. It honours ctx: when it
// is cancelled no new leg starts and the pass returns as soon as the legs in flight have returned (each is bounded by BuildTimeout,
// StoreTimeout and by ctx).
func (u *Upgrader) RunOnce(ctx context.Context) PassReport { return u.runPass(ctx, false) }

// runPass is one pass. With detach set (the Run loop), an attempt on a SUSPECT leg (an earlier ask of it failed or timed out) is not
// waited for: it keeps its slots after the pass returns, the next pass skips that leg (InFlight) and lists the legs that appeared
// meanwhile, so a leg whose evidence cannot be built inside BuildTimeout (RB12-F1) delays no other leg by more than the interval.
// A suspect never takes more than SuspectSlots of the Concurrency slots (it is left for the next pass otherwise: Deferred), and the
// legs are visited newest first, so a leg that has not failed always finds a slot ahead of the older legs behind it.
func (u *Upgrader) runPass(ctx context.Context, detach bool) PassReport {
	start := u.cfg.Now()
	ctx = WithMemoryBudget(ctx, u.cfg.Memory) // every build of the pass reserves what it holds against the process budget
	var rep PassReport
	var mu sync.Mutex
	var wg sync.WaitGroup
	listed := map[string]bool{}
	noProver := map[uint64]int{}
	u.mergeLate(&rep)

	after := ""
page:
	for ctx.Err() == nil {
		refs, err := bounded(ctx, u.cfg.StoreTimeout, 0, "listing the settled legs", func(c context.Context) ([]LegRef, error) {
			return u.src.SettledLegs(c, after, u.cfg.PageSize)
		})
		if err != nil {
			rep.SourceErr = err
			break
		}
		if len(refs) == 0 {
			break
		}
		after = refs[len(refs)-1].ProofID
		for _, ref := range refs {
			rep.Listed++
			listed[ref.ProofID] = true
			switch {
			case u.cfg.DisabledChains[ref.Chain]:
				rep.Disabled++
				u.announceDisabled(ref.Chain)
				continue
			case ref.Chain != 0 && len(u.reg.Provers(ref.Chain)) == 0:
				// nothing can be built for this chain until a prover is registered: its L6 evidence is not reloaded and
				// re-verified on every retry. Counted in every pass and announced once per chain.
				rep.NoProver++
				noProver[ref.Chain]++
				u.announceNoProver(ref.Chain)
				continue
			case u.isComplete(ref.ProofID):
				rep.Complete++
				continue
			case u.examinedWithoutComponent(ref):
				// this very bundle was read and holds no execution proof: it is not fetched again until the proof has a newer one
				mu.Lock()
				rep.NoSettlement++
				mu.Unlock()
				continue
			case !u.due(ref.ProofID):
				rep.NotDue++
				continue
			case u.running(ref.ProofID):
				rep.InFlight++
				continue
			case u.heapOver():
				rep.MemoryHeld++ // the leg stays due; it is asked when the heap has come down
				metrics.IncFinalityMemoryRefused(ref.Chain, "attempt")
				continue
			}
			suspect := u.isSuspect(ref.ProofID)
			if suspect {
				select {
				case u.suspect <- struct{}{}:
				default:
					rep.Deferred++ // every suspect slot is taken: the leg stays due and is asked in a later pass
					continue
				}
			}
			select {
			case u.slots <- struct{}{}:
			case <-ctx.Done():
				if suspect {
					<-u.suspect
				}
				break page
			}
			u.setRunning(ref.ProofID, true)
			rep.Attempts++
			run := func(ref LegRef, suspect bool) legResult {
				res := u.upgradeLeg(ctx, ref)
				u.setRunning(ref.ProofID, false)
				<-u.slots
				if suspect {
					<-u.suspect
				}
				return res
			}
			if suspect && detach {
				u.bg.Add(1)
				go func(ref LegRef) {
					defer u.bg.Done()
					res := run(ref, true)
					u.mu.Lock()
					addResult(&u.late, res)
					u.mu.Unlock()
				}(ref)
				continue
			}
			wg.Add(1)
			go func(ref LegRef, suspect bool) {
				defer wg.Done()
				res := run(ref, suspect)
				mu.Lock()
				addResult(&rep, res)
				mu.Unlock()
			}(ref, suspect)
		}
		if len(refs) < u.cfg.PageSize {
			break
		}
	}
	wg.Wait()
	complete := rep.SourceErr == nil && ctx.Err() == nil
	if complete {
		u.forgetUnlisted(listed)
	}
	u.mu.Lock()
	rep.Unrecorded = len(u.unrecorded)
	u.mu.Unlock()
	u.publishGauges()
	u.publishMemory(rep.MemoryHeld)
	if g, ok := u.cfg.Recorder.(GapRecorder); ok {
		g.UnrecordedSettlements(rep.Unrecorded)
		if complete {
			u.publishNoProver(g, noProver)
		}
	}
	u.cfg.Recorder.Pass(u.cfg.Now().Sub(start), u.cfg.Now())
	return rep
}

// heapSampler reads runtime.MemStats.HeapInuse at most once per interval (ReadMemStats stops the world).
type heapSampler struct {
	every time.Duration
	mu    sync.Mutex
	at    time.Time
	last  uint64
}

func (h *heapSampler) read() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now := time.Now(); h.at.IsZero() || now.Sub(h.at) >= h.every {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		h.last, h.at = m.HeapInuse, now
	}
	return h.last
}

func (h *heapSampler) reset() {
	h.mu.Lock()
	h.at = time.Time{}
	h.mu.Unlock()
}

// heapOver reports whether the heap in use is above the memory gate (twice the budget). Before holding legs back it collects (at most
// once a second) and reads again, because what is counted may be garbage.
func (u *Upgrader) heapOver() bool {
	gate := HeapGate(u.cfg.Memory.Limit())
	if u.cfg.HeapInUse() <= gate {
		return false
	}
	u.mu.Lock()
	due := u.cfg.Now().Sub(u.gcAt) >= MinPoll
	if due {
		u.gcAt = u.cfg.Now()
	}
	u.mu.Unlock()
	if !due {
		return true
	}
	u.cfg.GC()
	return u.cfg.HeapInUse() > gate
}

// publishMemory reports the heap in use, the budget and what is reserved to the metrics. It logs only when something is to be seen:
// attempts were held back (the named state finality_memory_budget_exceeded, what=attempt), or the heap crossed half of the gate in
// either direction. A routine pass with a small heap stays quiet; the figure is in the pass summary line and in the gauge.
func (u *Upgrader) publishMemory(held int) {
	heap := uint64(u.cfg.HeapInUse())
	budget, used := u.cfg.Memory.Limit(), u.cfg.Memory.Used()
	metrics.SetFinalityHeap(heap, budget, used)
	high := heap >= HeapGate(budget)/2
	u.mu.Lock()
	changed := high != u.heapHigh
	u.heapHigh = high
	u.mu.Unlock()
	switch {
	case held > 0:
		u.cfg.Logf("[FINALITY] %s{what=attempt,heap_in_use=%d,gate=%d,budget=%d,reserved=%d}: %d due legs were not started and stay due",
			CodeMemoryBudget, heap, HeapGate(budget), budget, used, held)
	case changed:
		u.cfg.Logf("[FINALITY] memory: heap_in_use=%d reserved=%d budget=%d gate=%d high=%t", heap, used, budget, HeapGate(budget), high)
	}
}

// addResult folds one attempt's outcome into a report (Attempts is counted when the attempt starts).
func addResult(rep *PassReport, res legResult) {
	rep.Appended += res.appended
	rep.Pending += b2i(res.pending != nil)
	rep.Failed += b2i(res.failed)
	rep.BuildHeld += b2i(res.held)
	rep.Broken += b2i(res.broken)
	rep.Conflict += b2i(res.conflict)
	rep.Unusable += b2i(res.unusable)
	rep.NoSettlement += b2i(res.noSettlement)
}

// mergeLate adds the outcomes of attempts that finished after the pass which started them had returned.
func (u *Upgrader) mergeLate(rep *PassReport) {
	u.mu.Lock()
	defer u.mu.Unlock()
	l := u.late
	u.late = PassReport{}
	rep.Appended += l.Appended
	rep.Pending += l.Pending
	rep.Failed += l.Failed
	rep.BuildHeld += l.BuildHeld
	rep.Broken += l.Broken
	rep.Conflict += l.Conflict
	rep.Unusable += l.Unusable
	rep.NoSettlement += l.NoSettlement
}

func (u *Upgrader) running(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.inflight[id]
}

func (u *Upgrader) setRunning(id string, on bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if on {
		u.inflight[id] = true
		return
	}
	delete(u.inflight, id)
}

// isSuspect reports whether an earlier ask of the leg failed (and no later ask has succeeded or stated a pending).
func (u *Upgrader) isSuspect(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, l := range Levels {
		if u.fails[levelKey{id, l}] > 0 {
			return true
		}
	}
	return false
}

// failDelay is the wait after the next failure of (leg, level): FailureRetry doubled once per earlier consecutive failure, never
// above MaxFailureRetry. attempt is that failure's ordinal (1 for the first). Nothing is recorded until commitFail.
func (u *Upgrader) failDelay(id string, target Level) (wait time.Duration, attempt int) {
	u.mu.Lock()
	n := u.fails[levelKey{id, target}]
	u.mu.Unlock()
	wait = u.cfg.FailureRetry
	for i := 0; i < n && wait < u.cfg.MaxFailureRetry; i++ {
		wait *= 2
	}
	if wait > u.cfg.MaxFailureRetry {
		wait = u.cfg.MaxFailureRetry
	}
	return wait, n + 1
}

// commitFail records the outcome of one ask of (leg, level): a failure raises the back-off exponent, anything else clears it.
func (u *Upgrader) commitFail(id string, target Level, failed bool, attempt int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if failed {
		u.fails[levelKey{id, target}] = attempt
		return
	}
	delete(u.fails, levelKey{id, target})
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// bounded runs fn under a deadline d and abandons it when the deadline (or ctx) ends first: a store or a source that ignores
// its context can stall the one goroutine that waits for it and nothing else. A panic inside fn is recovered into the named
// finality_prover_panicked state; an abandoned call is the named finality_build_timeout. chain is 0 for a call that is about no
// chain.
func bounded[T any](ctx context.Context, d time.Duration, chain uint64, what string, fn func(context.Context) (T, error)) (T, error) {
	bctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	type out struct {
		v   T
		err error
	}
	ch := make(chan out, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				var zero T
				ch <- out{zero, NewState(CodePanic, "chain", chain, "panic", fmt.Sprint(r))}
			}
		}()
		v, err := fn(bctx)
		ch <- out{v, err}
	}()
	select {
	case o := <-ch:
		return o.v, o.err
	case <-bctx.Done():
		var zero T
		return zero, NewState(CodeBuildTimeout, "chain", chain, "after", d, "cause", what+": "+bctx.Err().Error())
	}
}

func (u *Upgrader) announceNoProver(chain uint64) {
	u.mu.Lock()
	seen := u.noProver[chain]
	u.noProver[chain] = true
	u.mu.Unlock()
	if !seen {
		u.cfg.Logf("[FINALITY] chain %d has no registered prover: its legs are counted as no_prover and are not loaded or attempted until one is registered", chain)
	}
}

// announceDisabled logs the named state finality_upgrader_disabled once per switched-off chain.
func (u *Upgrader) announceDisabled(chain uint64) {
	u.mu.Lock()
	seen := u.disabled[chain]
	u.disabled[chain] = true
	u.mu.Unlock()
	if !seen {
		AnnounceDisabled(u.cfg.Logf, chain, u.cfg.DisabledReasons[chain])
	}
}

// AnnounceDisabled logs the named state finality_upgrader_disabled of a switched-off chain (reason when given, else the chain's
// CERTEN_FINALITY_CHAIN_<id>_ENABLED switch), counts it and records it for the health endpoint. Callers announce once per chain.
func AnnounceDisabled(logf func(format string, args ...any), chain uint64, reason *StateError) {
	if reason == nil {
		reason = ChainSwitchState(chain)
	}
	env, _ := reason.Fields["env"].(string)
	logf("[FINALITY] chain %d upgrader DISABLED: %s", chain, reason.Error())
	metrics.IncFinalityUpgraderDisabled(chain, env)
	metrics.SetFinalityChainDisabledReason(chain, reason.Error())
}

func (u *Upgrader) isComplete(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok := u.complete[id]
	return ok
}

func (u *Upgrader) due(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	at, ok := u.next[id]
	return !ok || !u.cfg.Now().Before(at)
}

// levelDue reports whether the provers may be asked about target for the leg now: the eta rule of V2_SPEC_S7 8.3.
func (u *Upgrader) levelDue(id string, target Level) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	at, ok := u.levelAt[levelKey{id, target}]
	return !ok || !u.cfg.Now().Before(at)
}

// scheduleLevel sets the earliest next ask of one level to now+after (jitter only adds time).
func (u *Upgrader) scheduleLevel(id string, target Level, after time.Duration) time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	at := u.cfg.Now().Add(u.cfg.Jitter(after))
	u.levelAt[levelKey{id, target}] = at
	return at
}

// scheduleLeg sets the leg's next attempt to the earliest next ask over the levels it still lacks; a missing level with no
// schedule of its own is asked again at PendingRetry.
func (u *Upgrader) scheduleLeg(id string, missing []Level) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var at time.Time
	for _, l := range missing {
		t, ok := u.levelAt[levelKey{id, l}]
		if !ok {
			t = u.cfg.Now().Add(u.cfg.Jitter(u.cfg.PendingRetry))
			u.levelAt[levelKey{id, l}] = t
		}
		if at.IsZero() || t.Before(at) {
			at = t
		}
	}
	if !at.IsZero() {
		u.next[id] = at
	}
}

// scheduleBoth sets one schedule for the leg and every missing level (a stored chain that is broken, a settlement that cannot
// be loaded): nothing is asked of any level until it falls due.
func (u *Upgrader) scheduleBoth(id string, after time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.next[id] = u.cfg.Now().Add(u.cfg.Jitter(after))
}

func (u *Upgrader) record(id string, chain uint64, level Level, done bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stand[id] = legStand{chain, level}
	delete(u.quiet, id)
	u.noComponent.forget(id)
	if done {
		u.complete[id] = level
		delete(u.next, id)
		for _, l := range Levels {
			delete(u.levelAt, levelKey{id, l})
			delete(u.fails, levelKey{id, l})
		}
	}
}

// publishGauges sets certen_finality_legs for every profiled chain and level from where each known leg stands.
func (u *Upgrader) publishGauges() {
	u.mu.Lock()
	counts := map[uint64]map[Level]int{}
	for _, s := range u.stand {
		if counts[s.chain] == nil {
			counts[s.chain] = map[Level]int{}
		}
		counts[s.chain][s.level]++
	}
	quiet := map[uint64]int{}
	for _, chain := range u.quiet {
		quiet[chain]++
	}
	u.mu.Unlock()
	for _, chain := range u.reg.Chains() {
		for _, l := range append([]Level{LevelNone}, Levels...) {
			u.cfg.Recorder.LegsAt(chain, l, counts[chain][l])
		}
		if g, ok := u.cfg.Recorder.(GapRecorder); ok {
			g.LegsWithoutSettlement(chain, quiet[chain])
		}
	}
}

type legResult struct {
	appended     int
	pending      *PendingState
	failed       bool
	held         bool // a build was held by the environment (the process memory budget, a recorded capture gap): not a failure of the leg
	broken       bool
	conflict     bool
	unusable     bool
	noSettlement bool
}

// storedOffered are the stored levels (l1_posted, finalized) the chain's profile offers, ascending.
func storedOffered(p ChainProfile) []Level {
	var out []Level
	for _, l := range p.Levels {
		if l.Stored() {
			out = append(out, l)
		}
	}
	return out
}

// putStatus records one builder status row (V2_SPEC_S7 2.7) and counts it. A status that cannot be written is logged and
// counted and never fails or delays the leg: the status table is not authoritative and the next pass writes it again.
func (u *Upgrader) putStatus(ctx context.Context, st BuilderStatus) {
	state := string(st.Class)
	if st.State != nil {
		state = st.State.Code
	}
	if sr, ok := u.cfg.Recorder.(StatusRecorder); ok {
		sr.Status(st.Chain, st.TargetLevel, state)
	}
	if u.cfg.Status == nil {
		return
	}
	st.JudgedAt = u.cfg.Now()
	st = st.WithPins(u.pins) // every row names the pins this builder judged under
	_, err := bounded(ctx, u.cfg.StoreTimeout, st.Chain, "writing the builder status", func(c context.Context) (struct{}, error) {
		return struct{}{}, u.cfg.Status.UpsertStatus(c, st)
	})
	if err != nil && ctx.Err() == nil {
		if sr, ok := u.cfg.Recorder.(StatusRecorder); ok {
			sr.StatusWriteFailed(st.Chain)
		}
		u.cfg.Logf("[FINALITY] leg %s chain %d: the %s status row was not written: %v", st.ProofID, st.Chain, st.TargetLevel, err)
	}
}

// upgradeLeg appends every stored level the leg does not yet hold that a prover can build and the registered Kind confirms
// inside the store's locked transaction (any order, at most one addendum per level, V2_SPEC_S7 R1) and schedules each level's
// next ask. D0 is the LegBinding of the leg's Settlement block, recomputed on every pass and again inside Append; a stored chain
// that does not verify against it is never extended.
func (u *Upgrader) upgradeLeg(ctx context.Context, ref LegRef) (res legResult) {
	logf := u.cfg.Logf
	defer func() {
		if r := recover(); r != nil {
			res.failed = true
			u.cfg.Recorder.BuildFailed(ref.Chain, CodePanic)
			logf("[FINALITY] leg %s chain %d: %s: %v", ref.ProofID, ref.Chain, CodePanic, r)
			u.scheduleBoth(ref.ProofID, u.cfg.FailureRetry)
		}
	}()
	if ref.Chain == 0 {
		return u.upgradeChainless(ctx, ref)
	}
	profile, err := u.reg.Profile(ref.Chain)
	if err != nil {
		res.failed = true
		u.cfg.Recorder.BuildFailed(ref.Chain, codeOf(err))
		logf("[FINALITY] leg %s: %v", ref.ProofID, err)
		u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
		return res
	}
	proofID, err := ParseProofID(ref.ProofID)
	if err != nil {
		res.failed = true
		u.cfg.Recorder.BuildFailed(ref.Chain, codeOf(err))
		logf("[FINALITY] leg %s: %v", ref.ProofID, err)
		u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
		return res
	}

	settlement, err := bounded(ctx, u.cfg.StoreTimeout, ref.Chain, "loading the leg's settlement", func(c context.Context) (Settlement, error) {
		return u.src.LegSettlement(c, ref)
	})
	if err != nil {
		if st, ok := AsNamed(err); ok && st.Code == CodeIncludedUnavailable {
			// The leg has no L6 evidence (yet): its bundle holds no execution proof, or one without its block header. Nothing is
			// wrong and nothing is judged, so this is neither counted as a failure nor logged per leg. A source that names its
			// bundles gets a bundle without an execution proof remembered, so it is not read again until the proof has a newer one
			// (a bundle without only its header is read again every HeaderRetry); a source that does not is asked again on the
			// pending schedule.
			res.noSettlement = true
			u.quietUnavailable(ref, st)
			return res
		}
		res.unusable = true
		u.cfg.Recorder.BuildFailed(ref.Chain, codeOf(err))
		logf("[FINALITY] leg %s chain %d: its L6 evidence cannot be used: %v", ref.ProofID, ref.Chain, err)
		u.setUnrecorded(ref, false)
		u.record(ref.ProofID, ref.Chain, LevelNone, false)
		u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
		return res
	}
	u.clearQuiet(ref.ProofID)
	u.setUnrecorded(ref, settlement.Unrecorded)
	// The leg's block is DERIVED from the verified L6 evidence (level 1): never taken from the source's Subject, which is a
	// stored claim. D0 is the binding of the derived block.
	block, err := DeriveIncluded(ref.Chain, settlement.Included)
	if err != nil {
		res.unusable = true
		u.cfg.Recorder.BuildFailed(ref.Chain, codeOf(err))
		logf("[FINALITY] leg %s chain %d: its L6 evidence cannot be used: %v", ref.ProofID, ref.Chain, err)
		u.setUnrecorded(ref, false)
		u.record(ref.ProofID, ref.Chain, LevelNone, false)
		u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
		return res
	}
	d0 := LegBindingOf(block)

	chain, err := bounded(ctx, u.cfg.StoreTimeout, ref.Chain, "reading the stored addenda", func(c context.Context) ([]Addendum, error) {
		return u.store.Chain(c, ref.ProofID)
	})
	if err != nil {
		res.failed = true
		u.cfg.Recorder.BuildFailed(ref.Chain, "store_read")
		logf("[FINALITY] leg %s: reading its addenda: %v", ref.ProofID, err)
		u.scheduleBoth(ref.ProofID, u.cfg.FailureRetry)
		return res
	}
	if err := VerifyChain(d0, chain); err != nil {
		return u.brokenChain(ref, err)
	}
	if len(chain) > 0 && chain[0].Chain != ref.Chain {
		return u.brokenChain(ref, ChainBroken(1, CheckKind, "stored", chain[0].Chain, "settled_on", ref.Chain))
	}
	u.convergeStatus(ctx, ref, chain)
	have := LevelsOf(chain)
	current := Top(chain)
	var targets []Level
	for _, l := range storedOffered(profile) {
		if !have.Has(l) {
			targets = append(targets, l)
		}
	}
	if len(targets) == 0 {
		u.record(ref.ProofID, ref.Chain, current, true)
		return res
	}
	reached := func() Level { // the level the leg stands at: included is derived from the verified settlement
		if current < LevelIncluded {
			return LevelIncluded
		}
		return current
	}

	// For each missing level whose eta has passed, ask every prover that can still serve it; keep the earliest pending.
	for _, target := range targets {
		if !u.levelDue(ref.ProofID, target) {
			continue // the eta rule: not asked before the stated eta (or before PendingRetry when none was stated)
		}
		wait := time.Duration(-1)                                 // next ask of this level; <0 = the level was stored
		failWait, failAttempt := u.failDelay(ref.ProofID, target) // the back-off of this ask if it fails (RB12-F1)
		failed, held := false, false
		statusIsFailure := false // the status below is the verdict on a failed ask: a hold never replaces it
		var status *BuilderStatus
		for _, p := range u.reg.Provers(ref.Chain) {
			if c, ok := p.(Ceilinged); ok && c.Ceiling() < target {
				continue
			}
			add, pd, err := u.buildKeyed(ctx, levelKey{ref.ProofID, target}, p, settlement.Included, have, target)
			if ctx.Err() != nil {
				return res // cancelled: leave the schedule alone, nothing was judged
			}
			if err != nil {
				if st, ok := AsNamed(err); ok && st.Code == CodeNotApplicable {
					s := BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), nil, err, false, u.cfg.Now())
					status, statusIsFailure = &s, false
					wait = u.cfg.BrokenRetry
					continue // the chain does not have that level: nothing to build, nothing wrong
				}
				if st, ok := AsNamed(err); ok && IsEnvironment(st) {
					// The state is a fact about THIS process or its capture store, not a verdict on the leg (state_class.go): the process
					// memory budget could not cover the build even after waiting for another build to release (RB12-P0LIVE-FIX D2), or the
					// capture store has a recorded hole in the window of the leg, which the backfill closes (RB12-GO-INT F17). No failure
					// is counted, the back-off exponent is not advanced, the leg does not become a suspect, and it is asked again at the
					// bounded poll PendingRetry, so a leg whose hole was just closed is built within one retry interval. The status row
					// names the state with the time of the next ask.
					logf("[FINALITY] leg %s chain %d: build of %s held by the environment, %s (asked again at the bounded poll): %v", ref.ProofID, ref.Chain, target, st.Code, err)
					res.held, held = true, true
					if hr, ok := u.cfg.Recorder.(HoldRecorder); ok {
						hr.BuildHeld(ref.Chain, st.Code)
					}
					if status == nil || !statusIsFailure {
						var s BuilderStatus
						if st.Code == CodeMemoryBudget {
							s = HeldBuilderStatus(ref.ProofID, ref.Chain, target, reached(), st, u.cfg.Now())
						} else {
							s = BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), nil, err, false, u.cfg.Now())
						}
						status = &s
					}
					wait = minWait(wait, u.cfg.PendingRetry)
					continue
				}
				u.cfg.Recorder.BuildFailed(ref.Chain, codeOf(err))
				logf("[FINALITY] leg %s chain %d: build of %s refused: %v", ref.ProofID, ref.Chain, target, err)
				res.failed, failed = true, true
				s := BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), nil, err, false, u.cfg.Now())
				status, statusIsFailure = &s, true
				wait = minWait(wait, failWait)
				continue // a refusal claims no level
			}
			if pd != nil {
				if res.pending == nil {
					res.pending = pd
				}
				w := u.cfg.PendingRetry
				if !pd.ETA.IsZero() {
					w = pd.ETA.Sub(u.cfg.Now())
					if w < MinPoll {
						w = MinPoll
					}
				}
				s := BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), pd, nil, false, u.cfg.Now())
				if status == nil || status.Class != BuilderPending || w < wait || wait < 0 {
					status, statusIsFailure = &s, false
				}
				wait = minWait(wait, w)
			}
			if add == nil || add.Level != target {
				continue
			}
			// The store forms the link under the proof's lock, recomputes the chain under D0 of the settlement and stores the
			// addendum only if the registered Kind verifies the evidence (V2_SPEC_S7 2.4).
			req := AppendRequest{ProofID: proofID, Chain: ref.Chain, Settlement: settlement.Included, Level: add.Level, Kind: add.Kind,
				Evidence: add.Evidence, Registry: u.reg, Pins: u.pins}
			a, err := bounded(ctx, u.cfg.BuildTimeout, ref.Chain, "appending the verified addendum", func(c context.Context) (Addendum, error) {
				return u.store.Append(c, req)
			})
			if ctx.Err() != nil {
				return res
			}
			if err != nil {
				n, named := AsNamed(err)
				switch {
				case named && (n.Code == CodeAppendConflict || n.Code == CodeLevelAlreadyPresent):
					res.conflict = true // another validator appended first; the next pass reads its chain
					wait = minWait(wait, u.cfg.Interval)
				case named && n.Code != CodeBuildTimeout && n.Code != CodePanic:
					// the append of what the prover built was refused - by the registered Kind, the store's chain checks or the table's guard, the
					// state's code says which - and nothing was stored (the refused class)
					res.failed, failed = true, true
					u.cfg.Recorder.BuildFailed(ref.Chain, n.Code)
					logf("[FINALITY] leg %s chain %d: the append of the built %s evidence was refused (nothing stored): %v", ref.ProofID, ref.Chain, target, err)
					s := BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), nil, err, true, u.cfg.Now())
					status, statusIsFailure = &s, true
					wait = minWait(wait, failWait)
				default:
					res.failed, failed = true, true
					u.cfg.Recorder.BuildFailed(ref.Chain, "store_write")
					logf("[FINALITY] leg %s chain %d: appending the %s addendum: %v", ref.ProofID, ref.Chain, target, err)
					s := BuilderStatusOf(ref.ProofID, ref.Chain, target, reached(), nil, AtStage(StageAppend, err), false, u.cfg.Now())
					status, statusIsFailure = &s, true
					wait = minWait(wait, failWait)
				}
				continue
			}
			chain = append(chain, a)
			have = have.With(a.Level)
			if a.Level > current {
				current = a.Level
			}
			res.appended++
			u.cfg.Recorder.Appended(ref.Chain, a.Level)
			logf("[FINALITY] leg %s chain %d reached %s (addendum %d, kind %s)", ref.ProofID, ref.Chain, a.Level, a.Seq, a.Kind)
			v := VerifiedBuilderStatus(ref.ProofID, ref.Chain, a.Level, a.Seq, u.cfg.Now())
			status = &v
			wait = -1
			break // one addendum per level
		}
		if failed || !held { // a held build says nothing about the leg: its failure count stays as it was
			u.commitFail(ref.ProofID, target, failed, failAttempt)
		}
		var nextAt time.Time
		if wait >= 0 {
			nextAt = u.scheduleLevel(ref.ProofID, target, wait)
		}
		if status != nil {
			if status.Class == BuilderPending {
				u.cfg.Recorder.Pending(ref.Chain, current)
			}
			if failed && !nextAt.IsZero() && (status.Class == BuilderUnavailable || status.Class == BuilderRefused) {
				status.noteAttempt(failAttempt, nextAt)
			} else if held && !nextAt.IsZero() && status.State != nil && IsEnvironment(status.State) {
				if status.Class == BuilderPending {
					status.noteRetry(nextAt)
				} else {
					status.noteNextAttempt(nextAt)
				}
			}
			u.putStatus(ctx, *status)
		}
	}

	var missing []Level
	for _, l := range storedOffered(profile) {
		if !have.Has(l) {
			missing = append(missing, l)
		}
	}
	u.record(ref.ProofID, ref.Chain, current, len(missing) == 0)
	if len(missing) > 0 {
		u.scheduleLeg(ref.ProofID, missing)
	}
	return res
}

// minWait is the smaller of a and b, where a negative a means "no wait recorded yet".
func minWait(a, b time.Duration) time.Duration {
	if a < 0 || b < a {
		return b
	}
	return a
}

func (u *Upgrader) brokenChain(ref LegRef, err error) legResult {
	u.cfg.Recorder.ChainBroken(ref.Chain)
	u.cfg.Logf("[FINALITY] leg %s chain %d: its stored addendum chain does not verify and nothing is appended to it: %v", ref.ProofID, ref.Chain, err)
	u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
	return legResult{broken: true}
}

// build runs one prover under BuildTimeout and recovers its panic. A prover that ignores its context is abandoned at the
// deadline: the leg is reported as a named timeout and the worker moves on, so no prover can stall the pass.
func (u *Upgrader) build(ctx context.Context, p Prover, s *ethproof.Settlement, have LevelSet, target Level) (*Addendum, *PendingState, error) {
	var age uint64
	if budget := MemoryBudgetOf(ctx); budget != nil {
		age = budget.newAge()
	}
	return u.buildAged(ctx, age, p, s, have, target)
}

// buildKeyed is build for the attempt of one (leg, level): a build that was HELD by the memory budget (refused after its full wait) keeps its
// age for the next attempt of that leg and level, so a hold - which charges no back-off and is asked again at the bounded poll - does not
// queue behind every build that started in between (RB12-GO-INT D3). Any other outcome gives the age up.
func (u *Upgrader) buildKeyed(ctx context.Context, key levelKey, p Prover, s *ethproof.Settlement, have LevelSet, target Level) (*Addendum, *PendingState, error) {
	budget := MemoryBudgetOf(ctx)
	if budget == nil {
		return u.buildAged(ctx, 0, p, s, have, target)
	}
	u.mu.Lock()
	age := u.heldAge[key]
	u.mu.Unlock()
	if age == 0 {
		age = budget.newAge()
	}
	add, pd, err := u.buildAged(ctx, age, p, s, have, target)
	u.mu.Lock()
	if st, ok := AsNamed(err); ok && st.Code == CodeMemoryBudget && ctx.Err() == nil {
		if len(u.heldAge) >= 4096 {
			u.heldAge = map[levelKey]uint64{}
		}
		u.heldAge[key] = age
	} else {
		delete(u.heldAge, key)
	}
	u.mu.Unlock()
	return add, pd, err
}

// buildAged runs the build with the given place in the budget (0: no budget on ctx).
func (u *Upgrader) buildAged(ctx context.Context, age uint64, p Prover, s *ethproof.Settlement, have LevelSet, target Level) (*Addendum, *PendingState, error) {
	type out struct {
		add *Addendum
		pd  *PendingState
	}
	budget := MemoryBudgetOf(ctx)
	var deadline time.Time
	for {
		// Everything the prover reads through the generic row loaders is reserved against the process budget. The hold ends when the
		// PROVER RETURNS, not when the build is abandoned at BuildTimeout: a prover that ignores its context keeps running with what it has
		// read in memory, and the budget must go on counting it until it is really gone (RB12-P0LIVE-FIX F7). A reservation it makes
		// after its hold ended is refused by name, so it cannot read more.
		hold := newHold(ctx, p.Chain(), "build", age)
		o, err := bounded(WithHold(ctx, hold), u.cfg.BuildTimeout, p.Chain(), "building the evidence", func(c context.Context) (out, error) {
			defer hold.Release()
			add, pd, err := p.Build(c, s, have, target)
			return out{add, pd}, err
		})
		yielded, finished := hold.Yielded()
		if err == nil || !yielded || budget == nil {
			return o.add, o.pd, err
		}
		// The budget asked this build to give back what it held so that an older build could finish (RB12-P0LIVE-FIX D2): run it again
		// when another build has finished, within the budget's wait; if none does, the refusal stands and the leg is held.
		if st, ok := AsNamed(err); !ok || st.Code != CodeMemoryBudget {
			return o.add, o.pd, err
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(budget.Wait())
		}
		if !budget.waitFinished(ctx, finished, time.Until(deadline)) {
			return o.add, o.pd, err
		}
	}
}

func codeOf(err error) string {
	if n, ok := AsNamed(err); ok {
		return n.Code
	}
	return CodeBuilderError
}

// ---- the enable flags ----

// EnvEnabled switches the upgrader. Unset means ON; a value that is not a switch is refused by name (*envvar.Refusal) and the validator announces
// finality_upgrader_disabled{reason=switch_invalid}: the switch is not guessed on or off, and the validator keeps running.
const EnvEnabled = "CERTEN_FINALITY_UPGRADER_ENABLED"

// Enabled reads EnvEnabled (default on).
func Enabled() (bool, error) { return envvar.Bool(EnvEnabled, true) }

// ChainEnv is the per-chain switch of one chain: CERTEN_FINALITY_CHAIN_<chain id>_ENABLED (default on).
func ChainEnv(chain uint64) string { return fmt.Sprintf("CERTEN_FINALITY_CHAIN_%d_ENABLED", chain) }

// ChainSwitchState is the named state of a chain whose per-chain switch is off: finality_upgrader_disabled, naming the
// variable. Its legs keep the level they were stored at and its capture loops do not run.
func ChainSwitchState(chain uint64) *StateError {
	return NewState(CodeUpgraderDisabled, "env", ChainEnv(chain), "value", "false",
		"effect", fmt.Sprintf("no finality addenda are appended and nothing is captured for chain %d by this validator; its proofs stay at the level they were stored at", chain))
}

// DisabledChainsFromEnv reads every profiled chain's switch (default on). A value that is not a switch is an error naming the
// variable (*envvar.Refusal), so the start is refused by name (finality_upgrader_disabled{reason=switch_invalid}) rather than the chain silently
// left on or off.
func DisabledChainsFromEnv(chains []uint64) (map[uint64]bool, error) {
	off := map[uint64]bool{}
	for _, c := range chains {
		on, err := envvar.Bool(ChainEnv(c), true)
		if err != nil {
			return nil, err
		}
		if !on {
			off[c] = true
		}
	}
	return off, nil
}

// ConfigInvalidState is the named state of a finality runtime that was NOT started because a setting it parses was refused:
// finality_upgrader_disabled{reason: config_invalid, variable, entry, class}. entry is the position of the refused entry among the
// variable's non-blank entries (-1: the variable holds none) and class says what is wrong with it; the value itself is never part of
// the state, it may hold a credential (env is the variable too, value is the word invalid: the registry's required fields). The validator (consensus, attestation, settlement) is not affected; this validator appends no
// addenda and captures nothing until the variable is corrected and the process restarted.
func ConfigInvalidState(variable string, entry int, class string) *StateError {
	return NewState(CodeUpgraderDisabled, "reason", "config_invalid", "env", variable, "value", "invalid", "variable", variable, "entry", entry, "class", class,
		"effect", "the finality runtime was not started: no finality addenda are appended and nothing is captured by this validator until the variable is corrected and the process restarted; proofs stay at the level they were stored at; consensus, attestation and settlement are not affected")
}

// AnnounceUpgraderDisabled announces that the whole upgrader is off, in the one way every such state is announced: the log, the
// certen_finality_upgrader_enabled gauge, certen_finality_upgrader_disabled_total{chain="0",env} (env: the switch, or the refused
// variable of a config_invalid state) and the health block's upgrader_disabled_reason. The state carries no secret.
func AnnounceUpgraderDisabled(logf func(format string, args ...any), st *StateError) {
	logf("[FINALITY] upgrader DISABLED: %s", st.Error())
	metrics.SetFinalityUpgraderEnabled(false)
	metrics.IncFinalityUpgraderDisabled(0, upgraderDisabledEnv(st))
	metrics.SetFinalityUpgraderDisabledReason(st.Error())
}

// upgraderDisabledEnv is the setting that caused a whole-upgrader off state: the switch, or the refused variable of a config_invalid state
// (ConfigInvalidState carries it as env too).
func upgraderDisabledEnv(st *StateError) string {
	env, _ := st.Fields["env"].(string)
	return env
}

// Launch starts the upgrader and the registered capture loops on their own goroutines, or, when it is switched off, reports
// the named state finality_upgrader_disabled in the log and the metric: an off switch is never a silent skip. Per-chain
// switches (CERTEN_FINALITY_CHAIN_<id>_ENABLED, default on) turn one chain's upgrader and capturers off the same way. It
// returns the started worker (nil when off). It never blocks the caller.
func Launch(ctx context.Context, enabled bool, src LegSource, store AddendumStore, reg *Registry, pins *Pins, cfg UpgraderConfig) (*Upgrader, error) {
	cfg = cfg.withDefaults()
	if !enabled {
		AnnounceUpgraderDisabled(cfg.Logf, NewState(CodeUpgraderDisabled, "env", EnvEnabled, "value", "false",
			"effect", "no finality addenda are appended by this validator; proofs stay at the level they were stored at"))
		return nil, nil
	}
	// a missing registry is NewUpgrader's refusal below, not a nil dereference here
	if cfg.DisabledChains == nil && reg != nil {
		off, err := DisabledChainsFromEnv(reg.Chains())
		if err != nil {
			return nil, err
		}
		cfg.DisabledChains = off
	}
	u, err := NewUpgrader(src, store, reg, pins, cfg)
	if err != nil {
		return nil, err
	}
	metrics.SetFinalityUpgraderEnabled(true)
	for _, c := range reg.Chains() {
		metrics.SetFinalityChainEnabled(c, !cfg.DisabledChains[c])
		if cfg.DisabledChains[c] {
			// announced at launch, once, whether or not a leg of the chain exists yet; the worker does not announce it again
			u.announceDisabled(c)
		}
	}
	cfg.Logf("[FINALITY] upgrader ENABLED (%s): concurrency=%d interval=%s chains=%v switched_off=%v memory_budget=%d memory_gate=%d", EnvEnabled, cfg.Concurrency, cfg.Interval, reg.Chains(), cfg.DisabledChains, cfg.Memory.Limit(), HeapGate(cfg.Memory.Limit()))
	StartCapturers(ctx, reg, SupervisorConfig{DisabledChains: cfg.DisabledChains, DisabledReasons: cfg.DisabledReasons, Logf: cfg.Logf})
	go u.Run(ctx)
	return u, nil
}

// examinedWithoutComponent reports whether exactly this listed bundle of the leg was read and found to hold no execution proof,
// and keeps the leg counted as quiet when it was.
func (u *Upgrader) examinedWithoutComponent(ref LegRef) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.noComponent.has(ref.ProofID, ref.BundleID) {
		return false
	}
	u.quiet[ref.ProofID] = ref.Chain
	return true
}

// quietUnavailable settles a leg whose L6 evidence the source reported as finality_included_unavailable. A bundle that holds no
// execution proof is remembered against its bundle id (a newer bundle is examined at once; this one is not read again). A bundle whose
// execution proof lacks only its header is NOT: the header is reconstructed in the background and appears without the bundle
// changing, so the leg is read again every HeaderRetry.
func (u *Upgrader) quietUnavailable(ref LegRef, st *StateError) {
	if reason, _ := st.Fields["reason"].(IncludedReason); reason == IncludedNoBlockHeader || reason == IncludedLegacyHeaderUnserved {
		u.markQuiet(ref, false)
		u.scheduleBoth(ref.ProofID, u.cfg.HeaderRetry)
		return
	}
	u.markQuiet(ref, true)
	if ref.BundleID == "" {
		u.scheduleBoth(ref.ProofID, u.cfg.PendingRetry)
	}
}

// markQuiet records a leg whose L6 evidence is unavailable: counted by the quiet gauge, not at any level, and (when remember is set
// and the source names its bundles) remembered against that bundle so it is not read again.
func (u *Upgrader) markQuiet(ref LegRef, remember bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.quiet[ref.ProofID] = ref.Chain
	delete(u.unrecorded, ref.ProofID)
	delete(u.stand, ref.ProofID)
	if remember && ref.BundleID != "" {
		u.noComponent.put(ref.ProofID, ref.BundleID)
	}
}

// clearQuiet forgets a leg's quiet state: its bundle holds an execution proof now.
func (u *Upgrader) clearQuiet(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.quiet, id)
	u.noComponent.forget(id)
}

func (MetricsRecorder) LegsWithoutSettlement(chain uint64, n int) {
	metrics.SetFinalityLegsWithoutSettlement(chain, n)
}
func (MetricsRecorder) UnrecordedSettlements(n int) { metrics.SetFinalityUnrecordedSettlements(n) }
func (MetricsRecorder) LegsWithoutProver(chain uint64, n int) {
	metrics.SetFinalityLegsWithoutProver(chain, n)
}

// announceGaps logs, when it changes, how many legs are held back for want of evidence and how many were served before their proof
// row recorded the settlement. The two are also in every pass summary line and in the metrics.
func (u *Upgrader) announceGaps(rep PassReport) {
	if rep.NoSettlement != u.lastNoSettlement {
		u.lastNoSettlement = rep.NoSettlement
		u.cfg.Logf("[FINALITY] %d legs have no execution proof in their newest bundle (or one without its block header) (finality_included_unavailable): a bundle with no execution proof is not read again until the proof has a newer bundle, one whose execution proof lacks only its block header is read again every %s", rep.NoSettlement, u.cfg.HeaderRetry)
	}
	if rep.Unrecorded != u.lastUnrecorded {
		u.lastUnrecorded = rep.Unrecorded
		u.cfg.Logf("[FINALITY] %d legs had settlement evidence served while their proof row has no settlement_tx_hash or settlement_block_number yet: the check against the recorded settlement was skipped", rep.Unrecorded)
	}
}

// convergeStatus writes the verified status row of every level the leg's chain holds whose row is not verified (RB11-DBFIX D1). All
// validators share one database, so a level can be stored by another validator while this one's row for it still says pending or
// unavailable, or says nothing (the other validator crashed between its append and its status write, or its write lost a race). A
// level the chain holds is never a build target again, so nothing else would ever correct that row. The addendum is the fact: the
// row is derived from it (the store refuses a verified row the chain does not support), never from a judgement of the moment.
func (u *Upgrader) convergeStatus(ctx context.Context, ref LegRef, chain []Addendum) {
	if u.cfg.Status == nil {
		return
	}
	type read struct {
		v  BuilderStatusView
		ok bool
	}
	for _, a := range chain {
		if !a.Level.Stored() {
			continue
		}
		cur, err := bounded(ctx, u.cfg.StoreTimeout, ref.Chain, "reading the builder status", func(c context.Context) (read, error) {
			v, ok, err := u.cfg.Status.GetStatus(c, ref.ProofID, a.Level)
			return read{v, ok}, err
		})
		if err != nil {
			if ctx.Err() == nil {
				if sr, ok := u.cfg.Recorder.(StatusRecorder); ok {
					sr.StatusWriteFailed(ref.Chain)
				}
				u.cfg.Logf("[FINALITY] leg %s chain %d: the %s status row was not read: %v", ref.ProofID, ref.Chain, a.Level, err)
			}
			continue
		}
		if cur.ok && cur.v.Class == BuilderVerified {
			continue
		}
		u.putStatus(ctx, VerifiedBuilderStatus(ref.ProofID, ref.Chain, a.Level, a.Seq, u.cfg.Now()))
	}
}

// setUnrecorded records whether the settlement evidence last served for the leg was served before its proof row recorded the
// settlement. The set persists across passes: a leg waiting for a later level is skipped between attempts and stays in it (until a later
// serve is recorded, the leg turns quiet or unusable, or a complete pass no longer lists it), so the
// gauge and the log line follow the legs and not the attempts.
func (u *Upgrader) setUnrecorded(ref LegRef, on bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if on {
		u.unrecorded[ref.ProofID] = ref.Chain
		return
	}
	delete(u.unrecorded, ref.ProofID)
}

// forgetUnlisted drops the quiet and unrecorded entries of proofs a complete pass did not list (finalized elsewhere, or gone):
// they are no longer legs of this upgrader, and a stale entry would hold a gauge up forever.
func (u *Upgrader) forgetUnlisted(listed map[string]bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id := range u.unrecorded {
		if !listed[id] {
			delete(u.unrecorded, id)
		}
	}
	for id := range u.quiet {
		if !listed[id] {
			delete(u.quiet, id)
		}
	}
}

// publishNoProver sets the no-prover gauge of every chain that had legs this pass, and resets the chains that had them before and
// have none now.
func (u *Upgrader) publishNoProver(g GapRecorder, counts map[uint64]int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for chain, n := range counts {
		g.LegsWithoutProver(chain, n)
		u.noProverAt[chain] = true
	}
	for chain := range u.noProverAt {
		if counts[chain] == 0 {
			g.LegsWithoutProver(chain, 0)
			delete(u.noProverAt, chain)
		}
	}
}

// upgradeChainless judges a leg whose proof row names no usable chain: there is nothing to build for it, but it is not simply
// "no prover". Its bundle is read (once, like any other) to say what it is. A bundle with no execution proof is the quiet
// finality_included_unavailable state. A bundle WITH one is a settled leg whose chain the proof row does not know, which the
// source names (finality_included_invalid) and which is reported loudly on the broken schedule until the row is repaired.
func (u *Upgrader) upgradeChainless(ctx context.Context, ref LegRef) (res legResult) {
	_, err := bounded(ctx, u.cfg.StoreTimeout, 0, "loading the leg's settlement", func(c context.Context) (Settlement, error) {
		return u.src.LegSettlement(c, ref)
	})
	if st, ok := AsNamed(err); ok && st.Code == CodeIncludedUnavailable {
		res.noSettlement = true
		u.quietUnavailable(ref, st)
		return res
	}
	if err == nil {
		err = NewState(CodeIncludedInvalid, "proof_id", ref.ProofID, "cause", "the proof row names no usable chain, so the settlement it holds cannot be upgraded")
	}
	res.unusable = true
	u.cfg.Recorder.BuildFailed(0, codeOf(err))
	u.cfg.Logf("[FINALITY] leg %s: it names no usable chain and cannot be upgraded: %v", ref.ProofID, err)
	u.setUnrecorded(ref, false)
	u.record(ref.ProofID, 0, LevelNone, false)
	u.scheduleBoth(ref.ProofID, u.cfg.BrokenRetry)
	return res
}
