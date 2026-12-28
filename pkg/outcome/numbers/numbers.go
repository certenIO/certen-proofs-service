// Package numbers gives the outcome worker's state as numbers for Prometheus. The label values are chain ids, phases, levels and names of parts of the
// program, all from closed lists: no hash, no address, no account and no text that a stranger wrote.
package numbers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Source is the part of a store that is read.
type Source interface {
	Counts(ctx context.Context) ([]store.Count, error)
	LastWrite(ctx context.Context) (time.Time, error)
	State(ctx context.Context, k store.Key) (store.State, error)
	Finality(ctx context.Context, core string) (store.Finality, error)
	WriteBacks(ctx context.Context, state string) ([]store.WriteBack, error)
	Corrections(ctx context.Context) ([]store.Correction, error)
	Fixes(ctx context.Context) ([]store.WriteBack, error)
	Unproven(ctx context.Context, settled uint64) ([]store.Unproven, error)
}

// Numbers is what one worker says of itself.
type Numbers struct {
	Source Source
	Chains []uint64          // that it serves
	Ends   map[uint64]string // how far it brings the legs of a chain; missing: store.Built
	Writes bool              // it has a writer
	// Rises are the chains whose evidence it brings to finality level 3.
	Rises   []uint64
	PinsEnd time.Time                   // the zero time: it makes no finality
	Beats   func() map[string]time.Time // when each part of the program last did a round
	// Probe is how the last probe of a chain's state proofs went (worker.Probe). nil: this worker makes none.
	Probe func(chain uint64) (failures int, checked time.Time)
	// ProbeNewest is that of the state of new blocks (worker.ProbeNewest).
	ProbeNewest func(chain uint64) (failures int, checked time.Time)
	Log         func(string, ...any)
	Now         func() time.Time

	looked sync.Map // by chain: when the finality runner last got through all its legs
	mu     sync.Mutex
	last   *reading
}

// Looked says that the finality runner got through all legs of a chain without a fault.
func (n *Numbers) Looked(chain uint64) { n.looked.Store(chain, n.now()) }

func (n *Numbers) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

const (
	keep    = 15 * time.Second // that long one reading of the store serves everybody who asks
	settled = 10 * time.Minute // after a payment ran, no look at the newest blocks finds it any more
	patient = 5 * time.Second  // for the store: Prometheus itself waits 10 s, and has to hear that the store does not answer
)

// phases are all of a leg. The first one is of a leg that is known and of which nothing can be said yet.
var phases = []string{"waiting", "seen", store.Observed, store.Built, store.Verified, store.Writing, store.Written, store.Held}

// finished are the phases in which a leg has evidence that the separate verifier has accepted.
var finished = []string{store.Verified, store.Writing, store.Written}

type at struct {
	chain uint64
	name  string
}

type reading struct {
	when        time.Time
	err         error
	legs        map[at]int
	oldest      map[at]time.Time
	files       map[at]int           // by level
	below       map[uint64]time.Time // the oldest block whose leg has not level 3
	wrote       time.Time
	claims      map[string]int // of entries and corrections
	claimed     map[string]time.Time
	corrections map[uint64]int
	unproven    map[at]int // by reason
}

func older(was, is time.Time) time.Time {
	if was.IsZero() || is.Before(was) {
		return is
	}
	return was
}

// read takes a reading of the store.
func (n *Numbers) read(ctx context.Context) (r *reading) {
	r = &reading{when: n.now(), legs: map[at]int{}, oldest: map[at]time.Time{}, files: map[at]int{}, below: map[uint64]time.Time{}, claims: map[string]int{}, claimed: map[string]time.Time{}, corrections: map[uint64]int{}, unproven: map[at]int{}}
	fail := func(err error) *reading { r.err = err; return r }
	counts, err := n.Source.Counts(ctx)
	if err != nil {
		return fail(err)
	}
	list, err := n.Source.Corrections(ctx)
	if err != nil {
		return fail(err)
	}
	fixes, err := n.Source.Fixes(ctx)
	if err != nil {
		return fail(err)
	}
	unproven, err := n.Source.Unproven(ctx, uint64(n.now().Add(-settled).Unix()))
	if err != nil {
		return fail(err)
	}
	for _, x := range unproven {
		r.unproven[at{x.ChainID, x.Reason}]++
	}
	open, err := n.Source.WriteBacks(ctx, store.Claimed)
	if err != nil {
		return fail(err)
	}
	if r.wrote, err = n.Source.LastWrite(ctx); err != nil {
		return fail(err)
	}
	lines := store.ByLeg(list)
	for _, c := range counts {
		phase := c.Phase
		if phase == store.Open {
			phase = phases[0]
		}
		r.legs[at{c.ChainID, phase}]++
		if end := n.Ends[c.ChainID]; phase != end && !(end == "" && phase == store.Built) && phase != store.Written && !c.Found.IsZero() {
			r.oldest[at{c.ChainID, phase}] = older(r.oldest[at{c.ChainID, phase}], c.Found)
		}
		if !slices.Contains(finished, phase) {
			continue
		}
		level, decided := c.Level, c.Decided
		if l := lines[c.Key]; len(l) > 0 { // of a corrected leg it is the outcome that holds now which has to be final, and to stand on the account
			own, err := n.Source.State(ctx, c.Key)
			if err != nil {
				return fail(err)
			}
			is := store.Stand(own, l)
			f, err := n.Source.Finality(ctx, is.Now.Evidence)
			if err != nil && !errors.Is(err, store.ErrAbsent) {
				return fail(err)
			}
			if level, decided = f.Level, is.Now.Time; !is.Stands {
				level = 1 // the file rests on a block that is gone
			}
			if !is.Stands || phase == store.Written && says(own, c.Key, fixes) != is.Now.Evidence {
				r.corrections[c.ChainID]++
			}
		}
		level = max(level, 1)
		r.files[at{c.ChainID, strconv.Itoa(int(level))}]++
		if level < 3 && decided > 0 && slices.Contains(n.Rises, c.ChainID) {
			r.below[c.ChainID] = older(r.below[c.ChainID], time.Unix(int64(decided), 0))
		}
	}
	for kind, rows := range map[string][]store.WriteBack{"entry": open, "correction": fixes} {
		for _, c := range rows {
			if c.State == store.Claimed {
				r.claims[kind]++
				r.claimed[kind] = older(r.claimed[kind], c.Since)
			}
		}
	}
	return r
}

// says is the evidence that the last entry of a leg on the account names.
func says(own store.State, k store.Key, fixes []store.WriteBack) string {
	mine := slices.DeleteFunc(slices.Clone(fixes), func(c store.WriteBack) bool { return c.Key != k || c.State != store.Landed })
	if end := store.ChainEnd(own.EntryHash, mine); end != nil {
		return end.Evidence
	}
	if i := slices.IndexFunc(mine, func(c store.WriteBack) bool { return c.EntryHash == own.EntryHash }); i >= 0 {
		return mine[i].Evidence // the first entry was written late, and says another outcome than the leg's own
	}
	return own.Evidence
}

func describe(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc("certen_outcome_"+name, help, labels, nil)
}

var (
	storeUp     = describe("store_up", "1: the worker's database answered. 0: it did not, and the numbers that come from it are missing.")
	legs        = describe("legs", "Legs of kernel payments, by how far they are.", "chain", "state")
	oldest      = describe("oldest_open_leg_timestamp_seconds", "When the oldest leg that is still in this state on its way was found. Missing: there is none.", "chain", "state")
	files       = describe("evidence_files", "Finished legs, by the finality level of their newest evidence file.", "chain", "level")
	below       = describe("oldest_not_final_timestamp_seconds", "The time of the oldest deciding block whose evidence has not finality level 3. Missing: there is none.", "chain")
	looked      = describe("finality_last_look_timestamp_seconds", "When the finality runner last got through all legs of the chain without a fault. 0: not since the start.", "chain")
	pinsDays    = describe("finality_pins_days_left", "Days until the pinned sync committees of Ethereum Sepolia end. From then on no new finality proof is made.")
	round       = describe("last_round_timestamp_seconds", "When this part of the program last did a round.", "part")
	lastWrite   = describe("last_write_timestamp_seconds", "When an entry of this worker was last read back from Accumulate. 0: never.")
	claims      = describe("open_claims", "Entries that were claimed, and neither read back nor given up.", "kind")
	claimed     = describe("oldest_open_claim_timestamp_seconds", "When the oldest of them was claimed. Missing: there is none.", "kind")
	proofs      = describe("state_proof_failures", "How many probes in a row no node of the chain could prove a storage slot, at a block as old as those of payments. Missing: there was no probe yet.", "chain_id")
	probed      = describe("state_proof_checked_timestamp_seconds", "When the last such probe ended. 0: none since the start.", "chain_id")
	newProofs   = describe("new_state_proof_failures", "How many probes in a row no node of the chain could prove a storage slot at a new block, where the slots that a customer has named beforehand are proven. Missing: there was no probe yet.", "chain_id")
	newProbed   = describe("new_state_proof_checked_timestamp_seconds", "When the last such probe ended. 0: none since the start.", "chain_id")
	unproven    = describe("legs_without_early_slots", "Legs that ran, and whose storage slots could not be proven while the block was new, by the reason.", "chain", "reason")
	corrections = describe("open_corrections", "Finished legs of which another outcome holds than the last entry on Accumulate says, or a block of the evidence is gone.", "chain")
)

// Describe gives nothing: what is there depends on the config.
func (n *Numbers) Describe(chan<- *prometheus.Desc) {}

// Collect gives the numbers of now.
func (n *Numbers) Collect(out chan<- prometheus.Metric) {
	give := func(d *prometheus.Desc, v float64, labels ...string) {
		out <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	when := func(d *prometheus.Desc, t time.Time, labels ...string) {
		if t.IsZero() {
			give(d, 0, labels...)
			return
		}
		give(d, float64(t.UnixMilli())/1000, labels...)
	}
	if n.Beats != nil {
		for name, t := range n.Beats() {
			when(round, t, name)
		}
	}
	if !n.PinsEnd.IsZero() {
		give(pinsDays, n.PinsEnd.Sub(n.now()).Hours()/24)
	}
	for _, c := range n.Rises {
		t, _ := n.looked.Load(c)
		last, _ := t.(time.Time)
		when(looked, last, fmt.Sprint(c))
	}
	for _, x := range []struct {
		probe        func(uint64) (int, time.Time)
		failed, when *prometheus.Desc
	}{{n.Probe, proofs, probed}, {n.ProbeNewest, newProofs, newProbed}} {
		if x.probe == nil {
			continue
		}
		for _, c := range n.Chains {
			failures, checked := x.probe(c)
			if when(x.when, checked, fmt.Sprint(c)); !checked.IsZero() {
				give(x.failed, float64(failures), fmt.Sprint(c))
			}
		}
	}
	r := n.reading()
	if r.err != nil {
		give(storeUp, 0)
		return
	}
	give(storeUp, 1)
	for _, c := range n.Chains {
		chain := fmt.Sprint(c)
		for _, p := range phases {
			give(legs, float64(r.legs[at{c, p}]), chain, p)
			if t, ok := r.oldest[at{c, p}]; ok {
				when(oldest, t, chain, p)
			}
		}
		for _, l := range []string{"1", "2", "3"} {
			give(files, float64(r.files[at{c, l}]), chain, l)
		}
		if t, ok := r.below[c]; ok {
			when(below, t, chain)
		}
		give(corrections, float64(r.corrections[c]), chain)
		for _, why := range store.Reasons {
			give(unproven, float64(r.unproven[at{c, why}]), chain, why)
		}
	}
	if !n.Writes {
		return
	}
	when(lastWrite, r.wrote)
	for _, kind := range []string{"entry", "correction"} {
		give(claims, float64(r.claims[kind]), kind)
		if t, ok := r.claimed[kind]; ok {
			when(claimed, t, kind)
		}
	}
}

// reading is the last one, or a new one when that is old.
func (n *Numbers) reading() *reading {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.last != nil && n.now().Sub(n.last.when) < keep {
		return n.last
	}
	ctx, stop := context.WithTimeout(context.Background(), patient)
	defer stop()
	n.last = n.read(ctx)
	if n.last.err != nil && n.Log != nil {
		n.Log("the numbers for the operator: %v", n.last.err)
	}
	return n.last
}

// Handler answers in the text form of Prometheus.
func (n *Numbers) Handler() http.Handler {
	r := prometheus.NewRegistry()
	r.MustRegister(n)
	return promhttp.HandlerFor(r, promhttp.HandlerOpts{})
}
