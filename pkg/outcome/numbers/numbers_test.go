package numbers

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// table is a store that holds what a test puts into it.
type table struct {
	unproven    []store.Unproven
	settled     uint64
	counts      []store.Count
	states      map[store.Key]store.State
	finality    map[string]uint8
	claims      []store.WriteBack
	corrections []store.Correction
	fixes       []store.WriteBack
	wrote       time.Time
	fail        string
	reads       int
}

func (s *table) err(name string) error {
	if s.fail == name {
		return errors.New("postgres://worker:secret@db is away")
	}
	return nil
}
func (s *table) Counts(context.Context) ([]store.Count, error) {
	s.reads++
	return s.counts, s.err("counts")
}
func (s *table) LastWrite(context.Context) (time.Time, error) { return s.wrote, s.err("write") }
func (s *table) State(_ context.Context, k store.Key) (store.State, error) {
	return s.states[k], s.err("state")
}
func (s *table) Finality(_ context.Context, core string) (store.Finality, error) {
	if l, ok := s.finality[core]; ok {
		return store.Finality{Level: l}, s.err("finality")
	}
	return store.Finality{}, errors.Join(store.ErrAbsent, s.err("finality"))
}
func (s *table) WriteBacks(context.Context, string) ([]store.WriteBack, error) {
	return s.claims, s.err("claims")
}
func (s *table) Corrections(context.Context) ([]store.Correction, error) {
	return s.corrections, s.err("corrections")
}
func (s *table) Unproven(_ context.Context, settled uint64) ([]store.Unproven, error) {
	s.settled = settled
	return s.unproven, s.err("unproven")
}
func (s *table) Fixes(context.Context) ([]store.WriteBack, error) { return s.fixes, s.err("fixes") }

var begun = time.Unix(1797000000, 0)

func ask(t *testing.T, n *Numbers) string {
	t.Helper()
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	return w.Body.String()
}

func has(t *testing.T, name, said string, want ...string) {
	t.Helper()
	for _, x := range want {
		if !strings.Contains("\n"+said, "\ncerten_outcome_"+x+"\n") {
			t.Errorf("%s: there is no %s in\n%s", name, x, said)
		}
	}
}

func lacks(t *testing.T, name, said string, not ...string) {
	t.Helper()
	for _, x := range not {
		if strings.Contains(said, x) {
			t.Errorf("%s: there is %q in\n%s", name, x, said)
		}
	}
}

func key(chain uint64, tx string) store.Key {
	return store.Key{ChainID: chain, Kernel: "0xsecretkernel", Kind: 1, TxHash: "0xsecret" + tx}
}

func TestTheNumbers(t *testing.T) {
	const base, arb, adiri = 84532, 421614, 2017
	now := begun
	ago := func(h int) time.Time { return begun.Add(-time.Duration(h) * time.Hour) }
	leg := func(chain uint64, tx, phase string, hours int, level uint8) store.Count {
		return store.Count{Key: key(chain, tx), Phase: phase, Found: ago(hours), Decided: uint64(ago(hours).Unix()), Evidence: "core " + tx, Level: level}
	}
	s := &table{wrote: ago(2), finality: map[string]uint8{"core new": 1, "core f": 2}, states: map[store.Key]store.State{}, counts: []store.Count{
		leg(base, "a", "", 5, 0), leg(base, "b", "", 9, 0), leg(base, "c", store.Held, 30, 0), leg(base, "d", store.Built, 3, 0),
		leg(base, "e", store.Verified, 40, 0), leg(base, "f", store.Written, 50, 2), leg(base, "g", store.Written, 99, 3),
		leg(arb, "h", store.Verified, 70, 0), leg(adiri, "i", store.Built, 80, 0), leg(77, "j", "", 1, 0)}}
	beat := ago(1)
	n := &Numbers{Source: s, Chains: []uint64{base, arb, adiri}, Ends: map[uint64]string{base: store.Written, arb: store.Verified}, Writes: true, Rises: []uint64{base, arb},
		PinsEnd: begun.Add(36 * time.Hour), Beats: func() map[string]time.Time { return map[string]time.Time{"finality": beat} }, Now: func() time.Time { return now }}
	n.Looked(base)
	said := ask(t, n)
	has(t, "at once", said, "store_up 1", `legs{chain="84532",state="waiting"} 2`, `legs{chain="84532",state="held"} 1`, `legs{chain="84532",state="evidence_built"} 1`, `legs{chain="84532",state="written"} 2`,
		`legs{chain="84532",state="writing"} 0`, `legs{chain="421614",state="waiting"} 0`,
		`oldest_open_leg_timestamp_seconds{chain="84532",state="waiting"} 1.7969676e+09`, `oldest_open_leg_timestamp_seconds{chain="84532",state="verified"} 1.796856e+09`,
		`evidence_files{chain="84532",level="1"} 1`, `evidence_files{chain="84532",level="2"} 1`, `evidence_files{chain="84532",level="3"} 1`, `evidence_files{chain="421614",level="1"} 1`,
		`oldest_not_final_timestamp_seconds{chain="84532"} 1.79682e+09`, `oldest_not_final_timestamp_seconds{chain="421614"} 1.796748e+09`,
		`finality_last_look_timestamp_seconds{chain="84532"} 1.797e+09`, `finality_last_look_timestamp_seconds{chain="421614"} 0`, "finality_pins_days_left 1.5",
		`last_round_timestamp_seconds{part="finality"} 1.7969964e+09`, "last_write_timestamp_seconds 1.7969928e+09", `open_claims{kind="entry"} 0`, `open_claims{kind="correction"} 0`,
		`open_corrections{chain="84532"} 0`)
	// Where a leg is as far as this worker brings it, it is not on its way: written, verified on a chain without a writer, built on one without a gate.
	lacks(t, "at once", said, `oldest_open_leg_timestamp_seconds{chain="84532",state="written"}`, `oldest_open_leg_timestamp_seconds{chain="421614"`, `oldest_open_leg_timestamp_seconds{chain="2017"`,
		"oldest_open_claim", `chain="77"`, `oldest_not_final_timestamp_seconds{chain="2017"}`, "secret", "core")

	// One reading serves for a while, and then there is a new one.
	s.claims = []store.WriteBack{{Key: key(base, "e"), State: store.Claimed, Since: ago(4)}, {Key: key(base, "x"), State: store.Claimed, Since: ago(6)}}
	ask(t, n)
	if s.reads != 1 {
		t.Errorf("%d readings", s.reads)
	}
	now = now.Add(keep)
	has(t, "claims", ask(t, n), `open_claims{kind="entry"} 2`, `oldest_open_claim_timestamp_seconds{kind="entry"} 1.7969784e+09`)

	// A leg whose block was replaced has nothing final, and what stands on the account waits for a correction until that is read back.
	f := key(base, "f")
	s.states[f] = store.State{Phase: store.Written, Evidence: "core f", EntryHash: "entry f", BlockHash: "b", Time: 1796800000}
	next := func(name string, want ...string) string {
		t.Helper()
		now = now.Add(keep)
		said := ask(t, n)
		has(t, name, said, want...)
		return said
	}
	s.corrections = []store.Correction{{Key: f, ID: 1, About: store.Replaced, Hash: "b", Found: "c"}}
	next("a block is replaced", `open_corrections{chain="84532"} 1`, `evidence_files{chain="84532",level="1"} 2`, `evidence_files{chain="84532",level="2"} 0`)
	s.corrections = append(s.corrections, store.Correction{Key: f, ID: 2, About: store.Outcome, Hash: "c", State: &store.State{Phase: store.Verified, Evidence: "core new", File: "file", BlockHash: "c", Time: 1796810000}})
	next("another outcome holds", `open_corrections{chain="84532"} 1`, `evidence_files{chain="84532",level="1"} 2`, `oldest_not_final_timestamp_seconds{chain="84532"} 1.79681e+09`)
	fix := store.WriteBack{Key: f, State: store.Claimed, Since: ago(1), Corrects: "entry f", EntryHash: "entry new", Evidence: "core new"}
	s.fixes = []store.WriteBack{fix}
	next("its entry is on its way", `open_corrections{chain="84532"} 1`, `open_claims{kind="correction"} 1`, `oldest_open_claim_timestamp_seconds{kind="correction"} 1.7969964e+09`)
	s.fixes[0].State = store.Landed
	s.finality["core new"] = 3
	next("it stands on the account", `open_corrections{chain="84532"} 0`, `open_claims{kind="correction"} 0`, `evidence_files{chain="84532",level="3"} 2`)

	// A store that does not answer is said, and nothing reads as zero. What the program knows by itself stays.
	var log []string
	n.Log = func(string, ...any) { log = append(log, "x") }
	for _, part := range []string{"counts", "write", "state", "finality", "claims", "corrections", "fixes", "unproven"} {
		s.fail = part
		said := next("without "+part, "store_up 0", `finality_last_look_timestamp_seconds{chain="84532"} 1.797e+09`)
		if !strings.Contains(said, "certen_outcome_finality_pins_days_left 1.") {
			t.Errorf("without %s the pins are not told", part)
		}
		lacks(t, "without "+part, said, "legs{", "evidence_files", "open_", "last_write", "early_slots", "postgres")
	}
	if len(log) != 8 {
		t.Errorf("%d lines in the log", len(log))
	}
	s.fail = ""
	s.unproven = []store.Unproven{{Key: key(base, "e"), Reason: store.StateGone}, {Key: key(base, "f"), Reason: store.StateGone}, {Key: key(arb, "h"), Reason: store.NotSeen}, {Key: key(77, "j"), Reason: store.NotSeen}}
	said = next("it is back", "store_up 1", `legs_without_early_slots{chain="84532",reason="state_gone"} 2`, `legs_without_early_slots{chain="84532",reason="not_seen"} 0`,
		`legs_without_early_slots{chain="421614",reason="not_seen"} 1`, `legs_without_early_slots{chain="2017",reason="not_named"} 0`)
	lacks(t, "a chain that is not served", said, `chain="77"`)
	if now.Unix()-int64(s.settled) != 600 {
		t.Errorf("a look may still find a leg, and it counts after %d s", now.Unix()-int64(s.settled))
	}

	// A worker without a writer and without finality does not speak of them.
	lacks(t, "nobody probes", next("nobody probes", "store_up 1"), "state_proof")
	n.Probe = func(c uint64) (int, time.Time) {
		return map[uint64]int{base: 2}[c], map[uint64]time.Time{base: ago(1), arb: ago(3)}[c]
	}
	said = next("the probes", `state_proof_failures{chain_id="84532"} 2`, `state_proof_checked_timestamp_seconds{chain_id="84532"} 1.7969964e+09`, `state_proof_failures{chain_id="421614"} 0`,
		`state_proof_checked_timestamp_seconds{chain_id="2017"} 0`)
	lacks(t, "a chain without a probe yet", said, `state_proof_failures{chain_id="2017"}`)
	s.fail = "counts"
	next("the probes without the store", "store_up 0", `state_proof_failures{chain_id="84532"} 2`)
	s.fail, n.Probe = "", nil
	n.ProbeNewest = func(c uint64) (int, time.Time) {
		return map[uint64]int{base: 3}[c], map[uint64]time.Time{base: ago(2)}[c]
	}
	said = next("the other probes", `new_state_proof_failures{chain_id="84532"} 3`, `new_state_proof_checked_timestamp_seconds{chain_id="421614"} 0`)
	lacks(t, "a chain without a probe yet", said, "outcome_state_proof", `new_state_proof_failures{chain_id="421614"}`)
	n.ProbeNewest = nil
	n.Writes, n.Rises, n.PinsEnd = false, nil, time.Time{}
	lacks(t, "a small worker", next("a small worker", "store_up 1"), "last_write", "open_claims", "finality_", "oldest_not_final")
}

// An entry that was written late says another outcome than the leg's own, and has a row of its own.
func TestTheLastEntryOnTheAccount(t *testing.T) {
	own, k := store.State{Evidence: "own", EntryHash: "1"}, key(1, "a")
	late := store.WriteBack{Key: k, State: store.Landed, EntryHash: "1", Evidence: "new"}
	for want, rows := range map[string][]store.WriteBack{"own": {{Key: key(1, "b"), State: store.Landed, EntryHash: "1", Evidence: "x"}, {Key: k, State: store.Claimed, Corrects: "1", EntryHash: "2", Evidence: "y"}},
		"new": {late}, "third": {late, {Key: k, State: store.Landed, Corrects: "1", EntryHash: "3", Evidence: "third"}}} {
		if got := says(own, k, rows); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// hangs is a store that never answers.
type hangs struct{ table }

func (*hangs) Counts(ctx context.Context) ([]store.Count, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Prometheus gives up after 10 seconds, and then it would hear nothing at all: neither that the store is away nor what is known without it.
func TestAStoreThatHangsIsToldInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, from := &Numbers{Source: &hangs{}, Chains: []uint64{1}}, time.Now()
		has(t, "a store that hangs", ask(t, n), "store_up 0")
		if d := time.Since(from); d > 7*time.Second {
			t.Errorf("the answer took %s", d)
		}
	})
}
