package proofrequests

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
)

type table struct {
	rows  []*database.ProofRequest
	why   map[uuid.UUID]string
	proof map[uuid.UUID]uuid.UUID
}

func (t *table) add(tx, account string, kind database.RequestType, at time.Time) *database.ProofRequest {
	r := &database.ProofRequest{RequestID: uuid.New(), RequestType: kind, Status: database.RequestStatusPending, RequestedAt: at,
		AccumTxHash: sql.NullString{String: tx, Valid: tx != ""}, AccountURL: sql.NullString{String: account, Valid: account != ""}}
	t.rows = append(t.rows, r)
	return r
}

func (t *table) GetOpenRequestsAfter(_ context.Context, after *database.ProofRequest, limit int) (out []*database.ProofRequest, _ error) {
	seen := after == nil
	for _, r := range t.rows {
		if seen && len(out) < limit && (r.Status == database.RequestStatusPending || r.Status == database.RequestStatusProcessing || r.Status == database.RequestStatusBatched) {
			c := *r
			out = append(out, &c)
		}
		seen = seen || r.RequestID == after.RequestID
	}
	return out, nil
}

func (t *table) end(id uuid.UUID, s database.RequestStatus) error {
	for _, r := range t.rows {
		if r.RequestID == id {
			r.Status = s
			return nil
		}
	}
	return database.ErrRequestNotFound
}
func (t *table) MarkCompleted(_ context.Context, id, proof uuid.UUID) error {
	t.proof[id] = proof
	return t.end(id, database.RequestStatusCompleted)
}
func (t *table) MarkKernelCompleted(_ context.Context, id uuid.UUID) error {
	return t.end(id, database.RequestStatusCompleted)
}
func (t *table) MarkEndedFailed(_ context.Context, id uuid.UUID, why string) error {
	t.why[id] = why
	return t.end(id, database.RequestStatusFailed)
}

type artifacts struct {
	byTx      map[string]uuid.UUID
	byAccount map[string]time.Time
	err       error
}

func (a *artifacts) GetProofByTxHash(_ context.Context, tx string) (*database.ProofArtifact, error) {
	if id, ok := a.byTx[tx]; ok {
		return &database.ProofArtifact{ProofID: id}, nil
	}
	return nil, a.err
}

func (a *artifacts) GetProofsByAccount(_ context.Context, account string, _, _ int) ([]database.ProofSummary, error) {
	if at, ok := a.byAccount[account]; ok {
		return []database.ProofSummary{{ProofID: uuid.New(), CreatedAt: at}}, nil
	}
	return nil, a.err
}

type payments struct {
	legs map[string][]Leg
	err  error
}

func (p *payments) Legs(_ context.Context, tx string) ([]Leg, error) { return p.legs[tx], p.err }

func leg(i int, phase string) Leg {
	l := Leg{LegIndex: i, ChainID: "84532", Phase: phase}
	if phase == "verified" || phase == "written" {
		l.CoreSHA256, l.FileSHA256 = "0xc0", "0xf1"
	}
	return l
}

func rig() (*Fulfiller, *table, *artifacts, *payments, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	t, a, p := &table{why: map[uuid.UUID]string{}, proof: map[uuid.UUID]uuid.UUID{}}, &artifacts{byTx: map[string]uuid.UUID{}, byAccount: map[string]time.Time{}}, &payments{legs: map[string][]Leg{}}
	return &Fulfiller{Requests: t, Artifacts: a, Payments: p, OnDemand: 30 * time.Minute, OnCadence: 24 * time.Hour, Now: func() time.Time { return now }, Log: log.New(io.Discard, "", 0)}, t, a, p, &now
}

func round(t *testing.T, f *Fulfiller) {
	t.Helper()
	if err := f.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestALegWhoseProofIsMissingCompletesWhenItComes(t *testing.T) {
	f, rows, _, p, now := rig()
	r := rows.add("k", "", database.RequestTypeOnDemand, *now)
	for _, phase := range []string{"waiting", "seen", "held", "observed", "evidence_built"} {
		p.legs["k"] = []Leg{leg(0, "written"), leg(1, phase)}
		*now = now.Add(time.Hour) // long past the deadline: a leg that is known is waited for
		if round(t, f); r.Status != database.RequestStatusPending {
			t.Fatalf("with the second leg %s: %s %s", phase, r.Status, rows.why[r.RequestID])
		}
	}
	// Evidence that the separate verifier has not verified, and a phase without the evidence it stands for, are not enough.
	unverified, empty := leg(1, "evidence_built"), leg(1, "verified")
	unverified.CoreSHA256, unverified.FileSHA256, empty.CoreSHA256, empty.FileSHA256 = "aa", "bb", "", ""
	for _, l := range []Leg{unverified, empty} {
		p.legs["k"] = []Leg{leg(0, "written"), l}
		if round(t, f); r.Status != database.RequestStatusPending {
			t.Fatalf("completed on %+v", l)
		}
	}
	p.legs["k"] = []Leg{leg(0, "written"), leg(1, "verified")}
	if round(t, f); r.Status != database.RequestStatusCompleted {
		t.Fatal(r.Status)
	}
	if _, has := rows.proof[r.RequestID]; has {
		t.Error("a proof id was made up")
	}
}

func TestAnUnknownHashFailsAtItsDeadlineAndNotBefore(t *testing.T) {
	f, rows, _, _, now := rig()
	demand, cadence, account := rows.add("x", "", database.RequestTypeOnDemand, *now), rows.add("x", "", database.RequestTypeOnCadence, *now), rows.add("", "acc://a", database.RequestTypeOnDemand, *now)
	*now = now.Add(30 * time.Minute)
	if round(t, f); demand.Status != database.RequestStatusPending {
		t.Fatal("failed within its time")
	}
	*now = now.Add(time.Second)
	if round(t, f); demand.Status != database.RequestStatusFailed || account.Status != database.RequestStatusFailed || cadence.Status != database.RequestStatusPending {
		t.Fatal(demand.Status, account.Status, cadence.Status)
	}
	if why := rows.why[demand.RequestID]; !strings.Contains(why, "no kernel payment") || !strings.Contains(why, "30m") {
		t.Error(why)
	}
	*now = now.Add(24 * time.Hour)
	if round(t, f); cadence.Status != database.RequestStatusFailed {
		t.Fatal(cadence.Status)
	}
}

func TestASourceThatCannotBeAskedDecidesNothing(t *testing.T) {
	f, rows, a, p, now := rig()
	r := rows.add("x", "", database.RequestTypeOnDemand, *now)
	*now = now.Add(48 * time.Hour)
	p.err = errors.New("away")
	if err := f.Round(context.Background()); err == nil || r.Status != database.RequestStatusPending {
		t.Fatal(err, r.Status)
	}
	p.err, a.err = nil, errors.New("away")
	if err := f.Round(context.Background()); err == nil || r.Status != database.RequestStatusPending {
		t.Fatal(err, r.Status)
	}
	if a.err = nil; f.Round(context.Background()) != nil || r.Status != database.RequestStatusFailed {
		t.Fatal(r.Status)
	}
}

func TestALegacyProofAndALegThatIsProvenElsewhere(t *testing.T) {
	f, rows, a, p, now := rig()
	old, id := rows.add("old", "", database.RequestTypeOnDemand, *now), uuid.New()
	a.byTx["old"] = id
	mixed := rows.add("mixed", "", database.RequestTypeOnDemand, *now)
	p.legs["mixed"] = []Leg{leg(0, "written"), {LegIndex: 1, ChainID: "6436001"}}
	fresh, stale := rows.add("", "acc://fresh", database.RequestTypeOnDemand, *now), rows.add("", "acc://stale", database.RequestTypeOnDemand, *now)
	a.byAccount["acc://fresh"], a.byAccount["acc://stale"] = now.Add(time.Second), now.Add(-time.Second)
	if round(t, f); old.Status != database.RequestStatusCompleted || rows.proof[old.RequestID] != id || mixed.Status != database.RequestStatusPending ||
		fresh.Status != database.RequestStatusCompleted || stale.Status != database.RequestStatusPending {
		t.Fatal(old.Status, mixed.Status, fresh.Status, stale.Status)
	}
	*now = now.Add(time.Hour)
	if round(t, f); mixed.Status != database.RequestStatusFailed || !strings.Contains(rows.why[mixed.RequestID], "leg 1 on chain 6436001") {
		t.Fatal(mixed.Status, rows.why[mixed.RequestID])
	}
}

func TestEveryOpenRequestIsLookedAt(t *testing.T) {
	f, rows, _, p, now := rig()
	p.legs["waits"] = []Leg{leg(0, "seen")}
	for range 2*page + 1 {
		rows.add("waits", "", database.RequestTypeOnDemand, *now)
	}
	p.legs["done"] = []Leg{leg(0, "written")}
	last := rows.add("done", "", database.RequestTypeOnDemand, *now)
	if round(t, f); last.Status != database.RequestStatusCompleted {
		t.Fatal("a request behind many that wait was not looked at")
	}
}
