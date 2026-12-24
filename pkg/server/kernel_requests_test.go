package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
	"github.com/certen/proofs-service/pkg/proofrequests"
)

// kernelPayment is a real one on Kermit (pkg/outcome/accumulate/testdata), with one leg on Base Sepolia.
func kernelPayment(t *testing.T) (string, accumulate.Record, accumulate.Intent) {
	t.Helper()
	raw, err := os.ReadFile("testdata/kernel_payment.json")
	if err != nil {
		t.Fatal(err)
	}
	var r accumulate.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	in, err := accumulate.Open(r.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(in.TxHash[:]), r, in
}

// outcomeDB is the outcome worker's database, in a schema of its own.
func outcomeDB(t *testing.T) *sql.DB {
	t.Helper()
	name := "outcome_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	u, err := url.Parse(os.Getenv("CERTEN_TEST_DB"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + name + " CASCADE"); db.Close() })
	for _, x := range []string{"CREATE SCHEMA " + name, store.Schema} {
		if _, err := db.Exec(x); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// C07-A11: a request for a leg with a missing proof completes when the proof comes, one for an unknown hash fails at its deadline, and the feed
// of ended requests shows both.
func TestARequestForAKernelPaymentEndsAndTheFeedShowsIt(t *testing.T) {
	db, repos := recordsDB(t)
	ctx := context.Background()
	outcomes := outcomeDB(t)
	tx, record, in := kernelPayment(t)
	raw, _ := json.Marshal(record)
	key := worker.Key(in.Legs[0], in.TxHash)
	if _, err := outcomes.Exec(`INSERT INTO kernel_leg_outcomes (chain_id, kernel, kind, tx_hash, leg_index, accumulate_record, accumulate_operators, phase)
		VALUES ($1, $2, 1, $3, 0, $4, 2, 'seen')`, in.Legs[0].ChainID.String(), key.Kernel, "0x"+tx, raw); err != nil {
		t.Fatal(err)
	}
	payments := &proofrequests.Kernel{Reader: &lifecycle.Reader{DB: outcomes}}
	h := NewBundleHandlers(repos, nil, log.New(io.Discard, "", 0)).WithKernelPayments(payments)
	ask := func(hash string) uuid.UUID {
		t.Helper()
		r, err := repos.ProofArtifacts.CreateProofRequest(ctx, &database.NewBundleProofRequest{AccumTxHash: &hash, ProofClass: "on_demand", Status: "pending"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM proof_requests WHERE request_id = $1`, r.RequestID) })
		return r.RequestID
	}
	// The worker's list is asked for by hash; the customer may send the transaction id.
	kernel, unknown := ask("acc://"+strings.ToUpper(tx)+"@somebody.acme/intents"), ask(strings.Repeat("ab", 32))
	var began time.Time // the clock of the database, which stamps the rows
	if err := db.QueryRow(`SELECT now()`).Scan(&began); err != nil {
		t.Fatal(err)
	}
	now := began
	f := &proofrequests.Fulfiller{Requests: repos.Requests, Artifacts: repos.ProofArtifacts, Payments: payments, OnDemand: 30 * time.Minute, OnCadence: 24 * time.Hour,
		Now: func() time.Time { return now }, Log: log.New(io.Discard, "", 0)}
	state := func(id uuid.UUID) (string, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		h.HandleGetRequestStatus(w, httptest.NewRequest(http.MethodGet, "/api/v1/proofs/request/"+id.String(), nil))
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return out["status"].(string), out
	}
	round := func(k, u string) {
		t.Helper()
		if err := f.Round(ctx); err != nil {
			t.Fatal(err)
		}
		a, _ := state(kernel)
		b, _ := state(unknown)
		if a != k || b != u {
			t.Fatalf("at +%s: the kernel payment %s, want %s; the unknown one %s, want %s", now.Sub(began), a, k, b, u)
		}
	}
	round("pending", "pending")
	now = began.Add(31 * time.Minute)
	round("pending", "failed")
	if _, err := outcomes.Exec(`INSERT INTO kernel_evidence (sha256, bytes, size) VALUES ('0x' || encode(sha256('x'), 'hex'), 'x', 1)`); err != nil {
		t.Fatal(err)
	}
	core := "0x" + strings.Repeat("c0", 32)
	if _, err := outcomes.Exec(`UPDATE kernel_leg_outcomes SET phase = 'verified', status = 'executed', evidence_sha256 = $1, file_sha256 = '0x' || encode(sha256('x'), 'hex')`, core); err != nil {
		t.Fatal(err)
	}
	round("completed", "failed")
	_, body := state(kernel)
	legs, _ := body["kernel_legs"].([]any)
	if body["proof_id"] != nil || len(legs) != 1 || legs[0].(map[string]any)["core_sha256"] != core {
		t.Fatalf("the answer names no evidence: %v", body)
	}
	if _, body = state(unknown); body["kernel_legs"] != nil || !strings.Contains(body["error_message"].(string), "no kernel payment") {
		t.Fatalf("%v", body)
	}
	// The feed keeps back what ended in the last seconds.
	if _, err := db.Exec(`UPDATE proof_requests SET completed_at = completed_at - interval '6 seconds' WHERE request_id IN ($1, $2)`, kernel, unknown); err != nil {
		t.Fatal(err)
	}
	_, page, _ := getFeed(t, h, url.Values{"since": {began.Add(-time.Minute).Format(time.RFC3339Nano)}, "limit": {"500"}}, nil)
	said := map[uuid.UUID]string{}
	for _, r := range page.Requests {
		said[r.RequestID] = r.Status
	}
	if said[kernel] != "completed" || said[unknown] != "failed" {
		t.Fatalf("the feed: %v", said)
	}
}

// C07-A11: the readers of one intent never answer "none" for a kernel payment that has legs.
func TestTheOldIntentReadersOnAKernelPayment(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	tx := strings.Repeat("ab", 32)
	away := NewTransactionCenterHandlers(&database.Repositories{}, "x", quiet).WithKernelPayments(&payments{err: context.DeadlineExceeded})
	with := NewTransactionCenterHandlers(&database.Repositories{}, "x", quiet).WithKernelPayments(&payments{list: []lifecycle.Payment{{TxHash: tx, Legs: []lifecycle.Leg{{LegIndex: 0, ChainID: "84532", Phase: "written", Status: "executed", EVMTx: "0xee"}}}}})
	without := NewTransactionCenterHandlers(&database.Repositories{}, "x", quiet)
	for name, x := range map[string]struct {
		h    *TransactionCenterHandlers
		path string
		code int
		says string
	}{
		"its legs":                     {with, "kernel:" + tx + "/legs", 200, `"evm_tx":"0xee"`},
		"an unknown one":               {with, "kernel:" + strings.Repeat("cd", 32) + "/legs", 404, "INTENT_NOT_FOUND"},
		"the database cannot be asked": {away, "kernel:" + tx + "/legs", 503, "KERNEL_LEGS_UNAVAILABLE"},
		"its proof":                    {with, "kernel:" + tx + "/proof", 404, "KERNEL_INTENT"},
		"its timeline":                 {with, "kernel:" + tx + "/timeline", 404, "KERNEL_INTENT"},
		"its attestations":             {with, "kernel:" + tx + "/attestations", 404, "KERNEL_INTENT"},
		"legs, and no source for them": {without, "kernel:" + tx + "/legs", 404, "KERNEL_INTENT"},
		"another path":                 {with, "kernel:" + tx + "/else", 404, "NOT_FOUND"},
	} {
		w := httptest.NewRecorder()
		x.h.HandleIntentRouting(w, httptest.NewRequest(http.MethodGet, "/api/v1/intents/"+x.path, nil))
		if w.Code != x.code || !strings.Contains(w.Body.String(), x.says) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}

// The tables that hold kernel and legacy rows together are read the same for both.
func TestTheLifecycleReadersOnAKernelPayment(t *testing.T) {
	db, repos := recordsDB(t)
	h := NewIntentLifecycleHandlers(repos, log.New(io.Discard, "", 0))
	legacyTx, class := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", ""), "refused"
	// what each row says; the kernel rows are those of lift/pkg/kernel/outcome Summarize
	for _, x := range []struct {
		id, status, mode string
		class            *string
	}{{"legacy", "complete", "sequential", nil}, {"kernel:", "in_process", "kernel_v1", nil}, {"kernel:", "settling", "kernel_v1", nil}, {"kernel:", "complete", "kernel_v1", nil},
		{"kernel:", "complete_partial", "kernel_v1", nil}, {"kernel:", "expired", "kernel_v1", nil}, {"kernel:", "failed", "kernel_v1", &class}} {
		tx := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
		id := x.id + tx
		if x.id == "legacy" {
			id = legacyTx
		}
		if _, err := db.Exec(`INSERT INTO intent_lifecycle (intent_id, accum_tx_hash, status, failure_class, target_chains, leg_count, legs_completed, legs_failed, execution_mode)
			VALUES ($1, $2, $3, $4, '{84532}', 1, 0, 0, $5)`, id, tx, x.status, x.class, x.mode); err != nil {
			t.Fatalf("%s: %v", x.status, err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM intent_lifecycle WHERE intent_id = $1`, id) })
		for path, f := range map[string]http.HandlerFunc{"/api/v1/intent/" + id: h.HandleGetByIntentID, "/api/v1/intent/tx/" + tx: h.HandleGetByTxHash, "/api/v1/intent/recent": h.HandleListRecent,
			"/api/v1/intent/status/" + x.status: h.HandleListByStatus} {
			w := httptest.NewRecorder()
			f(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), id) || !strings.Contains(w.Body.String(), x.status) {
				t.Errorf("%s of a row %s %s: %d %.200s", path, x.mode, x.status, w.Code, w.Body.String())
			}
		}
	}
}
