package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/config"
	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	"github.com/certen/proofs-service/pkg/server"
)

// worker has the payments of the outcome worker.
type worker []lifecycle.Payment

func (w worker) All(context.Context) ([]lifecycle.Payment, error) { return slices.Clone(w), nil }
func (w worker) Payment(_ context.Context, tx string) (*lifecycle.Payment, error) {
	for _, p := range w {
		if p.TxHash == database.TransactionHashKey(tx) {
			return &p, nil
		}
	}
	return nil, nil
}
func (w worker) Legs(ctx context.Context, tx string) ([]lifecycle.Leg, error) {
	p, err := w.Payment(ctx, tx)
	if p == nil {
		return nil, err
	}
	return p.Legs, err
}

// owners are the identities that each user has proven.
type owners map[string][]string

func (o owners) Of(_ context.Context, uid string) ([]string, error) { return o[uid], nil }

func bare() string { return strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "") }

// question is one way to ask a route. TX, REQUEST, JOB, IDENTITY and UID stand for those of the payment that is asked about.
type question struct{ method, path, body string }

func get(paths ...string) (out []question) {
	for _, p := range paths {
		out = append(out, question{http.MethodGet, p, ""})
	}
	return out
}

// questions say how each route is asked about one payment. A route that takes no name of a payment is asked for what it gives.
var questions = map[string][]question{
	"/health":                           get("/health"),
	"/metrics":                          get("/metrics"),
	"/api/v1/proofs/tx/":                get("/api/v1/proofs/tx/TX", "/api/v1/proofs/tx/acc://TX@IDENTITY/kernel"),
	"/api/v1/proofs/account/":           get("/api/v1/proofs/account/acc://IDENTITY/kernel", "/api/v1/proofs/account/acc://IDENTITY"),
	"/api/v1/proofs/batch/":             get("/api/v1/proofs/batch/REQUEST"),
	"/api/v1/proofs/anchor/":            get("/api/v1/proofs/anchor/0xTX"),
	"/api/v1/proofs/query":              {{http.MethodPost, "/api/v1/proofs/query", `{"accum_tx_hash":"TX"}`}, {http.MethodPost, "/api/v1/proofs/query", `{"account_url":"acc://IDENTITY/kernel"}`}},
	"/api/v1/proofs/chain-tx/":          get("/api/v1/proofs/chain-tx/0xTX"),
	"/api/v1/proofs/request":            {{http.MethodPost, "/api/v1/proofs/request", `{"accum_tx_hash":"TX","proof_class":"on_demand"}`}},
	"/api/v1/proofs/request/":           get("/api/v1/proofs/request/REQUEST"),
	"/api/v1/proofs/requests/completed": get("/api/v1/proofs/requests/completed"),
	"/api/v1/proofs/verify/merkle":      {{http.MethodPost, "/api/v1/proofs/verify/merkle", `{"proof_id":"REQUEST","leaf_hash":"TX"}`}},
	"/api/v1/proofs/verify/governance":  {{http.MethodPost, "/api/v1/proofs/verify/governance", `{"proof_id":"REQUEST"}`}},
	"/api/v1/proofs/stats":              get("/api/v1/proofs/stats"),
	"/api/v1/system/health":             get("/api/v1/system/health"),
	"/api/v1/proofs/bulk/export":        {{http.MethodPost, "/api/v1/proofs/bulk/export", `{"account_urls":["acc://IDENTITY"],"format":"csv"}`}},
	"/api/v1/proofs/bulk/export/":       get("/api/v1/proofs/bulk/export/JOB"),
	"/api/v1/intent/recent":             get("/api/v1/intent/recent?limit=1000"),
	"/api/v1/intent/status/":            get("/api/v1/intent/status/complete?limit=1000", "/api/v1/intent/status/executed_proof_pending"),
	"/api/v1/intent/user/":              get("/api/v1/intent/user/UID", "/api/v1/intent/user/IDENTITY"),
	"/api/v1/intent/tx/":                get("/api/v1/intent/tx/TX/lifecycle", "/api/v1/intent/tx/acc://TX@IDENTITY/kernel/lifecycle"),
	"/api/v1/intent/":                   get("/api/v1/intent/kernel:TX/lifecycle", "/api/v1/intent/kernel:TX", "/api/v1/intent/TX/lifecycle"),
	"/api/v1/intents/":                  get("/api/v1/intents/kernel:TX/legs", "/api/v1/intents/kernel:TX/proof", "/api/v1/intents/kernel:TX/timeline", "/api/v1/intents/kernel:TX/attestations", "/api/v1/intents/TX/legs", "/api/v1/intents/TX/proof"),
	"/api/v1/user/":                     get("/api/v1/user/UID/intents", "/api/v1/user/IDENTITY/intents"),
	"/api/v1/audit/intents":             get("/api/v1/audit/intents?limit=1000", "/api/v1/audit/intents?adi_url=acc://IDENTITY", "/api/v1/audit/intents?user_id=IDENTITY", "/api/v1/audit/intents?intent_id=kernel:TX"),
	"/api/v1/identities":                get("/api/v1/identities"),
	"/api/v1/identities/":               get("/api/v1/identities/TX"),
	"/api/v1/kernel/evidence/":          get("/api/v1/kernel/evidence/TX/0", "/api/v1/kernel/evidence/kernel:TX/0", "/api/v1/kernel/evidence/TX/7", "/api/v1/kernel/evidence/TX/0/level", "/api/v1/kernel/evidence/TX/0/newest"),
	"/api/v1/certen-proofs/":            get("/api/v1/certen-proofs/tx/TX", "/api/v1/certen-proofs/REQUEST"),
	"/api/v1/validator-sets/":           get("/api/v1/validator-sets/REQUEST"),
	"/api/v1/proof-cycles/incomplete":   get("/api/v1/proof-cycles/incomplete"),
	"/api/v1/proof-requests/":           get("/api/v1/proof-requests/REQUEST", "/api/v1/proof-requests/requester/REQUESTER"),
	"/api/v1/batches/":                  get("/api/v1/batches/REQUEST"),
	"/api/v1/proofs/":                   get("/api/v1/proofs/REQUEST", "/api/v1/proofs/REQUEST/v2", "/api/v1/proofs/REQUEST/contract-identity", "/api/v1/proofs/REQUEST/finality", "/api/v1/proofs/REQUEST/bundle", "/api/v1/proofs/REQUEST/bundle/verify", "/api/v1/proofs/REQUEST/custody", "/api/v1/proofs/REQUEST/layers", "/api/v1/proofs/REQUEST/governance", "/api/v1/proofs/REQUEST/attestations", "/api/v1/proofs/REQUEST/certen", "/api/v1/proofs/REQUEST/cycle", "/api/v1/proofs/REQUEST/results"),
}

// passing are parts of an answer that no two answers share.
var passing = regexp.MustCompile(`"(job_id|request_id|retrieved_at|generated_at|timestamp|uptime_seconds|latency_ms|created_at)":("[^"]*"|\d+)`)

// Every route of this service, asked by a signed-in user about a kernel payment of somebody else, answers just as about one that there is not.
func TestNoRouteTellsOfAnothersPayment(t *testing.T) {
	at := os.Getenv("CERTEN_TEST_DB")
	if at == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI")
		}
		t.Skip("CERTEN_TEST_DB not set: the routes need the shared schema")
	}
	db, err := sql.Open("postgres", at)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repos := database.NewRepositories(database.NewClientFromDB(db))
	ctx := t.Context()
	do := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}

	// Bob's payment has everything that a payment can have here; the other name has nothing.
	tag := bare()[:12]
	file := []byte(`{"file":"` + tag + `"}`)
	names := func(tx, who string) map[string]string {
		return map[string]string{"TX": tx, "IDENTITY": who + tag + ".acme", "REQUEST": uuid.NewString(), "JOB": uuid.NewString(), "REQUESTER": who + "-asks-" + tag, "UID": "alice" + tag}
	}
	bob, none := names(bare(), "bob"), names(bare(), "eve")
	var payments worker
	for _, tx := range []string{bob["TX"], bare()} {
		payments = append(payments, lifecycle.Payment{TxHash: tx, Principal: "acc://" + bob["IDENTITY"] + "/kernel", At: time.Now(), Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "written", Status: "executed",
			EVMTx: "0x" + bare(), CoreSHA256: "0x" + bare(), FileSHA256: "0x" + bare()}}})
		do(`INSERT INTO intent_lifecycle (intent_id, accum_tx_hash, status, target_chains, leg_count, legs_completed, legs_failed, execution_mode, user_id) VALUES ('kernel:' || $1::text, $1, 'complete', '{84532}', 1, 1, 0, 'kernel_v1', $2)`, tx, bob["UID"])
		do(`INSERT INTO intent_member_outcomes (intent_id, chain_id, settlement, proof_cycle, legs, recorded_at) VALUES ('kernel:' || $1::text, 84532, 'settled', 'written', 1, now() - interval '1 hour')`, tx)
	}
	do(`INSERT INTO proof_requests (request_id, accum_tx_hash, proof_class, status, requester_id, completed_at, created_at) VALUES ($1, $2, 'on_demand', 'completed', $3, now() - interval '1 hour', date_trunc('day', now()))`, bob["REQUEST"], bob["TX"], bob["REQUESTER"])
	do(`INSERT INTO proof_requests (request_id, accum_tx_hash, proof_class, status, requester_id, created_at) VALUES ($1, $2, 'on_demand', 'pending', $3, date_trunc('day', now()))`, none["REQUEST"], none["TX"], none["REQUESTER"])
	secret := bare()
	hash := sha256.Sum256([]byte(secret))
	key, err := repos.ProofArtifacts.CreateAPIKey(ctx, &database.NewAPIKey{KeyHash: hash[:], ClientName: "routes-test", ClientType: "service", IsActive: true, CanReadProofs: true, CanRequestProofs: true, CanBulkDownload: true, RateLimitPerMin: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, p := range payments {
			do(`DELETE FROM intent_member_outcomes WHERE intent_id = 'kernel:' || $1::text`, p.TxHash)
			do(`DELETE FROM intent_lifecycle WHERE accum_tx_hash = $1`, p.TxHash)
		}
		do(`DELETE FROM proof_requests WHERE accum_tx_hash IN ($1, $2)`, bob["TX"], none["TX"])
		do(`DELETE FROM api_keys WHERE key_id = $1`, key.KeyID)
	}()

	list := routes(service{cfg: &config.Config{ValidatorID: "routes-test", RateLimitRequests: 100000}, repos: repos, connected: true, logger: log.New(io.Discard, "", 0),
		seen:     &server.Viewer{KernelPayments: payments, Identities: owners{bob["UID"]: {"acc://alice" + tag + ".acme"}, "bob": {"acc://" + bob["IDENTITY"]}}},
		evidence: func(context.Context, string) ([]byte, error) { return file, errors.New("not in this test") }, asked: newRequests(),
		level: func(context.Context, string) (server.Level, error) { return server.Level{File: tag, Level: 3}, nil }})
	mux := http.NewServeMux()
	for _, r := range list {
		mux.HandleFunc(r.pattern, r.handle)
	}
	handler := server.PreserveRawPathMiddleware(mux)
	ask := func(who server.Principal, q question, about map[string]string) (int, string) {
		t.Helper()
		var fill []string
		for _, name := range []string{"REQUESTER", "REQUEST", "IDENTITY", "JOB", "UID", "TX"} {
			fill = append(fill, name, about[name])
		}
		r := httptest.NewRequest(q.method, strings.NewReplacer(fill...).Replace(q.path), strings.NewReader(strings.NewReplacer(fill...).Replace(q.body)))
		r.Header.Set("X-API-Key", secret)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r.WithContext(server.WithPrincipal(ctx, who)))
		return w.Code, w.Body.String()
	}
	service, alice := server.Principal{Type: server.PrincipalService}, server.Principal{Type: server.PrincipalUser, UID: bob["UID"]}

	// An export that Bob asked for: its count and its file are about his payments.
	_, body := ask(server.Principal{Type: server.PrincipalUser, UID: "bob"}, questions["/api/v1/proofs/bulk/export"][0], bob)
	var job struct {
		ID    string `json:"job_id"`
		Count int    `json:"estimated_count"`
	}
	if err := json.Unmarshal([]byte(body), &job); err != nil || job.Count != len(payments) {
		t.Fatal(body, err)
	}
	bob["JOB"] = job.ID

	secrets := []string{"kernel:" + payments[0].TxHash, payments[1].TxHash}
	for _, p := range payments {
		secrets = append(secrets, p.Legs[0].EVMTx, p.Legs[0].CoreSHA256, p.Legs[0].FileSHA256)
	}
	told := 0
	for _, r := range list {
		if len(questions[r.pattern]) == 0 {
			t.Errorf("the route %s is not asked: write into questions how it can be asked for a payment", r.pattern)
		}
		for _, q := range questions[r.pattern] {
			if _, pattern := mux.Handler(httptest.NewRequest(q.method, strings.SplitN(q.path, "://", 2)[0], nil)); pattern != r.pattern {
				t.Errorf("%s asks %s, and not %s", q.path, pattern, r.pattern)
			}
			plain := func(who server.Principal, about map[string]string) string {
				code, body := ask(who, q, about)
				if code == http.StatusMovedPermanently || code == http.StatusTemporaryRedirect || code == http.StatusMethodNotAllowed {
					t.Errorf("%s %s is not asked in the right way: %d", q.method, q.path, code)
				}
				for _, s := range secrets { // what is not in the question must not be in the answer
					if who == alice && strings.Contains(body, s) && !strings.Contains(q.path, "TX") {
						t.Errorf("%s tells of %s: %.300s", q.path, s, body)
					}
				}
				for name, value := range about {
					body = strings.ReplaceAll(body, value, name)
				}
				return http.StatusText(code) + " " + passing.ReplaceAllString(body, `"$1":0`)
			}
			if of, no := plain(alice, bob), plain(alice, none); of != no {
				t.Errorf("%s %s about another's payment:\n%.400s\nand about none:\n%.400s", q.method, q.path, of, no)
			}
			if of, no := plain(service, bob), plain(service, none); of != no {
				told++ // the gateway is told: there was something to hide
			}
		}
	}
	if told < 15 {
		t.Errorf("only %d questions have another answer for the gateway, so this test asks of little", told)
	}
	for pattern := range questions {
		if !slices.ContainsFunc(list, func(r route) bool { return r.pattern == pattern }) {
			t.Errorf("there is no route %s", pattern)
		}
	}
}
