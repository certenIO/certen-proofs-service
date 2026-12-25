package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	"github.com/certen/proofs-service/pkg/outcome/worker"
	"github.com/certen/proofs-service/pkg/proofrequests"
)

// A page of the merged list is the page of both lists sorted together, for every order, offset and limit.
func TestAPageOfBothLists(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	base := time.Unix(1_700_000_000, 0)
	for n := range 400 {
		by, order := []string{"", "status"}[r.Intn(2)], []string{"", "asc"}[r.Intn(2)]
		make := func(name string, many int) (out []database.IntentSummary) {
			for i := range many {
				s := []string{"completed", "failed", "pending"}[r.Intn(3)]
				// distinct times, so that there is one right order
				out = append(out, database.IntentSummary{IntentID: fmt.Sprint(name, i), SortStatus: s, CreatedAt: base.Add(time.Duration(r.Int63n(1 << 40)))})
			}
			return out
		}
		kernel, rows := make("k", r.Intn(12)), make("s", r.Intn(12))
		first := kernelOrder(kernel, by, order)
		kernelOrder(rows, by, order)
		var want []database.IntentSummary // the merge, as slow as can be
		for k, s := kernel, rows; len(k)+len(s) > 0; {
			if len(s) == 0 || len(k) > 0 && first(k[0], s[0]) {
				want, k = append(want, k[0]), k[1:]
			} else {
				want, s = append(want, s[0]), s[1:]
			}
		}
		offset, limit := r.Intn(26), 1+r.Intn(26)
		got, err := merged(kernel, offset, limit, func(offset, limit int) ([]database.IntentSummary, error) {

			return rows[min(offset, len(rows)):min(offset+limit, len(rows))], nil
		}, first)
		if end := min(offset+limit, len(want)); err != nil || len(got) != max(0, end-offset) || len(got) > 0 && !reflect.DeepEqual(got, want[offset:end]) {
			t.Fatalf("round %d, %q %q, %d of the kernel and %d others, page %d+%d: %v", n, by, order, len(kernel), len(rows), offset, limit, err)
		}
	}
}

// payments is a fake of the worker's database.
type payments struct {
	list []lifecycle.Payment
	err  error
}

func (p *payments) All(context.Context) ([]lifecycle.Payment, error) {
	return slices.Clone(p.list), p.err
}
func (p *payments) Payment(_ context.Context, tx string) (*lifecycle.Payment, error) {
	for _, x := range p.list {
		if x.TxHash == database.TransactionHashKey(tx) {
			return &x, p.err
		}
	}
	return nil, p.err
}
func (p *payments) Legs(ctx context.Context, tx string) ([]lifecycle.Leg, error) {
	x, err := p.Payment(ctx, tx)
	if x == nil {
		return nil, err
	}
	return x.Legs, err
}

func hash64() string { return strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "") }

func quietLog() *log.Logger { return log.New(io.Discard, "", 0) }

func getJSON(t *testing.T, f http.HandlerFunc, path string) (int, map[string]any, string) {
	t.Helper()
	w := httptest.NewRecorder()
	f(w, httptest.NewRequest(http.MethodGet, path, nil))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
	}
	return w.Code, out, w.Body.String()
}

func ids(body map[string]any) (out []string) {
	list, _ := body["intents"].([]any)
	for _, x := range list {
		out = append(out, x.(map[string]any)["intent_id"].(string))
	}
	return out
}

func oldIntent(t *testing.T, db *sql.DB, user, adi string, at time.Time) string {
	t.Helper()
	id := "old-" + uuid.NewString()
	batch := uuid.New()
	for _, x := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO anchor_batches (id, batch_type) VALUES ($1, 'on_demand')`, []any{batch}},
		{`INSERT INTO batch_transactions (batch_id, tree_index, accumulate_tx_hash, account_url, intent_id, user_id, adi_url, from_chain, to_chain, created_at)
			VALUES ($1, 0, $2, $3, $4, $5, $3, 'accumulate', 'base-sepolia', $6)`, []any{batch, hash64(), adi, id, user, at}},
	} {
		if _, err := db.Exec(x.query, x.args...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM batch_transactions WHERE batch_id = $1`, batch)
		_, _ = db.Exec(`DELETE FROM anchor_batches WHERE id = $1`, batch)
	})
	return id
}

// The lists of a user and of the audit hold the kernel payments beside the old ones, in one order, and say of each leg whether it is proven.
func TestTheUserAndAuditListsHoldKernelPayments(t *testing.T) {
	db, repos := recordsDB(t)
	name := "acc://list" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12] + ".acme"
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	unproven := lifecycle.Leg{LegIndex: 0, ChainID: "84532", Phase: "evidence_built", Status: "executed"}
	proven := lifecycle.Leg{LegIndex: 0, ChainID: "84532", Phase: "written", Status: "executed", EVMTx: "0xee", CoreSHA256: "0xc0re", FileSHA256: "0xf1"}
	pay := func(minute int, legs ...lifecycle.Leg) lifecycle.Payment {
		return lifecycle.Payment{TxHash: hash64(), Principal: name + "/kernel", At: at.Add(time.Duration(minute) * time.Minute), Legs: legs}
	}
	newest, oldest := pay(9, unproven), pay(1, proven)
	source := &payments{list: []lifecycle.Payment{newest, oldest, {TxHash: hash64(), Principal: "acc://other.acme/kernel", At: at, Legs: []lifecycle.Leg{proven}}}}
	middle, last := oldIntent(t, db, name, name, at.Add(5*time.Minute)), oldIntent(t, db, name, name, at)
	h := NewTransactionCenterHandlers(repos, "x", quietLog())
	without := map[string]string{}
	user, audit := "/api/v1/user/"+strings.TrimPrefix(name, "acc://")+"/intents", "/api/v1/audit/intents?user_id="+url.QueryEscape(name)
	for path, f := range map[string]http.HandlerFunc{user: h.HandleGetUserIntents, audit: h.HandleSearchAuditTrail} {
		_, _, without[path] = getJSON(t, f, path)
	}
	h.WithKernelPayments(source)
	code, body, _ := getJSON(t, h.HandleSearchAuditTrail, audit)
	want := []string{newest.IntentID(), middle, oldest.IntentID(), last}
	if got := ids(body); code != 200 || !slices.Equal(got, want) || body["total_count"] != float64(4) || body["has_more"] != false {
		t.Fatalf("%d %v, want %v: %v", code, got, want, body)
	}
	rows := body["intents"].([]any)
	for i, x := range map[int]struct {
		status, word, sha string
		proven            bool
	}{0: {"pending", "executed_proof_pending", "", false}, 2: {"completed", "complete", "0xc0re", true}} {
		row := rows[i].(map[string]any)
		leg := row["kernel_legs"].([]any)[0].(map[string]any)
		sha, _ := leg["core_sha256"].(string)
		if row["status"] != x.status || row["lifecycle_status"] != x.word || row["governance_valid"] != x.proven || row["chained_proof_valid"] != x.proven || leg["proven"] != x.proven || sha != x.sha ||
			row["adi_url"] != name || row["to_chain"] != "base-sepolia" {
			t.Errorf("row %d: %v", i, row)
		}
	}
	// Pages, orders and filters.
	for query, want := range map[string][]string{
		"&limit=1&offset=1": {middle}, "&limit=2&offset=1": {middle, oldest.IntentID()}, "&limit=9&offset=4": nil, "&sort_order=asc": {last, oldest.IntentID(), middle, newest.IntentID()},
		"&intent_id=" + url.QueryEscape(oldest.IntentID()): {oldest.IntentID()}, "&target_chain=arbitrum-sepolia": nil, "&token_symbol=USDC": nil,
		"&created_after=" + url.QueryEscape(at.Add(4*time.Minute).Format(time.RFC3339)): {newest.IntentID(), middle},
	} {
		if _, body, _ := getJSON(t, h.HandleSearchAuditTrail, audit+query); !slices.Equal(ids(body), want) {
			t.Errorf("%s: %v, want %v", query, ids(body), want)
		}
	}
	// A user's list goes by the name of the payer. A user that is no name has what he had.
	if _, body, _ := getJSON(t, h.HandleGetUserIntents, user); !slices.Equal(ids(body), []string{newest.IntentID(), oldest.IntentID()}) {
		t.Errorf("the user's list: %v", ids(body))
	}
	uid := "uid" + uuid.NewString()
	his := oldIntent(t, db, uid, name, at)
	if _, body, _ := getJSON(t, h.HandleGetUserIntents, "/api/v1/user/"+uid+"/intents"); !slices.Equal(ids(body), []string{his}) {
		t.Errorf("another user's list: %v", ids(body))
	}
	// Not whole: refused, and not given as if there were no kernel payment.
	source.err = errors.New("away")
	for path, f := range map[string]http.HandlerFunc{user: h.HandleGetUserIntents, audit: h.HandleSearchAuditTrail} {
		if code, _, raw := getJSON(t, f, path); code != 503 || !strings.Contains(raw, kernelUnavailable) {
			t.Errorf("%s with the worker's database away: %d %s", path, code, raw)
		}
	}
	// Without kernel payments the answer is the one of before.
	source.err, source.list = nil, nil
	_, _ = db.Exec(`DELETE FROM batch_transactions WHERE intent_id = $1`, his)
	for path, f := range map[string]http.HandlerFunc{user: h.HandleGetUserIntents, audit: h.HandleSearchAuditTrail} {
		if _, _, raw := getJSON(t, f, path); raw != without[path] {
			t.Errorf("%s changed for old payments:\n%s\n%s", path, raw, without[path])
		}
	}
}

// The five lifecycle routes on the worker's own rows, through every phase, for a payment of which a validator wrote `complete` before.
func TestTheLifecycleRoutesFollowTheWorker(t *testing.T) {
	db, repos := recordsDB(t)
	outcomes := outcomeDB(t)
	tx, record, in := kernelPayment(t)
	raw, _ := json.Marshal(record)
	if _, err := outcomes.Exec(`INSERT INTO kernel_leg_outcomes (chain_id, kernel, kind, tx_hash, leg_index, accumulate_record, accumulate_operators) VALUES ($1, $2, 1, $3, 0, $4, 2)`,
		in.Legs[0].ChainID.String(), worker.Key(in.Legs[0], in.TxHash).Kernel, "0x"+tx, raw); err != nil {
		t.Fatal(err)
	}
	id, legacy, legacyTx := "kernel:"+tx, "legacy-"+uuid.NewString(), hash64()
	add := func(id, tx, status, mode string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO intent_lifecycle (intent_id, accum_tx_hash, status, execution_mode, created_at) VALUES ($1, $2, $3, $4, now())`, id, tx, status, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM intent_lifecycle WHERE intent_id = $1`, id) })
	}
	add(id, tx, "complete", "kernel_v1")
	add(legacy, legacyTx, "complete", "sequential")
	unknownTx := hash64()
	unknown := "kernel:" + unknownTx // a validator's row of a payment that the worker does not have
	add(unknown, unknownTx, "complete", "kernel_v1")
	h := NewIntentLifecycleHandlers(repos, quietLog()).WithKernelPayments(&proofrequests.Kernel{Reader: &lifecycle.Reader{DB: outcomes}})
	if _, err := outcomes.Exec(`INSERT INTO kernel_evidence (sha256, bytes, size) VALUES ('0x' || encode(sha256('x'), 'hex'), 'x', 1)`); err != nil {
		t.Fatal(err)
	}
	const evidence = `, evidence_sha256 = '0x` + "c0" + `', file_sha256 = '0x' || encode(sha256('x'), 'hex')`
	entry := hash64()
	adi, _, _ := strings.Cut(strings.TrimPrefix(in.Principal, "acc://"), "/")
	for _, x := range []struct {
		set, status string
		proven      bool
	}{
		{"", "in_process", false},
		{"phase = 'seen', status = 'executed', evm_tx = '0xee'", "settling", false},
		{"phase = 'observed', final = true", "executed_proof_pending", false},
		{"effects = 'unmet 0x" + strings.Repeat("ef", 32) + " 0,3 -', phase = 'evidence_built'" + evidence, "executed_proof_pending", false},
		{"phase = 'held', hold_reason = 'awaiting_committee'", "executed_proof_pending", false},
		{"phase = 'verified', hold_reason = NULL", "executed_proof_pending", true},
		{"phase = 'writing'", "executed_proof_pending", true},
		{"phase = 'written', entry_position = 7, entry_hash = '0x" + entry + "', entry_tx = '0x" + entry + "'", "complete", true},
		{"status = 'not_executed', reason = 'window_passed', evm_tx = NULL", "expired", true},
	} {
		if strings.Contains(x.set, "entry_tx") {
			// The writer's migration adds the place of the entry. Before it there is none to show, and every step until here was read without it.
			if _, body, _ := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id); body["write_back_tx"] != nil {
				t.Errorf("a write-back out of nowhere: %v", body)
			}
			if _, err := outcomes.Exec(`ALTER TABLE kernel_leg_outcomes ADD COLUMN IF NOT EXISTS entry_tx text, ADD COLUMN IF NOT EXISTS entry_hash text, ADD COLUMN IF NOT EXISTS entry_position numeric`); err != nil {
				t.Fatal(err)
			}
		}
		if x.set != "" {
			if _, err := outcomes.Exec(`UPDATE kernel_leg_outcomes SET ` + x.set); err != nil {
				t.Fatal(x.set, err)
			}
		}
		for path, f := range map[string]http.HandlerFunc{"/api/v1/intent/" + id: h.HandleGetByIntentID, "/api/v1/intent/tx/" + tx: h.HandleGetByTxHash} {
			code, body, raw := getJSON(t, f, path)
			if code != 200 || body["status"] != x.status || body["execution_mode"] != "kernel_v1" || !strings.Contains(raw, fmt.Sprintf(`"proven":%v`, x.proven)) || strings.Contains(raw, `"core_sha256"`) != x.proven ||
				strings.Contains(raw, `"effects":{"verdict":"unmet","declaration":"0x`+strings.Repeat("ef", 32)+`","unmet":[0,3]}`) != x.proven || !x.proven && strings.Contains(raw, "effects") {
				t.Errorf("%s after %q: %d %s", path, x.set, code, raw)
			}
		}
		_, body, _ := getJSON(t, h.HandleListByStatus, "/api/v1/intent/status/"+x.status+"?limit=1000")
		if !slices.Contains(ids(body), id) {
			t.Errorf("after %q it is not in the list of %s", x.set, x.status)
		}
		// The validator's word does not stand beside it.
		_, done, _ := getJSON(t, h.HandleListByStatus, "/api/v1/intent/status/complete?limit=1000")
		if slices.Contains(ids(done), id) != (x.status == "complete") || !slices.Contains(ids(done), legacy) || !slices.Contains(ids(done), unknown) {
			t.Errorf("after %q the list of complete ones is %v", x.set, ids(done))
		}
	}
	if _, body, _ := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id); body["write_back_tx"] != "0x"+entry {
		t.Errorf("the write-back is not shown: %v", body)
	}
	_, body, _ := getJSON(t, h.HandleListRecent, "/api/v1/intent/recent?limit=1000")
	if n := len(slices.DeleteFunc(ids(body), func(x string) bool { return x != id })); n != 1 {
		t.Errorf("it stands %d times among the recent ones", n)
	}
	if _, body, _ := getJSON(t, h.HandleListByUser, "/api/v1/intent/user/"+adi); !slices.Equal(ids(body), []string{id}) {
		t.Errorf("the list of %s: %v", adi, ids(body))
	}
	// The chain has replaced the block, and gives another outcome: the payment says what holds now, with its own proof, and what was written first stands beside it.
	_, before, _ := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id)
	if _, err := outcomes.Exec(`INSERT INTO kernel_outcome_corrections (chain_id, kernel, kind, tx_hash, about, block_number, block_hash, found_hash, outcome, blocks, evidence_sha256, file_sha256)
		SELECT chain_id, kernel, kind, tx_hash, 'block_replaced', 9, '0x' || repeat('a1', 32), '0x' || repeat('b2', 32), NULL::jsonb, '[]'::jsonb, NULL, NULL FROM kernel_leg_outcomes
		UNION ALL SELECT chain_id, kernel, kind, tx_hash, 'outcome', 11, '0x' || repeat('c3', 32), NULL, jsonb_build_object('Status', 'executed', 'Effect', 'met', 'Tx', '0xf00d', 'Evidence', '0x' || repeat('d4', 32), 'File', file_sha256), '[]', '0x' || repeat('d4', 32), file_sha256 FROM kernel_leg_outcomes`); err != nil {
		t.Fatal(err)
	}
	_, body, raw2 := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id)
	for _, want := range []string{`"about":"block_replaced","block_number":"9"`, `"found_hash":"0xb2`, `"about":"outcome","block_number":"11"`, `"status":"executed","evm_tx":"0xf00d","core_sha256":"0xd4`} {
		if !strings.Contains(raw2, want) {
			t.Errorf("the correction is not shown, %s: %s", want, raw2)
		}
	}
	leg := func(body map[string]any) map[string]any { return body["kernel_legs"].([]any)[0].(map[string]any) }
	first := map[string]any{}
	for _, name := range []string{"status", "reason", "evm_tx", "write_back_tx", "core_sha256", "file_sha256"} {
		if v, ok := leg(before)[name]; ok {
			first[name] = v
		}
	}
	if now := leg(body); body["status"] != "complete" || now["evm_tx"] != "0xf00d" || now["core_sha256"] != "0x"+strings.Repeat("d4", 32) || now["unsettled"] != nil || !reflect.DeepEqual(now["effects"], map[string]any{"verdict": "met"}) || !reflect.DeepEqual(now["first_outcome"], first) {
		t.Errorf("what holds now is not told, or not what was written first: %s", raw2)
	}
	if body["write_back_tx"] != nil {
		t.Errorf("the first entry stands as if it said the outcome of now: %s", raw2)
	}
	// Its correction stands on the account.
	if _, err := outcomes.Exec(`INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, accumulate_tx, position, receipt, corrects)
		SELECT chain_id, kernel, kind, tx_hash, '0x' || repeat('d4', 32), 'written', 'acc://w.acme/results', 'test', '{}', '0x' || encode(sha256(sha256('{}')), 'hex'), '0x' || repeat('e5', 32), 7, '{}', entry_hash FROM kernel_leg_outcomes`); err != nil {
		t.Fatal(err)
	}
	if _, body, raw := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id); body["write_back_tx"] != "0x"+strings.Repeat("e5", 32) {
		t.Errorf("the entry of the correction is not shown: %s", raw)
	}
	// The block is replaced once more, and nobody knows yet by what.
	if _, err := outcomes.Exec(`INSERT INTO kernel_outcome_corrections (chain_id, kernel, kind, tx_hash, about, block_number, block_hash, found_hash, blocks)
		SELECT chain_id, kernel, kind, tx_hash, 'block_replaced', 11, '0x' || repeat('c3', 32), '0x' || repeat('b7', 32), '[]' FROM kernel_leg_outcomes`); err != nil {
		t.Fatal(err)
	}
	if _, body, raw := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id); leg(body)["unsettled"] != true || leg(body)["evm_tx"] != "0xf00d" {
		t.Errorf("it is not told that the outcome is not settled: %s", raw)
	}
	// A login that may not read the corrections gets a fault, and never the first outcome as if it held.
	for _, table := range []string{"kernel_outcome_corrections", "kernel_correction_entries"} {
		if _, err := outcomes.Exec(`ALTER TABLE ` + table + ` RENAME COLUMN tx_hash TO tx_hidden`); err != nil {
			t.Fatal(err)
		}
		if code, _, raw := getJSON(t, h.HandleGetByIntentID, "/api/v1/intent/"+id); code != 503 || !strings.Contains(raw, kernelUnavailable) {
			t.Errorf("%s cannot be read: %d %s", table, code, raw)
		}
		if _, err := outcomes.Exec(`ALTER TABLE ` + table + ` RENAME COLUMN tx_hidden TO tx_hash`); err != nil {
			t.Fatal(err)
		}
	}
	// With the worker's database away a legacy intent is read as before, and a kernel payment is not answered from the validator's row.
	h.WithKernelPayments(&payments{err: errors.New("away")})
	if code, _, _ := getJSON(t, h.HandleGetByTxHash, "/api/v1/intent/tx/"+legacyTx); code != 200 {
		t.Errorf("the legacy intent: %d", code)
	}
	for path, f := range map[string]http.HandlerFunc{"/api/v1/intent/" + id: h.HandleGetByIntentID, "/api/v1/intent/tx/" + tx: h.HandleGetByTxHash, "/api/v1/intent/recent": h.HandleListRecent} {
		if code, _, raw := getJSON(t, f, path); code != 503 || !strings.Contains(raw, kernelUnavailable) {
			t.Errorf("%s: %d %s", path, code, raw)
		}
	}
}

// An export holds a row for each leg, `verified` only when it is proven, and the newest of both kinds up to the limit.
func TestAnExportHoldsKernelPayments(t *testing.T) {
	at := time.Unix(1_790_000_000, 0).UTC()
	written := lifecycle.Leg{LegIndex: 0, ChainID: "84532", Phase: "written", Status: "executed", EVMTx: "0xee", CoreSHA256: "0xc0re", FileSHA256: "0xf1"}
	built := lifecycle.Leg{LegIndex: 1, ChainID: "421614", Phase: "evidence_built", Status: "executed"}
	source := &payments{list: []lifecycle.Payment{{TxHash: hash64(), Principal: "acc://a.acme/kernel", At: at, Legs: []lifecycle.Leg{written, built}}}}
	h := (&BulkHandlers{logger: quietLog()}).WithKernelPayments(source)
	count := func(r BulkExportRequest) int {
		t.Helper()
		l, err := h.kernelExports(context.Background(), &r)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	for name, x := range map[string]struct {
		r BulkExportRequest
		n int
	}{
		"all": {BulkExportRequest{}, 2}, "proven": {BulkExportRequest{Status: []string{"verified"}}, 1}, "pending": {BulkExportRequest{Status: []string{"pending"}}, 1},
		"another account": {BulkExportRequest{AccountURLs: []string{"acc://b.acme"}}, 0}, "the account": {BulkExportRequest{AccountURLs: []string{"acc://a.acme/kernel"}}, 2},
		"a level": {BulkExportRequest{GovernanceLevels: []string{"G2"}}, 0}, "another type": {BulkExportRequest{ProofTypes: []string{"merkle"}}, 0},
		"later": {BulkExportRequest{DateRange: &DateRange{at.Add(time.Second), at.Add(time.Hour)}}, 0},
	} {
		if n := count(x.r); n != x.n {
			t.Errorf("%s: %d rows, want %d", name, n, x.n)
		}
	}
	list, _ := h.kernelExports(context.Background(), &BulkExportRequest{})
	old := []database.ProofArtifact{{ProofID: uuid.New(), ProofType: database.ProofTypeMerkle, Status: database.ProofStatusVerified, CreatedAt: at}}
	for _, attestations := range []bool{false, true} {
		var b bytes.Buffer
		h.writeCSVExport(&b, old, list, &ExportJob{Request: &BulkExportRequest{IncludeAttestations: attestations}}, nil)
		rows, err := csv.NewReader(&b).ReadAll() // refuses rows of another length
		if err != nil || len(rows) != 4 {
			t.Fatal(len(rows), err)
		}
		field := func(row int, name string) string { return rows[row][slices.Index(rows[0], name)] }
		if field(1, "kernel_phase") != "" || field(1, "status") != "verified" || field(2, "status") != "verified" || field(2, "kernel_evidence_sha256") != "0xc0re" || field(2, "kernel_state") != "settled" ||
			field(3, "status") != "pending" || field(3, "kernel_evidence_sha256") != "" || field(3, "kernel_chain_id") != "421614" || field(3, "proof_type") != "kernel" {
			t.Errorf("%v", rows)
		}
	}
	// A service that does not know them writes the file of before.
	var b bytes.Buffer
	(&BulkHandlers{}).writeCSVExport(&b, old, nil, &ExportJob{Request: &BulkExportRequest{}}, nil)
	if strings.Contains(b.String(), "kernel") {
		t.Error(b.String())
	}
	// Of two kinds the newest stay: minutes 9 and 5 of the one, 7 and 1 of the other.
	minute := func(m int) time.Time { return at.Add(time.Duration(m) * time.Minute) }
	proofs := []database.ProofArtifact{{CreatedAt: minute(9)}, {CreatedAt: minute(5)}}
	legs := []kernelExport{{payment: lifecycle.Payment{At: minute(7)}}, {payment: lifecycle.Payment{At: minute(1)}}}
	for limit, want := range [][2]int{{0, 0}, {1, 0}, {1, 1}, {2, 1}, {2, 2}, {2, 2}} {
		if p, k := newest(proofs, legs, limit); len(p) != want[0] || len(k) != want[1] {
			t.Errorf("the newest %d: %d and %d, want %v", limit, len(p), len(k), want)
		}
	}
	source.err = errors.New("away")
	if _, err := h.kernelExports(context.Background(), &BulkExportRequest{}); !errors.As(err, &errKernel{}) {
		t.Errorf("an export without them: %v", err)
	}
}

func TestAnExportJobOnTheDatabase(t *testing.T) {
	_, repos := recordsDB(t)
	at := time.Now().UTC()
	leg := lifecycle.Leg{ChainID: "84532", Phase: "written", Status: "executed", CoreSHA256: "0xc0re", FileSHA256: "0xf1"}
	source := &payments{list: []lifecycle.Payment{{TxHash: hash64(), Principal: "acc://job.acme/kernel", At: at, Legs: []lifecycle.Leg{leg}}, {TxHash: hash64(), Principal: "acc://job.acme/kernel", At: at.Add(-time.Hour), Legs: []lifecycle.Leg{leg}}}}
	h := (&BulkHandlers{logger: quietLog(), repos: repos}).WithKernelPayments(source)
	run := func(limit int) *ExportJob {
		job := &ExportJob{JobID: uuid.New(), Request: &BulkExportRequest{AccountURLs: []string{"acc://job.acme/kernel"}, Limit: limit}}
		h.processExportJob(job)
		return job
	}
	job := run(1)
	z, err := gzip.NewReader(bytes.NewReader(job.FileData))
	if err != nil {
		t.Fatal(job.Status, job.Error, err)
	}
	raw, _ := io.ReadAll(z)
	if job.Status != "completed" || job.ProcessedCount != 1 || strings.Count(string(raw), "\n") != 1 || !strings.Contains(string(raw), source.list[0].TxHash) || !strings.Contains(string(raw), `"core_sha256":"0xc0re"`) {
		t.Errorf("%s %d %s", job.Status, job.ProcessedCount, raw)
	}
	source.err = errors.New("away")
	if job := run(1); job.Status != "failed" || job.Error != kernelUnavailableText || job.FileData != nil {
		t.Errorf("%s %q", job.Status, job.Error)
	}
}
