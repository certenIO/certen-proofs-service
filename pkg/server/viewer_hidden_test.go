package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	"github.com/certen/proofs-service/pkg/proofrequests"
)

// sharedRow is what a validator wrote of a kernel payment into the shared table.
func sharedRow(t *testing.T, db *sql.DB, tx, user string) {
	t.Helper()
	id := lifecycle.IntentIDPrefix + tx
	if _, err := db.Exec(`INSERT INTO intent_lifecycle (intent_id, accum_tx_hash, status, target_chains, leg_count, legs_completed, legs_failed, execution_mode, user_id)
		VALUES ($1, $2, 'complete', '{84532}', 1, 1, 0, 'kernel_v1', $3)`, id, tx, user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM intent_lifecycle WHERE intent_id = $1`, id) })
}

// A payment that the caller may not see is answered for as one that there is not, also where a validator wrote a row of it into the shared table.
func TestAHiddenPaymentIsAnsweredForAsNone(t *testing.T) {
	db, repos := recordsDB(t)
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	bob, uid := "acc://bob"+tag+".acme", "uid"+tag
	theirs := lifecycle.Payment{TxHash: hash64(), Principal: bob + "/kernel", At: time.Now(), Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "seen"}}}
	unread, none := hash64(), hash64() // one that only the validators have, and one that nobody has
	sharedRow(t, db, theirs.TxHash, bob)
	sharedRow(t, db, unread, uid)
	ids := &proven{of: map[string][]string{uid: {"acc://alice" + tag + ".acme"}}}
	source := &payments{list: []lifecycle.Payment{theirs}}
	user := &Principal{Type: PrincipalUser, UID: uid}
	for name, seen := range map[string]*Viewer{"with identities": {source, ids, nil}, "without identities": {source, nil, nil}, "without the worker": nil} {
		lc := NewIntentLifecycleHandlers(repos, quietLog())
		tc := NewTransactionCenterHandlers(repos, "", quietLog())
		if seen != nil {
			lc.WithKernelPayments(seen)
			tc.WithKernelPayments(seen)
		}
		ask := func(f http.HandlerFunc, path, tx string) string {
			t.Helper()
			code, body, _ := call(f, user, http.MethodGet, strings.ReplaceAll(path, "TX", tx), "")
			return http.StatusText(code) + " " + strings.ReplaceAll(strings.ReplaceAll(body, tx, "TX"), strings.ToUpper(tx), "TX")
		}
		for _, c := range []struct {
			f    http.HandlerFunc
			path string
		}{
			{lc.HandleGetByIntentID, "/api/v1/intent/kernel:TX/lifecycle"}, {lc.HandleGetByIntentID, "/api/v1/intent/kernel:TX"},
			{lc.HandleGetByTxHash, "/api/v1/intent/tx/TX/lifecycle"}, {lc.HandleGetByTxHash, "/api/v1/intent/tx/acc://TX@" + bob[6:] + "/kernel/lifecycle"},
			{tc.HandleIntentRouting, "/api/v1/intents/kernel:TX/legs"}, {tc.HandleIntentRouting, "/api/v1/intents/kernel:TX/proof"},
		} {
			want := ask(c.f, c.path, none)
			if !strings.HasPrefix(want, "Not Found ") {
				t.Fatalf("%s, %s of no payment: %s", name, c.path, want)
			}
			for which, tx := range map[string]string{"another's": theirs.TxHash, "one of the validators only": unread, "another's in capitals": strings.ToUpper(theirs.TxHash)} {
				if got := ask(c.f, c.path, tx); got != want {
					t.Errorf("%s, %s of %s:\n%.300s\nand of none:\n%s", name, c.path, which, got, want)
				}
			}
		}
		for _, c := range []struct {
			f    http.HandlerFunc
			path string
		}{{lc.HandleListRecent, "/api/v1/intent/recent"}, {lc.HandleListByStatus, "/api/v1/intent/status/complete"}, {lc.HandleListByUser, "/api/v1/intent/user/" + uid},
			{tc.HandleSearchAuditTrail, "/api/v1/audit/intents"}, {tc.HandleSearchAuditTrail, "/api/v1/audit/intents?adi_url=" + bob}, {tc.HandleGetUserIntents, "/api/v1/user/" + uid + "/intents"}} {
			if code, body, _ := call(c.f, user, http.MethodGet, c.path, ""); code != 200 || strings.Contains(body, theirs.TxHash) || strings.Contains(body, unread) {
				t.Errorf("%s, %s holds a payment that is not the user's: %d %.300s", name, c.path, code, body)
			}
		}
		// The gateway goes on reading what is there.
		if code, body, _ := call(lc.HandleGetByIntentID, &Principal{Type: PrincipalService}, http.MethodGet, "/api/v1/intent/kernel:"+unread+"/lifecycle", ""); code != 200 || !strings.Contains(body, unread) {
			t.Errorf("%s, the gateway: %d %s", name, code, body)
		}
	}

	// While the identities are not known, that a payment exists is not told either.
	ids.err = identity.ErrUnchecked
	lc := NewIntentLifecycleHandlers(repos, quietLog()).WithKernelPayments(&Viewer{source, ids, nil})
	for _, tx := range []string{theirs.TxHash, unread, none} {
		if code, body, _ := call(lc.HandleGetByIntentID, user, http.MethodGet, "/api/v1/intent/kernel:"+tx+"/lifecycle", ""); code != 503 || codeOf(body) != kernelUnavailable {
			t.Errorf("while the identities are not known: %d %s", code, body)
		}
	}
}

// A request for a payment that the caller may not see is answered for as one for a transaction that nobody knows: waiting until its deadline, then failed,
// with the same words and at the same time after it was made. Whatever became of it in truth.
func TestTheStatusOfARequestIsForThoseWhoSeeThePayment(t *testing.T) {
	db, repos := recordsDB(t)
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	bob := "acc://bob" + tag + ".acme"
	theirs := lifecycle.Payment{TxHash: hash64(), Principal: bob + "/kernel", At: time.Now(),
		Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "verified", Status: "executed", CoreSHA256: "0xcc", FileSHA256: "0xff"}}}
	none := hash64()
	f := &proofrequests.Fulfiller{OnDemand: 30 * time.Minute, OnCadence: 24 * time.Hour}
	source, ids := &payments{list: []lifecycle.Payment{theirs}}, &proven{of: map[string][]string{"bob": {bob}, "alice": {"acc://alice.acme"}}}
	ask := func(tx, class, status string, ago time.Duration, why any) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if _, err := db.Exec(`INSERT INTO proof_requests (request_id, accum_tx_hash, proof_class, status, requester_id, error_message, created_at, completed_at)
			VALUES ($1, $2, $3, $4::text, $5, $6, date_trunc('hour', now()) - make_interval(secs => $7), CASE WHEN $4::text IN ('completed', 'failed') THEN now() END)`, id, tx, class, status, "for-"+tag, why, ago.Seconds()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM proof_requests WHERE request_id = $1`, id) })
		return id
	}
	alice, service := Principal{Type: PrincipalUser, UID: "alice"}, Principal{Type: PrincipalService}
	for name, seen := range map[string]*Viewer{"the requests end here": {source, ids, f.Fails}, "they end elsewhere": {source, ids, nil}, "the payments are not known here": nil} {
		h, records := NewBundleHandlers(repos, nil, quietLog()), NewProofRecordHandlers(repos, quietLog())
		if seen != nil {
			h.WithKernelPayments(seen)
			records.WithKernelPayments(seen)
		}
		get := func(who Principal, id uuid.UUID) string {
			t.Helper()
			a, one, _ := call(h.HandleGetRequestStatus, &who, http.MethodGet, "/api/v1/proofs/request/"+id.String(), "")
			b, two, _ := call(records.HandleGetProofRequest, &who, http.MethodGet, "/api/v1/proof-requests/"+id.String(), "")
			return strings.NewReplacer(id.String(), "ID", theirs.TxHash, "TX", none, "TX").Replace(fmt.Sprint(a, one, b, two))
		}
		here := seen != nil && seen.Fails != nil
		for _, c := range []struct {
			class string
			ago   time.Duration
			ended bool
		}{{"on_demand", -time.Hour, false}, {"on_demand", 2 * time.Hour, true}, {"on_cadence", 2 * time.Hour, false}, {"on_cadence", 30 * time.Hour, true}} {
			nobody, why := "pending", any(nil) // what stands of a request for an unknown transaction
			if c.ended && here {
				_, why = f.Fails(database.RequestType(c.class), time.Now())
				nobody = "failed"
			}
			want := get(alice, ask(none, c.class, nobody, c.ago, why))
			if !strings.Contains(want, `"`+nobody+`"`) || strings.Contains(want, "404") || strings.Contains(want, `"completed_at":"`) != (nobody == "failed") {
				t.Fatalf("%s, of an unknown one: %s", name, want)
			}
			for _, status := range []string{"completed", "pending"} {
				id := ask(theirs.TxHash, c.class, status, c.ago, nil)
				if got := get(alice, id); got != want {
					t.Errorf("%s, %s %s ago, %s:\n%s\nand of an unknown one\n%s", name, c.class, c.ago, status, got, want)
				}
				if status == "completed" {
					if got := get(service, id); !strings.Contains(got, `"completed"`) || strings.Contains(got, `"core_sha256":"0xcc"`) != (seen != nil) {
						t.Errorf("%s, the gateway: %s", name, got)
					}
					if got := get(Principal{Type: PrincipalUser, UID: "bob"}, id); seen != nil && !strings.Contains(got, `"core_sha256":"0xcc"`) {
						t.Errorf("%s, bob: %s", name, got)
					}
				}
			}
			// the words of a failure
			id := ask(theirs.TxHash, c.class, "failed", c.ago, "a kernel payment, and nothing is known here of the proof of its leg 0 on chain 84532 within 30m0s of the request")
			if got := get(alice, id); strings.Contains(got, "84532") || strings.Contains(got, "a kernel payment, and") {
				t.Errorf("%s: %s", name, got)
			}
		}
		if _, body, _ := call(records.HandleGetProofRequest, &alice, http.MethodGet, "/api/v1/proof-requests/requester/for-"+tag, ""); strings.Contains(body, `"completed"`) || strings.Contains(body, "84532") {
			t.Errorf("%s, the list: %s", name, body)
		}
	}
}
