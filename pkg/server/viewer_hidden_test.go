package server

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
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
	for name, seen := range map[string]*Viewer{"with identities": {source, ids}, "without identities": {source, nil}, "without the worker": nil} {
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
	lc := NewIntentLifecycleHandlers(repos, quietLog()).WithKernelPayments(&Viewer{source, ids})
	for _, tx := range []string{theirs.TxHash, unread, none} {
		if code, body, _ := call(lc.HandleGetByIntentID, user, http.MethodGet, "/api/v1/intent/kernel:"+tx+"/lifecycle", ""); code != 503 || codeOf(body) != kernelUnavailable {
			t.Errorf("while the identities are not known: %d %s", code, body)
		}
	}
}

// A request for a payment that the caller may not see tells nothing of it, whoever has the id of the request.
func TestTheStatusOfARequestIsForThoseWhoSeeThePayment(t *testing.T) {
	db, repos := recordsDB(t)
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	bob := "acc://bob" + tag + ".acme"
	theirs := lifecycle.Payment{TxHash: hash64(), Principal: bob + "/kernel", At: time.Now(),
		Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "verified", Status: "executed", CoreSHA256: "0xcc", FileSHA256: "0xff"}}}
	seen := &Viewer{&payments{list: []lifecycle.Payment{theirs}}, &proven{of: map[string][]string{"bob": {bob}, "alice": {"acc://alice.acme"}}}}
	h := NewBundleHandlers(repos, nil, quietLog()).WithKernelPayments(seen)
	ask := func(tx, status string) uuid.UUID {
		t.Helper()
		r, err := repos.ProofArtifacts.CreateProofRequest(context.Background(), &database.NewBundleProofRequest{AccumTxHash: &tx, ProofClass: "on_demand", Status: status})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM proof_requests WHERE request_id = $1`, r.RequestID) })
		return r.RequestID
	}
	get := func(h *BundleHandlers, who Principal, id uuid.UUID) (int, string) {
		t.Helper()
		code, body, _ := call(h.HandleGetRequestStatus, &who, http.MethodGet, "/api/v1/proofs/request/"+id.String(), "")
		return code, strings.ReplaceAll(body, id.String(), "ID")
	}
	alice := Principal{Type: PrincipalUser, UID: "alice"}
	_, none := get(h, alice, uuid.New())
	done, open, unknown, lost := ask(theirs.TxHash, "completed"), ask(theirs.TxHash, "pending"), ask(hash64(), "pending"), ask(hash64(), "completed")
	for name, id := range map[string]uuid.UUID{"completed": done, "pending": open, "completed, of a payment that the worker does not have now": lost} {
		if code, body := get(h, alice, id); code != 404 || body != none {
			t.Errorf("%s: %d %s, want %s", name, code, body, none)
		}
	}
	if code, body := get(h, alice, unknown); code != 200 || !strings.Contains(body, `"pending"`) {
		t.Errorf("a request for a transaction that nobody knows: %d %s", code, body)
	}
	for _, who := range []Principal{{Type: PrincipalUser, UID: "bob"}, {Type: PrincipalService}} {
		if code, body := get(h, who, done); code != 200 || !strings.Contains(body, `"core_sha256":"0xcc"`) {
			t.Errorf("%+v: %d %s", who, code, body)
		}
	}
	if code, body := get(NewBundleHandlers(repos, nil, quietLog()), alice, done); code != 404 || body != none {
		t.Errorf("a service that does not know the payments: %d %s", code, body)
	}
}
