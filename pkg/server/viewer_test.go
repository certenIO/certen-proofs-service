package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// proven is a fake of identity.Service: the identities of each user.
type proven struct {
	of  map[string][]string
	err error
}

func (p *proven) Of(_ context.Context, uid string) ([]string, error) { return p.of[uid], p.err }
func (p *proven) Ask(_ context.Context, uid, name, page string) (*identity.Challenge, error) {
	return &identity.Challenge{Identity: name, KeyPage: page, Message: uid}, p.err
}
func (p *proven) Prove(_ context.Context, uid, name, key, sig string) (*identity.Proof, error) {
	return &identity.Proof{Identity: name, PublicKey: key + sig + uid}, p.err
}
func (p *proven) Proven(_ context.Context, uid string) (out []identity.Proof, err error) {
	for _, n := range p.of[uid] {
		out = append(out, identity.Proof{Identity: n})
	}
	return out, p.err
}

func call(f http.HandlerFunc, who *Principal, method, path, body string) (int, string, http.Header) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if who != nil {
		r = r.WithContext(WithPrincipal(r.Context(), *who))
	}
	w := httptest.NewRecorder()
	f(w, r)
	return w.Code, w.Body.String(), w.Header()
}

func codeOf(body string) string {
	var x struct{ Error struct{ Code string } }
	_ = json.Unmarshal([]byte(body), &x)
	return x.Error.Code
}

// Every list and every read of a kernel payment gives a signed-in user what it has proven, and nothing else.
func TestASignedInUserSeesThePaymentsOfItsProvenIdentities(t *testing.T) {
	_, repos := recordsDB(t)
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	alice, bob, uid := "acc://alice"+tag+".acme", "acc://bob"+tag+".acme", "uid"+tag
	at := time.Now().UTC().Truncate(time.Second)
	pay := func(who string) lifecycle.Payment {
		return lifecycle.Payment{TxHash: hash64(), Principal: who + "/kernel", At: at, Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "seen"}}}
	}
	mine, theirs := pay(alice), pay(bob)
	ids := &proven{of: map[string][]string{uid: {alice}}}
	seen := &Viewer{&payments{list: []lifecycle.Payment{mine, theirs}}, ids, nil}
	tc, lc := NewTransactionCenterHandlers(repos, "", quietLog()).WithKernelPayments(seen), NewIntentLifecycleHandlers(repos, quietLog()).WithKernelPayments(seen)
	user, service := &Principal{Type: PrincipalUser, UID: uid}, &Principal{Type: PrincipalService}
	other := &Principal{Type: PrincipalUser, UID: "other" + tag}
	m, b := mine.IntentID(), theirs.IntentID()
	has := func(body string) (out []string) {
		for name, id := range map[string]string{"alice": m, "bob": b} {
			if strings.Contains(body, id) {
				out = append(out, name)
			}
		}
		if len(out) == 2 {
			return []string{"alice", "bob"}
		}
		return out
	}
	for _, c := range []struct {
		f    http.HandlerFunc
		who  *Principal
		path string
		code int
		want []string
	}{
		{tc.HandleGetUserIntents, user, "/api/v1/user/" + uid + "/intents", 200, []string{"alice"}},
		{tc.HandleGetUserIntents, user, "/api/v1/user/bob" + tag + ".acme/intents", 403, nil},
		{tc.HandleGetUserIntents, other, "/api/v1/user/" + other.UID + "/intents", 200, nil},
		{tc.HandleGetUserIntents, service, "/api/v1/user/" + uid + "/intents", 200, []string{"alice"}},
		{tc.HandleGetUserIntents, service, "/api/v1/user/bob" + tag + ".acme/intents", 200, []string{"bob"}},
		{tc.HandleSearchAuditTrail, user, "/api/v1/audit/intents", 200, []string{"alice"}},
		{tc.HandleSearchAuditTrail, user, "/api/v1/audit/intents?adi_url=" + alice, 200, []string{"alice"}},
		{tc.HandleSearchAuditTrail, user, "/api/v1/audit/intents?adi_url=" + bob, 200, nil},
		{tc.HandleSearchAuditTrail, user, "/api/v1/audit/intents?user_id=" + bob, 200, []string{"alice"}},
		{tc.HandleSearchAuditTrail, other, "/api/v1/audit/intents?adi_url=" + alice, 200, nil},
		{tc.HandleSearchAuditTrail, service, "/api/v1/audit/intents?user_id=" + uid, 200, []string{"alice"}},
		{tc.HandleSearchAuditTrail, service, "/api/v1/audit/intents?adi_url=" + bob, 200, []string{"bob"}},
		{lc.HandleListByUser, user, "/api/v1/intent/user/" + uid, 200, []string{"alice"}},
		{lc.HandleListByUser, service, "/api/v1/intent/user/" + uid, 200, []string{"alice"}},
		{lc.HandleListRecent, user, "/api/v1/intent/recent", 200, []string{"alice"}},
		{lc.HandleListRecent, other, "/api/v1/intent/recent", 200, nil},
		{lc.HandleListRecent, &Principal{Type: PrincipalUser, UID: "bob" + tag + ".acme"}, "/api/v1/intent/recent", 200, nil}, // a user id proves nothing
		{lc.HandleListRecent, service, "/api/v1/intent/recent", 200, []string{"alice", "bob"}},
		{lc.HandleListByStatus, user, "/api/v1/intent/status/settling", 200, []string{"alice"}},
		{lc.HandleGetByTxHash, user, "/api/v1/intent/tx/" + mine.TxHash + "/lifecycle", 200, []string{"alice"}},
		{lc.HandleGetByTxHash, user, "/api/v1/intent/tx/" + theirs.TxHash + "/lifecycle", 404, nil},
		{lc.HandleGetByIntentID, user, "/api/v1/intent/" + m + "/lifecycle", 200, []string{"alice"}},
		{lc.HandleGetByIntentID, service, "/api/v1/intent/" + b + "/lifecycle", 200, []string{"bob"}},
	} {
		code, body, _ := call(c.f, c.who, http.MethodGet, c.path, "")
		if got := has(body); code != c.code || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %d %v, want %d %v", c.who.Type, c.path, code, got, c.code, c.want)
		}
	}
	if code, body, _ := call(lc.HandleGetByIntentID, user, http.MethodGet, "/api/v1/intent/"+b+"/lifecycle", ""); code != 404 {
		t.Errorf("another's payment by its id: %d %s", code, body)
	}

	ids.err = identity.ErrUnchecked
	for _, c := range []struct {
		f    http.HandlerFunc
		path string
	}{{tc.HandleGetUserIntents, "/api/v1/user/" + uid + "/intents"}, {tc.HandleSearchAuditTrail, "/api/v1/audit/intents"}, {lc.HandleListByUser, "/api/v1/intent/user/" + uid}} {
		if code, body, _ := call(c.f, user, http.MethodGet, c.path, ""); code != 503 || codeOf(body) != kernelUnavailable {
			t.Errorf("%s while the identities are not known: %d %s", c.path, code, body)
		}
	}
}

// The job of an export runs after its request, and reads what its caller may read.
func TestAnExportHoldsWhatItsCallerMaySee(t *testing.T) {
	_, repos := recordsDB(t)
	name := "acc://export" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12] + ".acme"
	p := lifecycle.Payment{TxHash: hash64(), Principal: name + "/kernel", At: time.Now(), Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "seen"}}}
	h := NewBulkHandlers(repos, nil, quietLog()).WithKernelPayments(&Viewer{&payments{list: []lifecycle.Payment{p}}, &proven{of: map[string][]string{"uid1": {name}}}, nil})
	for who, want := range map[Principal]int{{Type: PrincipalService}: 1, {Type: PrincipalUser, UID: "uid1"}: 1, {Type: PrincipalUser, UID: "uid2"}: 0} {
		job := &ExportJob{JobID: uuid.New(), Format: "csv", caller: &who, Request: &BulkExportRequest{AccountURLs: []string{name}, Limit: 10}}
		h.processExportJob(job)
		if job.Status != "completed" || job.ProcessedCount != want {
			t.Errorf("%+v: %s, %d rows, want %d", who, job.Status, job.ProcessedCount, want)
		}
	}
}

func TestTheEvidenceOfALegIsForThoseWhoMaySeeIt(t *testing.T) {
	file := []byte(`{"zkev":"file"}`)
	sum := sha256.Sum256(file)
	sha, core := hex.EncodeToString(sum[:]), hash64()
	newer := []byte(`{"zkev":"file with level 3"}`)
	newSum := sha256.Sum256(newer)
	newSHA := hex.EncodeToString(newSum[:])
	says := `{"core":"` + core + `","file":"` + newSHA + `","finalityLevel":3}`
	p := lifecycle.Payment{TxHash: hash64(), Principal: "acc://alice.acme/kernel", Legs: []lifecycle.Leg{
		{ChainID: "84532", Phase: "written", Status: "executed", CoreSHA256: "0x" + core, FileSHA256: "0x" + sha}, {LegIndex: 1, ChainID: "421614", Phase: "evidence_built", Status: "executed"}}}
	give, fail := file, 0
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail != 0 {
			w.WriteHeader(fail)
			return
		}
		if r.URL.Path == "/v1/evidence/"+core+"/files" {
			_, _ = io.WriteString(w, says)
			return
		}
		if r.URL.Path == "/v1/evidence/"+newSHA {
			_, _ = w.Write(newer)
			return
		}
		if r.URL.Path != "/v1/evidence/"+sha {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write(give)
	}))
	defer worker.Close()
	from, err := EvidenceFrom(worker.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	ids := &proven{of: map[string][]string{"uid1": {"acc://alice.acme"}}}
	h := NewEvidenceHandlers(&Viewer{&payments{list: []lifecycle.Payment{p}}, ids, nil}, from, quietLog()).WithLevels(LevelsFrom(from))
	at := "/api/v1/kernel/evidence/" + p.TxHash
	user := &Principal{Type: PrincipalUser, UID: "uid1"}
	code, body, header := call(h.Handle, user, http.MethodGet, at+"/0", "")
	if code != 200 || body != string(file) || !strings.Contains(header.Get("Content-Disposition"), "-leg0.json") {
		t.Fatalf("%d %s %v", code, body, header)
	}
	expect := func(name string, h *EvidenceHandlers, who *Principal, path string, status int, want string) {
		t.Helper()
		if code, body, _ := call(h.Handle, who, http.MethodGet, path, ""); code != status || codeOf(body) != want {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	expect("another user", h, &Principal{Type: PrincipalUser, UID: "uid2"}, at+"/0", 404, "INTENT_NOT_FOUND")
	expect("a leg that is not proven", h, user, at+"/1", 409, "KERNEL_LEG_NOT_PROVEN")
	expect("no such leg", h, user, at+"/2", 404, "INTENT_NOT_FOUND")
	expect("no path", h, user, at+"/x", 400, "INVALID_PATH")
	expect("another word behind it", h, user, at+"/0/x", 400, "INVALID_PATH")
	// The file with the highest finality, and its level, by the same rule of who may see it.
	if code, body, _ := call(h.Handle, user, http.MethodGet, at+"/0/newest", ""); code != 200 || body != string(newer) {
		t.Errorf("the newest file: %d %s", code, body)
	}
	if code, body, _ := call(h.Handle, user, http.MethodGet, at+"/0/level", ""); code != 200 || strings.TrimSpace(body) != `{"finality_level":3,"file_sha256":"0x`+newSHA+`"}` {
		t.Errorf("the level: %d %s", code, body)
	}
	for _, which := range []string{"/newest", "/level"} {
		expect("another user", h, &Principal{Type: PrincipalUser, UID: "uid2"}, at+"/0"+which, 404, "INTENT_NOT_FOUND")
		expect("a leg that is not proven", h, user, at+"/1"+which, 409, "KERNEL_LEG_NOT_PROVEN")
		expect("no levels here", NewEvidenceHandlers(h.payments, from, quietLog()), user, at+"/0"+which, 503, "KERNEL_EVIDENCE_NOT_CONFIGURED")
		for _, says = range []string{`{}`, `x`, `{"file":"` + newSHA + `","finalityLevel":0}`, `{"file":"` + newSHA + `","finalityLevel":4}`, `{"file":"../x","finalityLevel":3}`} {
			expect("no level is told: "+says, h, user, at+"/0"+which, 503, "KERNEL_EVIDENCE_UNAVAILABLE")
		}
		says = `{"file":"` + newSHA + `","finalityLevel":3}`
	}
	expect("not configured", NewEvidenceHandlers(nil, nil, quietLog()), user, at+"/0", 503, "KERNEL_EVIDENCE_NOT_CONFIGURED")
	give = []byte("other bytes")
	expect("other bytes than the hash says", h, user, at+"/0", 503, "KERNEL_EVIDENCE_UNAVAILABLE")
	fail = 404
	expect("the worker has no file of a proven leg", h, user, at+"/0", 503, "KERNEL_EVIDENCE_UNAVAILABLE")
	ids.err = identity.ErrUnchecked
	expect("the identity is not known now", h, user, at+"/0", 503, kernelUnavailable)
	for _, bad := range []string{"", "worker:8092", "ftp://worker", "http://a:b@worker"} {
		if _, err := EvidenceFrom(bad); err == nil {
			t.Errorf("%q was taken as an address", bad)
		}
	}
}

func TestTheRoutesOfIdentities(t *testing.T) {
	ids := &proven{of: map[string][]string{"uid1": {"acc://alice.acme"}}}
	h := NewIdentityHandlers(ids, quietLog())
	user := &Principal{Type: PrincipalUser, UID: "uid1"}
	const base = "/api/v1/identities"
	for _, c := range []struct {
		who                *Principal
		method, path, body string
		status             int
		want               string // the code of a refusal, or a part of the answer
	}{
		{user, "GET", base, "", 200, `"identities":[{"identity":"acc://alice.acme"`},
		{user, "POST", base + "/challenge", `{"identity":"acc://x.acme","key_page":"p","uid":"uid2"}`, 200, `"message":"uid1"`}, // the user of the token, whatever the body says
		{user, "POST", base + "/prove", `{"identity":"acc://x.acme","public_key":"k","signature":"s"}`, 200, `"public_key":"ksuid1"`},
		{user, "POST", base, "{}", 405, "METHOD_NOT_ALLOWED"}, {user, "GET", base + "/prove", "", 405, "METHOD_NOT_ALLOWED"}, {user, "GET", base + "/x", "", 404, "NOT_FOUND"},
		{user, "POST", base + "/prove", "no", 400, "INVALID_REQUEST"}, {nil, "GET", base, "", 403, "USER_ONLY"},
		{&Principal{Type: PrincipalService, UID: "uid1"}, "POST", base + "/prove", "{}", 403, "USER_ONLY"},
	} {
		code, body, _ := call(h.Handle, c.who, c.method, c.path, c.body)
		if code != c.status || !strings.Contains(body, c.want) {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	for want, err := range map[string]error{"IDENTITY_NOT_VALID": identity.ErrIdentity, "CHALLENGE_NOT_OPEN": identity.ErrNoQuestion, "SIGNATURE_NOT_VALID": identity.ErrSignature,
		"IDENTITY_NOT_CHECKED": identity.ErrUnchecked, "KEY_NOT_ON_PAGE": accumulate.ErrKeyNotOnPage, "KEY_PAGE_NOT_AUTHORITY": accumulate.ErrNotAuthority, "INTERNAL_ERROR": io.EOF} {
		ids.err = errors.Join(err)
		if code, body, _ := call(h.Handle, user, "POST", base+"/prove", "{}"); code < 400 || codeOf(body) != want || strings.Contains(body, "EOF") {
			t.Errorf("%s: %d %s", want, code, body)
		}
	}
	if code, body, _ := call(NewIdentityHandlers(nil, quietLog()).Handle, user, "GET", base, ""); code != 503 || codeOf(body) != "IDENTITY_PROOFS_NOT_CONFIGURED" {
		t.Errorf("%d %s", code, body)
	}
}
