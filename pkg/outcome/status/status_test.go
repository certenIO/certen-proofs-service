package status

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

var (
	ctx  = context.Background()
	hash = func(b string) string { return "0x" + strings.Repeat(b, 32) }
	legs = []derivation.Leg{{}, {PayloadHash: [32]byte{0xab}, NotAfter: 1797811199}}
	ran  = store.State{Phase: store.Built, Final: true, Status: "executed", Authorization: "proven_on_chain", Block: 42, BlockHash: hash("b1"), Tx: hash("c1"), Evidence: hash("e1")}
	not  = store.State{Phase: store.Built, Final: true, Status: "not_executed", Reason: "window_passed", Block: 43, BlockHash: hash("b2"), Evidence: hash("e2")}
)

func leg(tx string) store.Leg {
	return store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0x" + strings.Repeat("5a", 20), Kind: 1, TxHash: hash(tx)}, Index: 1, Operators: 2}
}

// put takes a leg into a store with the messages of some states.
func put(t *testing.T, s store.Store, l store.Leg, states ...store.State) {
	t.Helper()
	if err := s.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	for _, x := range states {
		before, err := s.Pushes(ctx, l.Key)
		if err != nil {
			t.Fatal(err)
		}
		news, err := News(l, legs, x, before)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetState(ctx, l.Key, x, news...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNews(t *testing.T) {
	held := func(name string) store.State {
		s := ran
		s.Phase, s.Hold, s.Evidence = store.Held, name, ""
		return s
	}
	observed := ran
	observed.Phase = store.Observed
	soon := held("awaiting_committee")
	soon.Final = false
	likely, likelyHeld := not, not
	likely.Phase, likelyHeld.Phase, likelyHeld.Hold = store.Observed, store.Held, "state_pending"
	verified := ran
	verified.Phase = store.Verified
	moved := held("log_gap") // it is said to have run in another block
	moved.Block, moved.BlockHash = 44, hash("b3")
	for name, x := range map[string]struct {
		states []store.State
		want   string
	}{
		"it ran":                        {[]store.State{ran}, "seen observed evidence_built"},
		"it did not run":                {[]store.State{not}, "observed evidence_built"},
		"nothing is known":              {[]store.State{{}}, ""},
		"it ran, and is not proven yet": {[]store.State{observed, observed}, "seen"},
		"it seems not to have run":      {[]store.State{likely}, ""},
		"the same, and held":            {[]store.State{likelyHeld}, "held:state_pending"},
		"held with a likely answer":     {[]store.State{held("state_pending")}, "seen held:state_pending"},
		"the same hold in a row":        {[]store.State{held("log_gap"), held("log_gap")}, "seen held:log_gap"},
		"its block is not certain yet":  {[]store.State{soon, soon, ran}, "seen held:awaiting_committee observed evidence_built"},
		"it was certain before":         {[]store.State{held("log_gap"), soon}, "seen held:log_gap held:awaiting_committee"},
		"a hold that ends":              {[]store.State{held("log_gap"), {}, {}, held("log_gap")}, "seen held:log_gap held: held:log_gap"},
		"another hold between":          {[]store.State{held("log_gap"), held("state_pending"), held("log_gap")}, "seen held:log_gap held:state_pending held:log_gap"},
		"held, then built":              {[]store.State{held("log_gap"), ran, ran, verified}, "seen held:log_gap observed evidence_built verified"},
		"built, then in another block":  {[]store.State{ran, moved, ran}, "seen observed evidence_built held:log_gap held:"},
		"built, held, and once again":   {[]store.State{ran, held("verifier_crashed"), ran, held("verifier_crashed")}, "seen observed evidence_built held:verifier_crashed held: held:verifier_crashed"},
	} {
		s := store.NewMemory()
		put(t, s, leg("aa"), x.states...)
		all, _ := s.Pushes(ctx, leg("aa").Key)
		var got []string
		for i, p := range all {
			var m map[string]any
			if err := json.Unmarshal(p.Body, &m); err != nil {
				t.Fatal(err)
			}
			phase := m["phase"].(string)
			if phase == store.Held {
				if m["outcome"] != nil || m["executeTx"] != nil {
					t.Errorf("%s: a hold tells an outcome that is not proven: %s", name, p.Body)
				}
				name, _ := m["holdReason"].(string)
				phase += ":" + name
			}
			if phase == "seen" && (m["final"] != nil || m["outcome"] != nil || m["reason"] != nil || m["executeTx"] == nil) {
				t.Errorf("%s: an outcome is told before its evidence is built: %s", name, p.Body)
			}
			got = append(got, phase)
			if dir := os.Getenv("OUTCOME_DUMP"); dir != "" {
				_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("push-%s-%d.json", strings.ReplaceAll(name, " ", "-"), i)), p.Body, 0o600)
			}
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	s := store.NewMemory()
	put(t, s, leg("aa"), ran)
	put(t, s, leg("bb"), not)
	all, _ := s.WaitingPushes(ctx)
	whole := `"legIndex":1,"legCount":2,"chainId":84532,"kernel":"0x` + strings.Repeat("5a", 20) + `","kind":"EXECUTE","payloadHash":"0xab` + strings.Repeat("0", 62) + `","notAfter":1797811199,`
	for i, want := range []string{
		`{"txHash":"` + strings.Repeat("aa", 32) + `",` + whole + `"phase":"seen","blockNumber":42,"blockHash":"` + hash("b1") + `","executeTx":"` + hash("c1") + `"}`,
		`{"txHash":"` + strings.Repeat("aa", 32) + `",` + whole + `"phase":"observed","outcome":"executed","blockNumber":42,"blockHash":"` + hash("b1") + `","executeTx":"` + hash("c1") + `"}`,
		`{"txHash":"` + strings.Repeat("aa", 32) + `",` + whole + `"phase":"evidence_built","outcome":"executed","blockNumber":42,"blockHash":"` + hash("b1") + `","executeTx":"` + hash("c1") +
			`","evidenceSha256":"` + strings.Repeat("e1", 32) + `"}`,
		`{"txHash":"` + strings.Repeat("bb", 32) + `",` + whole + `"phase":"observed","outcome":"not_executed","reason":"window_passed","blockNumber":43,"blockHash":"` + hash("b2") + `"}`,
	} {
		if string(all[i].Body) != want {
			t.Errorf("got  %s\nwant %s", all[i].Body, want)
		}
	}
}

// The gateway reads the numbers of JSON as JavaScript does. It refuses a window that ends at 2^53 or later, so nothing is sent.
// Phase 9 is told with the transaction of the entry, which is all of it that the gateway takes, and every message of before keeps its bytes.
func TestNewsOfTheEntry(t *testing.T) {
	at := func(phase string) store.State {
		s := ran
		if s.Phase = phase; phase == store.Written {
			s.EntryHash, s.EntryTx, s.EntryPosition = hash("d1"), hash("d2"), 9
		}
		return s
	}
	waits := at(store.Held)
	waits.Hold = store.SubmitUnknown
	for name, x := range map[string]struct {
		states []store.State
		want   string
	}{
		"written":                {[]store.State{ran, at(store.Verified), at(store.Writing), at(store.Written)}, "seen observed evidence_built verified writing written"},
		"it stood there already": {[]store.State{ran, at(store.Verified), at(store.Written)}, "seen observed evidence_built verified written"},
		"it was sent a second time": {[]store.State{ran, at(store.Verified), at(store.Writing), waits, at(store.Verified), at(store.Writing), at(store.Written)},
			"seen observed evidence_built verified writing held:submit_unknown held: written"},
	} {
		s := store.NewMemory()
		put(t, s, leg("aa"), x.states...)
		all, _ := s.Pushes(ctx, leg("aa").Key)
		var got []string
		for _, p := range all {
			var m map[string]any
			if err := json.Unmarshal(p.Body, &m); err != nil {
				t.Fatal(err)
			}
			phase := m["phase"].(string)
			if phase == store.Held {
				name, _ := m["holdReason"].(string)
				phase += ":" + name
			}
			if want := map[bool]any{true: strings.Repeat("d2", 32), false: nil}[phase == store.Written]; m["entryTx"] != want {
				t.Errorf("%s: entryTx %v in %s", name, m["entryTx"], p.Body)
			}
			got = append(got, phase)
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: %s", name, strings.Join(got, " "))
		}
	}
}

func TestNoNumberThatTheGatewayCannotRead(t *testing.T) {
	far := []derivation.Leg{{}, legs[1]}
	for at, want := range map[uint64]int{MaxNumber: 3, MaxNumber + 1: 0} {
		far[1].NotAfter = at
		if news, err := News(leg("aa"), far, ran, nil); err != nil || len(news) != want {
			t.Errorf("%d: %d messages, %v", at, len(news), err)
		}
	}
}

// The gateway's own verifyServiceToken (commit eef727c) takes this token for this body.
func TestToken(t *testing.T) {
	const want = "t=1797811199,m=POST,kv=v1,n=0011,v1=6127d30caf6c180dcb6e149ca6dcd9fd1938718df83532745be8b67ebc63b11f"
	if got := token([]byte("test-secret"), 1797811199, "POST", path, "0011", []byte(`{"a":"<é>"}`)); got != want {
		t.Fatal(got)
	}
}

// gateway answers with a code for each message, by the first letters of its transaction and its phase.
type gateway struct {
	codes map[string]int
	got   []string
	seen  map[string]bool
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/elsewhere" { // such as a login page: it answers 200 to everything
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var m struct{ TxHash, Phase string }
	_ = json.Unmarshal(raw, &m)
	parts := strings.Split(r.Header.Get("X-Certen-Service-Token"), ",")
	if len(parts) != 5 || r.URL.Path != "/internal/v1/kernel/status" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var at int64
	_, _ = fmt.Sscanf(parts[0], "t=%d", &at)
	if nonce := parts[3][2:]; g.seen[nonce] || token([]byte("k"), at, "POST", path, nonce, raw) != strings.Join(parts, ",") || time.Since(time.Unix(at, 0)) > time.Minute {
		w.WriteHeader(http.StatusUnauthorized)
		return
	} else {
		g.seen[nonce] = true
	}
	name := m.TxHash[:2] + " " + m.Phase
	g.got = append(g.got, name)
	if c := g.codes[name]; c != 0 {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(c)
		return
	}
	_, _ = w.Write([]byte(`{"applied":false}`))
}

func TestSender(t *testing.T) {
	g := &gateway{codes: map[string]int{}, seen: map[string]bool{}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	const a, b = "aa seen,aa observed,aa evidence_built", "bb observed,bb evidence_built"
	for name, x := range map[string]struct {
		codes                map[string]int
		first, again, longer string // now, at once again, and after the first wait, when the gateway has no objection any more
		alarms               int
	}{
		"all taken":                   {nil, a + "," + b, "", "", 0},
		"a conflict is the end":       {map[string]int{"aa observed": 409}, "aa seen,aa observed," + b, "", "", 1},
		"one that is not understood":  {map[string]int{"aa seen": 400}, "aa seen," + b, "", a, 1},
		"one that breaks the gateway": {map[string]int{"aa observed": 500}, "aa seen,aa observed," + b, "", "aa observed,aa evidence_built", 0},
		"the credential is not taken": {map[string]int{"aa seen": 401, "bb observed": 401}, "aa seen,bb observed", "", a + "," + b, 0},
		"the address is wrong":        {map[string]int{"aa seen": 404}, "aa seen," + b, "", a, 0},
		"a redirect is no answer":     {map[string]int{"aa seen": 307}, "aa seen," + b, "", a, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s, alarms, now := store.NewMemory(), 0, time.Now()
			put(t, s, leg("aa"), ran)
			put(t, s, leg("bb"), not)
			x1, err := NewSender(srv.URL, "k", s, func(f string, a ...any) {
				if strings.HasPrefix(f, "ALARM") {
					alarms++
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			x1.now = func() time.Time { return now }
			for i, want := range []string{x.first, x.again, x.longer} {
				g.got = nil
				if g.codes = x.codes; i == 2 {
					g.codes, now = nil, now.Add(firstWait)
				}
				if err := x1.Pass(ctx); err != nil {
					t.Fatal(err)
				}
				if got := strings.Join(g.got, ","); got != want || alarms != x.alarms {
					t.Fatalf("pass %d: %s, %d alarms", i+1, got, alarms)
				}
			}
			if name == "a conflict is the end" {
				if list, _ := s.Alarms(ctx); len(list) != 1 || list[0].Kind != "other_facts" {
					t.Errorf("nobody is called for it any more: %v", list)
				}
			}
		})
	}

	// Three in a row without an answer: the others are not tried. The three that failed wait, so the next pass gets to them, and after a day of this an
	// operator has been called once for the gateway and not for each leg.
	s, now, alarms := store.NewMemory(), time.Now(), []string{}
	for _, tx := range []string{"a1", "a2", "a3", "a4"} {
		put(t, s, leg(tx), not)
	}
	x, _ := NewSender(srv.URL, "k", s, func(f string, a ...any) {
		if strings.HasPrefix(f, "ALARM") {
			alarms = append(alarms, fmt.Sprintf(f, a...))
		}
	})
	x.now = func() time.Time { return now }
	g.codes, g.got = map[string]int{"a1 observed": 500, "a2 observed": 500, "a3 observed": 503}, nil
	if err := x.Pass(ctx); err == nil || strings.Join(g.got, ",") != "a1 observed,a2 observed,a3 observed" {
		t.Fatal(err, g.got)
	}
	g.got = nil
	if err := x.Pass(ctx); err != nil || strings.Join(g.got, ",") != "a4 observed,a4 evidence_built" {
		t.Fatal("three messages keep back a fourth that is good: ", err, g.got)
	}
	put(t, s, leg("a5"), not)
	g.codes["a5 observed"], g.got = 500, nil
	for range 23 * 60 {
		now = now.Add(time.Minute)
		_ = x.Pass(ctx)
	}
	if len(alarms) != 1 || !strings.Contains(alarms[0], "the gateway") {
		t.Fatalf("%d alarms: %v", len(alarms), alarms)
	}
	if n := len(g.got); n > 4*32 { // each waits 30 s, 1 min, 2 min, and at most an hour
		t.Fatalf("%d tries in a day", n)
	}

	// A success ends what was the matter: with the leg, with the gateway, and the count of failures.
	s, alarms = store.NewMemory(), nil
	put(t, s, leg("aa"), ran)
	x, _ = NewSender(srv.URL, "k", s, func(f string, a ...any) {
		if strings.HasPrefix(f, "ALARM") {
			alarms = append(alarms, fmt.Sprintf(f, a...))
		}
	})
	x.now = func() time.Time { return now }
	pass := func(after time.Duration, codes map[string]int) {
		now = now.Add(after)
		g.codes = codes
		_ = x.Pass(ctx)
	}
	pass(0, map[string]int{"aa seen": 500})
	pass(55*time.Minute, map[string]int{"aa observed": 500})
	pass(15*time.Minute, map[string]int{"aa observed": 500})
	if len(alarms) != 0 {
		t.Errorf("two troubles of one leg count as one: %v", alarms)
	}
	pass(2*time.Hour, nil)
	alarms = nil
	away := map[string]int{"a1 observed": 500, "a2 observed": 500, "a3 observed": 500}
	for _, tx := range []string{"a1", "a2", "a3"} {
		put(t, s, leg(tx), not)
	}
	pass(0, away)
	pass(time.Minute, nil)
	pass(time.Minute, nil)
	for _, tx := range []string{"b1", "b2", "b3"} {
		put(t, s, leg(tx), not)
	}
	pass(20*time.Hour, map[string]int{"b1 observed": 500, "b2 observed": 500, "b3 observed": 500})
	if len(alarms) != 0 {
		t.Errorf("two short outages of the gateway count as one: %v", alarms)
	}
	s = store.NewMemory()
	for _, tx := range []string{"a1", "a2", "a3", "a4", "a5", "a6"} {
		put(t, s, leg(tx), not)
	}
	x, _ = NewSender(srv.URL, "k", s, t.Logf)
	g.codes, g.got = map[string]int{"a1 observed": 500, "a2 observed": 500, "a4 observed": 500, "a5 observed": 500}, nil
	if err := x.Pass(ctx); err != nil || g.got[len(g.got)-1] != "a6 evidence_built" {
		t.Errorf("four failures with a success between them are not three in a row: %v %v", err, g.got)
	}

	// The gateway was away for a night, and the messages were not made at the same time. It is there again: with the first one that it takes, all are
	// told within the next passes.
	s = store.NewMemory()
	x, _ = NewSender(srv.URL, "k", s, t.Logf)
	x.now = func() time.Time { return now }
	passes := func(n int) string {
		g.got = nil
		for range n {
			now = now.Add(30 * time.Second)
			_ = x.Pass(ctx)
		}
		return strings.Join(g.got, ",")
	}
	g.codes = map[string]int{"a1 observed": 500, "a2 observed": 500, "a3 observed": 500, "a4 observed": 500}
	for _, tx := range []string{"a1", "a2", "a3", "a4"} {
		put(t, s, leg(tx), not)
		passes(20)
	}
	passes(12 * 120)
	g.codes = nil
	for i := 0; passes(1) == ""; i++ {
		if i == 2*60 {
			t.Fatal("after an hour no message was sent again")
		}
	}
	passes(2)
	if all, _ := s.WaitingPushes(ctx); len(all) != 0 {
		t.Errorf("%d messages still wait when the gateway is there again", len(all))
	}

	// One that the gateway refuses goes on waiting, also when the gateway is away for some minutes and is there again.
	s = store.NewMemory()
	x, _ = NewSender(srv.URL, "k", s, t.Logf)
	x.now = func() time.Time { return now }
	g.codes = map[string]int{"a1 observed": 400, "a2 observed": 500, "a3 observed": 500, "a4 observed": 500}
	put(t, s, leg("a1"), not)
	passes(8 * 120)
	for passes(1) == "" { // it was sent now, so the next time is in an hour
	}
	for _, tx := range []string{"a2", "a3", "a4"} {
		put(t, s, leg(tx), not)
	}
	passes(4)
	g.codes = map[string]int{"a1 observed": 400}
	if got := passes(20); strings.Contains(got, "a1") || !strings.Contains(got, "a4 evidence_built") {
		t.Errorf("a refused message does not wait any more, or others do: %s", got)
	}

	// Nobody is there, and the message stays.
	srv.Close()
	s = store.NewMemory()
	put(t, s, leg("aa"), ran)
	x, _ = NewSender(srv.URL, "k", s, t.Logf)
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.WaitingPushes(ctx); len(all) != 3 || len(x.later) != 1 {
		t.Fatal(all)
	}
	for _, bad := range []string{"", "gw.example", "https://gw.example/api", "https://u:p@gw.example", "ftp://gw.example"} {
		if _, err := NewSender(bad, "k", s, t.Logf); err == nil || strings.Contains(err.Error(), "u:p") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := NewSender("https://gw.example", "", s, t.Logf); err == nil {
		t.Error("no secret")
	}
}

// The gateway's list is asked for with the same credential. Its token is for a GET without a body, as clients/downstream-auth.ts of the gateway makes it.
func TestPayments(t *testing.T) {
	if got := token([]byte("test-secret"), 1797811199, "GET", payments, "0011", nil); got != "t=1797811199,m=GET,kv=v1,n=0011,v1=d6a5ef7968036b41ae2ce05e98180efb1e29b60851378db3fdfa5bc30328dcd9" {
		t.Error(got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.Header.Get("X-Certen-Service-Token"), ",")
		var at int64
		if _, err := fmt.Sscanf(parts[0], "t=%d", &at); err != nil || len(parts) != 5 || r.Method != "GET" || r.URL.Path != "/internal/v1/kernel/payments" ||
			token([]byte("k"), at, "GET", r.URL.Path, parts[3][2:], nil) != strings.Join(parts, ",") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound) // which is not followed
	}))
	defer srv.Close()
	for secret, want := range map[string]int{"k": http.StatusFound, "x": http.StatusUnauthorized} {
		ask, err := Payments(srv.URL, secret)
		if err != nil {
			t.Fatal(err)
		}
		a, err := ask(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		a.Body.Close()
		if a.StatusCode != want {
			t.Errorf("%s: %d", secret, a.StatusCode)
		}
	}
	for _, x := range [][2]string{{srv.URL, ""}, {"ftp://x", "k"}, {srv.URL + "/path", "k"}} {
		if _, err := Payments(x[0], x[1]); err == nil {
			t.Error(x)
		}
	}
}

// Until its evidence is built the outcome of a leg may still be another one. So `seen` has none, and the gateway never holds one that a later message contradicts.
func TestNoOutcomeBeforeItsEvidence(t *testing.T) {
	at := func(tx, block string) store.State {
		s := ran
		s.Phase, s.Evidence, s.Tx, s.BlockHash = store.Observed, "", hash(tx), hash(block)
		return s
	}
	for name, x := range map[string]struct {
		states []store.State
		want   string
	}{
		"and then it did not run":          {[]store.State{at("c1", "b1"), not}, "seen c1 b1, observed not_executed, evidence_built not_executed"},
		"and then in another transaction":  {[]store.State{at("c1", "b1"), at("c2", "b3"), ran}, "seen c1 b1, seen c2 b3, seen c1 b1, observed executed, evidence_built executed"},
		"to and fro between two blocks":    {[]store.State{at("c1", "b1"), at("c1", "b3"), at("c1", "b1"), at("c1", "b1")}, "seen c1 b1, seen c1 b3, seen c1 b1"},
		"to and fro, and nothing is known": {[]store.State{at("c1", "b1"), {}, at("c1", "b1")}, "seen c1 b1"},
	} {
		s := store.NewMemory()
		put(t, s, leg("aa"), x.states...)
		all, _ := s.Pushes(ctx, leg("aa").Key)
		var got []string
		for _, p := range all {
			var m struct{ Phase, Outcome, ExecuteTx, BlockHash string }
			if err := json.Unmarshal(p.Body, &m); err != nil {
				t.Fatal(err)
			}
			if m.Phase == "seen" {
				if m.Outcome = m.ExecuteTx[2:4] + " " + m.BlockHash[2:4]; bytes.Contains(p.Body, []byte("final")) || bytes.Contains(p.Body, []byte("utcome")) {
					t.Errorf("%s: %s", name, p.Body)
				}
			}
			got = append(got, m.Phase+" "+m.Outcome)
		}
		if strings.Join(got, ", ") != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// An older version has told an outcome with it. The same block is no news then.
	s := store.NewMemory()
	if err := s.AddLeg(ctx, leg("aa")); err != nil {
		t.Fatal(err)
	}
	first := at("c1", "b1")
	if err := s.SetState(ctx, leg("aa").Key, first, []byte(`{"phase":"seen","final":true,"outcome":"executed","blockNumber":42,"blockHash":"`+hash("b1")+`","executeTx":"`+hash("c1")+`"}`)); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Pushes(ctx, leg("aa").Key)
	if news, err := News(leg("aa"), legs, first, before); err != nil || len(news) != 0 {
		t.Fatalf("%s %v", news, err)
	}
}
