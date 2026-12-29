package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/feed"
	listed "github.com/certen/proofs-service/pkg/outcome/served"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// node answers as Kermit did about the intent cfdc0555.
func node(t *testing.T, host string) string {
	raw, err := os.ReadFile("../../pkg/outcome/accumulate/testdata/kermit.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Message json.RawMessage
		Entry   json.RawMessage
		Commits map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := all[0].Commits[r.URL.Query().Get("height")]
		if r.Method == http.MethodPost {
			var q struct {
				Params struct{ Query map[string]any }
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			result := all[0].Message
			if q.Params.Query["queryType"] == "chain" {
				result = all[0].Entry
			}
			answer, _ = json.Marshal(map[string]json.RawMessage{"result": result})
		}
		_, _ = w.Write(answer)
	}))
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL
}

// The command does one leg from the Accumulate nodes to the files.
func TestLeg(t *testing.T) {
	s := simchain.Start(t, 84532)
	s.Until(simchain.Run27a6, true)
	s.Finish()
	dir := t.TempDir()
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]string{"a": node(t, "127.0.0.1"), "b": node(t, "127.0.0.2")}
	operator := func(name string) map[string]any {
		url := hosts[name]
		return map[string]any{"operator": name, "api": url + "/v3", "comet": []string{url}}
	}
	config := func(edit func(map[string]any)) string {
		c := map[string]any{"releaseList": list, "accumulate": []any{operator("a"), operator("b")}, "chains": []any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1,
			"pin":       map[string]any{"number": 1, "hash": s.BlockHash(1)},
			"providers": []any{map[string]any{"operator": "x", "url": s.Provider(1).URL}, map[string]any{"operator": "y", "url": s.Provider(2).URL}}}}}
		if edit != nil {
			edit(c)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(dir, fmt.Sprint(time.Now().UnixNano(), ".json"))
		if err := os.WriteFile(f, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	const tx = "CFDC0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	leg := func(config string, more ...string) (string, error) {
		var out bytes.Buffer
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		err := command(ctx, append([]string{"leg", "--config", config, "--chain", "84532", "--kernel", s.Kernel.Hex(), "--tx", tx}, more...), &out, time.Millisecond)
		return out.String(), err
	}

	files := filepath.Join(dir, "files")
	said, err := leg(config(nil), "--kind", "1", "--out", files)
	if err != nil || !strings.Contains(said, "executed: 2 files in") || strings.Contains(said, "would need them") {
		t.Fatalf("%s\n%v", said, err)
	}
	found, _ := filepath.Glob(filepath.Join(files, "0x*.json"))
	if len(found) != 1 {
		t.Fatal(found)
	}
	raw, err := os.ReadFile(found[0])
	if err != nil || evidence.Hash(raw)+".json" != filepath.Base(found[0]) || !strings.Contains(said, evidence.Hash(raw)) {
		t.Fatalf("%v: the core's name is not its hash", err)
	}

	said, err = leg(config(func(c map[string]any) { c["accumulate"] = []any{operator("a")} }), "--out", files)
	if err != nil || !strings.Contains(said, "nodes of 1 operators gave the transaction and its time. The config wants 2,") {
		t.Fatalf("%s\n%v", said, err)
	}
	said, err = leg(config(func(c map[string]any) { c["accumulateOperators"] = 3 }), "--out", files)
	if err != nil || !strings.Contains(said, "nodes of 2 operators gave the transaction and its time. The config wants 3,") {
		t.Fatalf("%s\n%v", said, err)
	}
	for name, x := range map[string]struct {
		edit func(map[string]any)
		more []string
		want string
	}{
		"another kind":   {nil, []string{"--kind", "2"}, "no leg"},
		"another kernel": {nil, []string{"--kernel", "0x" + strings.Repeat("11", 20)}, "no leg"},
		"a chain less":   {func(c map[string]any) { c["chains"] = []any{} }, nil, "no such chain"},
		"one provider": {func(c map[string]any) {
			p := c["chains"].([]any)[0].(map[string]any)
			p["providers"] = p["providers"].([]any)[:1]
		}, nil, "operators"},
		"a rate of nothing": {func(c map[string]any) {
			c["chains"].([]any)[0].(map[string]any)["requestsPerSecond"] = 0
		}, nil, "requestsPerSecond is from 0.1"},
		"a word too many": {func(c map[string]any) { c["secret"] = 1 }, nil, "unknown field"},
		"another pin": {func(c map[string]any) {
			c["chains"].([]any)[0].(map[string]any)["pin"] = map[string]any{"number": 2, "hash": s.BlockHash(1)}
		}, nil, "pinned"},
		"one host twice": {func(c map[string]any) {
			b := operator("a")
			b["operator"] = "b"
			c["accumulate"] = []any{operator("a"), b}
		}, nil, "on one host"},
		"two lists of one name": {func(c map[string]any) {
			c["payments"] = []any{map[string]any{"name": "a", "from": "x"}, map[string]any{"name": "a", "from": "y"}}
		}, nil, "name of its own"},
		"a list of no gateway": {func(c map[string]any) {
			c["payments"] = []any{map[string]any{"name": "a", "gateway": true}}
		}, nil, "the config has none"},
		"no verifier": {func(c map[string]any) { c["verifier"] = "nowhere" }, nil, "the verifier"},
		"a salt that is none": {func(c map[string]any) {
			c["chains"].([]any)[0].(map[string]any)["salts"] = map[string]any{s.Kernel.Hex(): "0x01"}
		}, nil, "the config"},
		"no list of releases": {func(c map[string]any) { c["releaseList"] = "none" }, nil, "none"},
	} {
		if said, err := leg(config(x.edit), x.more...); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v\n%s", name, err, said)
		}
	}
	if err := command(context.Background(), []string{"run", "--config", config(nil)}, &bytes.Buffer{}, 1); err == nil || !strings.Contains(err.Error(), "commit") {
		t.Errorf("run by a program that does not know its version: %v", err)
	}
	commit = "abc"
	defer func() { commit = "" }()
	// How many operators must agree before a leg goes into the database, which is not there: to get as far as that is to be let in.
	for _, x := range []struct {
		nodes []any
		need  any
		want  string
	}{
		{[]any{operator("a")}, nil, "of 1 operators gave the transaction, and the config wants 2"},
		{[]any{operator("a"), operator("b")}, nil, "database"},
		{[]any{operator("a"), operator("b")}, 3, "of 2 operators gave the transaction, and the config wants 3"},
		{[]any{operator("a")}, 1, "database"},
		{[]any{operator("a")}, 0, "at least 1"},
	} {
		file := config(func(c map[string]any) {
			c["accumulate"] = x.nodes
			if x.need != nil {
				c["accumulateOperators"] = x.need
			}
		})
		var said bytes.Buffer
		err := command(context.Background(), []string{"add", "--config", file, "--chain", "84532", "--kernel", s.Kernel.Hex(), "--tx", tx}, &said, 1)
		if err == nil || !strings.Contains(err.Error(), x.want) && !(x.want == "database" && !strings.Contains(err.Error(), "operators")) {
			t.Errorf("%d nodes, %v wanted: %v", len(x.nodes), x.need, err)
		}
		if told := strings.Contains(said.String(), "word of one Accumulate operator"); told != (x.need == 1) {
			t.Errorf("%d nodes, %v wanted: said %q", len(x.nodes), x.need, said.String())
		}
	}
	if err := command(context.Background(), []string{"run", "--config", config(nil)}, &bytes.Buffer{}, 1); err == nil {
		t.Error("run without a database")
	}
}

// The evidence server gives what the worker knows of the approvers, also when the store has not taken it yet.
func TestTheServerAsksTheWorkerForTheApprovers(t *testing.T) {
	ctx, m := context.Background(), store.NewMemory()
	file, core := []byte("a file"), evidence.Hash([]byte("a core"))
	l := store.Leg{Key: store.Key{ChainID: 1, Kernel: "0x01", Kind: 1, TxHash: "0x02"}}
	if err := errors.Join(m.AddLeg(ctx, l), m.PutFile(ctx, evidence.Hash(file), file),
		m.SetState(ctx, l.Key, store.State{Phase: store.Verified, Status: "executed", Evidence: core, File: evidence.Hash(file)})); err != nil {
		t.Fatal(err)
	}
	for want, by := range map[int]*worker.Worker{http.StatusOK: {Store: m}, http.StatusServiceUnavailable: {Store: noNames{m}}} {
		var out lockedBuffer
		stop, err := give("127.0.0.1:0", m, by, nil, log.New(&out, "", 0).Printf)
		if err != nil {
			t.Fatal(err)
		}
		_, at, _ := strings.Cut(out.String(), "evidence is served on ")
		a, err := http.Get("http://" + strings.TrimSpace(at) + "/v1/evidence/" + core[2:] + "/files")
		if err != nil {
			t.Fatal(err)
		}
		a.Body.Close()
		stop()
		if a.StatusCode != want || strings.Contains(out.String(), "asked by the worker") != (want != http.StatusOK) {
			t.Errorf("%d, want %d: %s", a.StatusCode, want, out.String())
		}
	}
}

type noNames struct{ store.Store }

func (noNames) Approvers(context.Context, string) (store.Approvers, error) {
	return store.Approvers{}, errors.New("asked by the worker")
}

// A chain that is away when the program starts, and one with another pin, keep no other chain waiting. The wrong one is called by its name. What the
// gate refuses waits for another commit or another release list.
func TestRunStartsAnyway(t *testing.T) {
	s := simchain.Start(t, 84532)
	s.Until(simchain.Run27a6, true)
	s.Finish()
	list := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	one, two := node(t, "127.0.0.1"), node(t, "127.0.0.2")
	c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}, {Operator: "b", API: two + "/v3", Comet: []string{two}}}}
	raw, _ := json.Marshal([]any{
		map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "salts": map[string]any{s.Kernel.Hex(): common.Hash{7}}, "pin": chain.Pin{Number: 1, Hash: s.BlockHash(1)}, "providers": []chain.Provider{{Operator: "x", URL: s.Provider(1).URL}, {Operator: "y", URL: s.Provider(2).URL}}},
		map[string]any{"chainId": 421614, "from": 1, "pin": chain.Pin{Number: 1, Hash: s.BlockHash(1)}, "providers": []chain.Provider{{Operator: "x", URL: "http://127.0.0.1:1"}, {Operator: "y", URL: "http://127.0.0.2:1"}}},
		map[string]any{"chainId": 11155111, "requestsPerSecond": 1000, "from": 1, "pin": chain.Pin{Number: 1, Hash: s.BlockHash(1)}, "providers": []chain.Provider{{Operator: "x", URL: s.Provider(3).URL}, {Operator: "y", URL: s.Provider(4).URL}}}})
	if err := json.Unmarshal(raw, &c.Chains); err != nil {
		t.Fatal(err)
	}
	const tx = "0xcfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	l, err := find(context.Background(), c, store.Key{ChainID: 84532, Kernel: strings.ToLower(s.Kernel.Hex()), Kind: 1, TxHash: tx})
	if err != nil {
		t.Fatal(err)
	}
	m := store.NewMemory()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // the only one who names the payment
		if r.Method == http.MethodGet && r.URL.Path == "/internal/v1/kernel/payments" && r.Header.Get("X-Certen-Service-Token") != "" {
			fmt.Fprintf(w, `{"payments":[{"tx":"%s"}]}`, tx[2:])
		}
	}))
	defer gateway.Close()
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	c.Evidence = taken.Addr().String()
	if err := run(context.Background(), c, m, io.Discard, time.Millisecond); err == nil || !strings.Contains(err.Error(), "evidenceListen: ") {
		t.Fatalf("an address in use: %v", err)
	}
	c.Evidence = "127.0.0.1:0"
	c.Gateway, c.Payments, c.Report = gateway.URL, []feed.List{{Name: "a", Gateway: true}}, filepath.Join(t.TempDir(), "report.json")
	t.Setenv("OUTCOME_SERVICE_TOKEN_SECRET", "")
	if err := run(context.Background(), c, m, io.Discard, time.Millisecond); err == nil || !strings.Contains(err.Error(), "SECRET is empty") {
		t.Fatalf("without the credential: %v", err)
	}
	t.Setenv("OUTCOME_SERVICE_TOKEN_SECRET", "k")
	alone := l // of a payment that no list names, taken when the config wanted one operator
	alone.TxHash, alone.Operators = "0x"+strings.Repeat("ab", 32), 1
	if err := m.AddLeg(context.Background(), alone); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	var out lockedBuffer
	done := make(chan error)
	go func() { done <- run(ctx, c, m, &out, 10*time.Millisecond) }()
	for ctx.Err() == nil {
		is, _ := m.State(ctx, l.Key)
		if is.Phase == store.Built && strings.Contains(out.String(), "ALARM chain 11155111: chain_reset") && strings.Contains(out.String(), "too_few_operators") && strings.Contains(read(c.Report), "chain 11155111: chain_reset") {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("it ended: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		t.Errorf("a chain that is away, or wrong, keeps the others waiting:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "payment "+tx[2:]+": 1 legs taken") {
		t.Errorf("the list of the gateway is not read:\n%s", out.String())
	}
	_, at, _ := strings.Cut(out.String(), "evidence is served on ")
	at, _, _ = strings.Cut(at, "\n")
	is, err := m.State(ctx, l.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{http.StatusNotFound, http.StatusOK} { // not before the separate verifier has accepted it
		if a, err := http.Get("http://" + at + "/v1/evidence/" + is.File[2:]); err != nil || a.StatusCode != want {
			t.Errorf("the evidence of a leg that is %s, on %q: %v %v", is.Phase, at, a, err)
		} else {
			a.Body.Close()
		}
		is.Phase = store.Verified
		if err := m.SetState(ctx, l.Key, is); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := http.Get("http://" + at + "/metrics"); err != nil || a.StatusCode != http.StatusOK {
		t.Errorf("the numbers: %v %v", a, err)
	} else {
		raw, _ := io.ReadAll(a.Body)
		a.Body.Close()
		for _, want := range []string{"certen_outcome_store_up 1\n", `certen_outcome_legs{chain="84532",state="`, `certen_outcome_last_round_timestamp_seconds{part="chain 11155111"} `,
			`certen_outcome_state_proof_checked_timestamp_seconds{chain_id="84532"} `, `certen_outcome_new_state_proof_checked_timestamp_seconds{chain_id="84532"} `,
			`certen_outcome_legs_without_early_slots{chain="84532",reason="state_gone"} `} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("there is no %s in the numbers:\n%s", want, raw)
			}
		}
		for _, secret := range []string{tx, is.File[2:], s.Kernel.Hex()[2:], "acc://", "http"} {
			if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(secret)) {
				t.Errorf("the numbers tell of %s", secret)
			}
		}
	}
	for probed := false; !probed && ctx.Err() == nil; time.Sleep(50 * time.Millisecond) { // the state proofs are probed at the start
		if a, err := http.Get("http://" + at + "/metrics"); err == nil {
			raw, _ := io.ReadAll(a.Body)
			a.Body.Close()
			probed = strings.Contains(string(raw), `certen_outcome_state_proof_failures{chain_id="84532"} `) && strings.Contains(string(raw), `certen_outcome_new_state_proof_failures{chain_id="84532"} `)
		}
	}
	if ctx.Err() != nil {
		t.Error("nobody probes the state proofs of Base")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	commit = "abc"
	defer func() { commit = "" }()
	say := func(string, ...any) {}
	w, err := open(context.Background(), c, m, 0, say)
	if err != nil {
		t.Fatal(err)
	}
	if salt, err := w.Payload(context.Background(), common.HexToHash(tx)); err != nil || !bytes.Equal(salt, l.Record.Transaction) {
		t.Errorf("the transaction on Accumulate: %d bytes, %v", len(salt), err)
	}
	if got := w.Chains[84532].Salts[s.Kernel]; got != (common.Hash{7}) {
		t.Errorf("the salt in the config: %s", got)
	}
	if !strings.Contains(out.String(), "this is outcome-worker ") || !strings.HasSuffix(w.Build, ", verifier none") {
		t.Errorf("%s\n%s", w.Build, out.String())
	}
	c.Verifier = filepath.Join(t.TempDir(), "verifier")
	seen := map[string]bool{w.Build: true}
	for _, program := range []string{"one", "two"} {
		if err := os.WriteFile(c.Verifier, []byte(program), 0o600); err != nil {
			t.Fatal(err)
		}
		other, err := open(context.Background(), c, m, 0, say)
		if err != nil || seen[other.Build] || !strings.Contains(other.Build, "verifier "+evidence.Hash([]byte(program))) {
			t.Fatalf("another verifier, the same version: %v", err)
		}
		seen[other.Build] = true
	}
	c.Verifier = ""
	if err := os.WriteFile(list, append(simchain.Releases, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, err := open(context.Background(), c, m, 0, say); err != nil || again.Build == w.Build || !strings.HasPrefix(again.Build, "abc") {
		t.Errorf("another list, the same version: %v", err)
	}

	// A window that ends where no JSON number is.
	in, err := accumulate.Open(l.Record.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	was := derivation.EncodeIndex(in.Legs)
	in.Legs[0].NotAfter, in.Legs[0].NotBefore = status.MaxNumber+1, status.MaxNumber-99
	l.Record.Transaction = bytes.Replace(l.Record.Transaction, was, derivation.EncodeIndex(in.Legs), 1)
	if in, err = accumulate.Open(l.Record.Transaction); err != nil {
		t.Fatal(err)
	}
	if _, err := legOf(l.Record, 2, worker.Key(in.Legs[0], in.TxHash)); err == nil || !strings.Contains(err.Error(), "window") {
		t.Errorf("a window beyond numbers: %v", err)
	}
}

// The running program gives the config's list to the feed, and what the feed finds to the report: a leg on a chain of another writer is named there, no
// leg is taken and nobody is called for it. Without the list the same payment is refused by its chain.
func TestRunNamesWhatIsServedElsewhere(t *testing.T) {
	dir := t.TempDir()
	list, names := filepath.Join(dir, "list.json"), filepath.Join(dir, "payments.json")
	const tx = "cfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	if err := errors.Join(os.WriteFile(list, simchain.Releases, 0o600), os.WriteFile(names, []byte(`{"payments":[{"tx":"`+tx+`"}]}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	one, two := node(t, "127.0.0.1"), node(t, "127.0.0.2")
	for _, others := range [][]feed.Other{{{ChainID: 84532, By: "another"}}, nil} {
		c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}, {Operator: "b", API: two + "/v3", Comet: []string{two}}},
			Payments: []feed.List{{Name: "file", From: names}}, Report: filepath.Join(t.TempDir(), "report.json"), ServedElsewhere: others}
		if err := json.Unmarshal([]byte(`[{"chainId":421614,"from":1,"pin":{"number":1,"hash":"0x`+strings.Repeat("11", 32)+`"},"providers":[{"operator":"x","url":"http://127.0.0.1:1"},{"operator":"y","url":"http://127.0.0.2:1"}]}]`), &c.Chains); err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		m, out, done := store.NewMemory(), &lockedBuffer{}, make(chan error, 1)
		// It was refused two days ago, so a refusal now calls somebody at once.
		if _, err := m.Trouble(ctx, "payment "+tx, "cannot_be_taken", time.Now().Add(-48*time.Hour), 72*time.Hour); err != nil {
			t.Fatal(err)
		}
		go func() { done <- run(ctx, c, m, out, 10*time.Millisecond) }()
		want, named := `"servedElsewhere":[{"tx":"`+tx+`","leg":0,"chainId":84532,"by":"another"}]`, "payment "+tx+": 0 legs taken"
		if others == nil {
			want, named = `"servedElsewhere":[]`, "ALARM payment "+tx+": cannot_be_taken: its leg 0 is on chain 84532, which the config does not have"
		}
		for ctx.Err() == nil && !(strings.Contains(read(c.Report), want) && strings.Contains(out.String(), named)) {
			time.Sleep(10 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Errorf("%v: the report is %s\n%s", others, read(c.Report), out.String())
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		legs, err := m.All(context.Background())
		if err != nil || len(legs) != 0 {
			t.Errorf("%d legs, %v", len(legs), err)
		}
		if refused := strings.Contains(out.String(), "ALARM payment"); refused != (others == nil) {
			t.Errorf("%v: refused %v\n%s", others, refused, out.String())
		}
	}
}

// With servedList in the config the running program reads the list. While it was never read that is said loudly and an alarm from the first minute. A config that names
// no account is refused.
func TestRunReadsTheServedList(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	one := node(t, "127.0.0.1")
	need := 1
	c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}}, AccumulateOperators: &need, Report: filepath.Join(dir, "report.json"),
		ServedList: &listed.Config{Account: "acc://a.acme/list", File: filepath.Join(dir, "served.json")}}
	if err := json.Unmarshal([]byte(`[{"chainId":84532,"from":1,"pin":{"number":1,"hash":"0x`+strings.Repeat("11", 32)+`"},"providers":[{"operator":"x","url":"http://127.0.0.1:1"},{"operator":"y","url":"http://127.0.0.2:1"}]}]`), &c.Chains); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	out, done := &lockedBuffer{}, make(chan error, 1)
	go func() { done <- run(ctx, c, store.NewMemory(), out, 10*time.Millisecond) }()
	for ctx.Err() == nil && !(strings.Contains(read(c.Report), "served_list_unread") && strings.Count(out.String(), "HAS NEVER BEEN READ") > 1) {
		time.Sleep(10 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Errorf("the report is %s\n%s", read(c.Report), out.String())
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte(`{"releaseList":"x","accumulate":[{"operator":"a","api":"http://a","comet":[]}],"servedList":{"account":"a.acme/list","file":"f"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := command(context.Background(), []string{"run", "--config", file}, io.Discard, time.Millisecond); err == nil || !strings.Contains(err.Error(), "servedList wants an account") {
		t.Fatal(err)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func read(path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}
