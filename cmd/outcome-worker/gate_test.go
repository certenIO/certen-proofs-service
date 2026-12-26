package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
	"github.com/ethereum/go-ethereum/common"
)

// TestMain lets this program be the separate verifier, as its file's name tells it: it says what the evidence tells it to, or it fails.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[2] == "--json" {
		var f struct{ Core json.RawMessage }
		var core struct {
			Say  map[string]any
			Exit int
		}
		raw, _ := os.ReadFile(os.Args[1])
		if json.Unmarshal(raw, &f) != nil || json.Unmarshal(f.Core, &core) != nil {
			os.Exit(3)
		}
		switch name := filepath.Base(os.Args[0]); {
		case strings.HasPrefix(name, "crash"):
			if f, err := os.OpenFile(os.Args[0]+".asked", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.WriteString("x")
				_ = f.Close()
			}
			panic("the verifier crashes")
		case strings.HasPrefix(name, "hang"):
			time.Sleep(time.Minute)
		case strings.HasPrefix(name, "other"): // another leg of the same intent
			core.Say["actionKey"].(map[string]any)["legIndex"] = 1
		case strings.HasPrefix(name, "unsure"):
			core.Say["verdict"], core.Say["reason"], core.Exit = "unverifiable", "certificate_missing", 2
		}
		core.Say["evidenceHash"] = evidence.Hash(f.Core)
		out, _ := json.Marshal(core.Say)
		fmt.Print(string(out))
		os.Exit(core.Exit)
	}
	os.Exit(m.Run())
}

// chainAway gives a config one chain whose nodes do not answer.
func chainAway(t *testing.T, c *Config) {
	t.Helper()
	chains, _ := json.Marshal([]any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "pin": chain.Pin{Number: 1, Hash: common.Hash{1}},
		"providers": []chain.Provider{{Operator: "x", URL: "http://127.0.0.1:1"}, {Operator: "y", URL: "http://127.0.0.2:1"}}}})
	if err := json.Unmarshal(chains, &c.Chains); err != nil {
		t.Fatal(err)
	}
}

// built puts a leg with finished evidence into the store, as the worker leaves it.
func built(t *testing.T, s store.Store) store.Leg {
	t.Helper()
	g := derivation.Leg{ChainID: big.NewInt(84532), Kernel: [20]byte{0xab}, Kind: 1, PayloadHash: [32]byte{1}, Epoch: [32]byte{5}, NotBefore: 1797990000, NotAfter: 1797999000}
	add := func(to []byte, n byte, b []byte) []byte {
		return append(binary.AppendUvarint(append(to, n), uint64(len(b))), b...)
	}
	head := append(append(add(nil, 1, []byte("acc://p.acme/intents")), 2), bytes.Repeat([]byte{7}, 32)...)
	body := add([]byte{1, 5}, 2, add(add([]byte{1, 3}, 2, derivation.EncodeIndex([]derivation.Leg{g})), 2, []byte("payload")))
	tx := add(add(nil, 1, head), 2, body)
	in, err := accumulate.Open(tx)
	if err != nil {
		t.Fatal(err)
	}
	l := store.Leg{Key: worker.Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: tx, Block: 3, Time: 1797990001}}
	hash := func(n byte) string { return common.Hash{n}.Hex() }
	is := store.State{Phase: store.Built, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 1001, Time: 1797990500, BlockHash: hash(1), Tx: hash(2), Leaf: hash(3)}
	core, _ := json.Marshal(map[string]any{"leg": map[string]any{"chainId": "84532"}, "exit": 0, "say": map[string]any{"verdict": "verified", "reason": nil,
		"actionKey": map[string]any{"chainId": "84532", "kernel": l.Kernel, "kind": 1, "legIndex": 0, "txHash": l.TxHash},
		"outcome": map[string]any{"status": is.Status, "reason": nil, "leaf": is.Leaf, "authorization": is.Authorization, "transaction": is.Tx,
			"block": map[string]any{"hash": is.BlockHash, "number": "1001", "timestamp": "1797990500"}},
		"effects": map[string]any{"declaration": nil, "verdict": is.Effect, "which": []int{}, "why": nil}}})
	is.Evidence, is.Size = evidence.Hash(core), len(core)
	file := []byte(fmt.Sprintf(`{"core":%s}`, core))
	is.File = evidence.Hash(file)
	for _, err := range []error{s.AddLeg(context.Background(), l), s.PutFile(context.Background(), is.File, file), s.SetState(context.Background(), l.Key, is)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// The running program takes built evidence to the separate verifier, with writing closed: no writer stands in the config.
func TestRunAsksTheVerifier(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "list.json")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: "http://127.0.0.1:1/v3"}, {Operator: "b", API: "http://127.0.0.2:1/v3"}}}
	chainAway(t, &c)
	was := patience
	defer func() { patience = was }()
	// until runs the program with a verifier of that name, until its state or its output is what is waited for
	until := func(t *testing.T, s store.Store, l store.Leg, name string, enough func(store.State, string) bool) (store.State, string) {
		t.Helper()
		c := c
		if name != "" {
			c.Verifier = filepath.Join(dir, name+filepath.Ext(self))
			if err := os.WriteFile(c.Verifier, raw, 0o700); err != nil && !os.IsPermission(err) {
				t.Fatal(err)
			}
		}
		ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
		defer stop()
		var out lockedBuffer
		done := make(chan error)
		go func() { done <- run(ctx, c, s, &out, 10*time.Millisecond) }()
		for ctx.Err() == nil {
			if is, _ := s.State(ctx, l.Key); enough(is, out.String()) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Errorf("it never came:\n%s", out.String())
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		is, err := s.State(context.Background(), l.Key)
		if err != nil {
			t.Fatal(err)
		}
		return is, out.String()
	}
	phase := func(p string) func(store.State, string) bool {
		return func(s store.State, _ string) bool { return string(s.Phase) == p }
	}
	verified := func(t *testing.T, s store.Store, l store.Leg) {
		t.Helper()
		until(t, s, l, "good", phase("verified"))
		pushes, err := s.Pushes(context.Background(), l.Key)
		if err != nil || len(pushes) == 0 || !bytes.Contains(pushes[len(pushes)-1].Body, []byte(`"verified"`)) {
			t.Errorf("the gateway does not hear of it: %d messages, %v", len(pushes), err)
		}
	}
	t.Run("verified", func(t *testing.T) {
		s := store.NewMemory()
		verified(t, s, built(t, s))
	})
	t.Run("then its evidence is served, and not before", func(t *testing.T) {
		c.Evidence = "127.0.0.1:0"
		defer func() { c.Evidence = "" }()
		for name, want := range map[string]int{"good": http.StatusOK, "other": http.StatusNotFound} {
			s := store.NewMemory()
			l := built(t, s)
			got := 0
			until(t, s, l, name, func(is store.State, out string) bool {
				_, at, ok := strings.Cut(out, "evidence is served on ")
				if at, _, _ = strings.Cut(at, "\n"); !ok || is.Phase == store.Built {
					return false
				}
				a, err := http.Get("http://" + at + "/v1/evidence/" + is.Evidence[2:] + "/files")
				if err != nil {
					return false
				}
				defer a.Body.Close()
				got = a.StatusCode
				// The worker behind the server knows the chains, so it is asked what slots held (T-213). They are away here.
				want := map[int]int{http.StatusOK: http.StatusServiceUnavailable, http.StatusNotFound: http.StatusNotFound}[got]
				held, err := http.Get(fmt.Sprintf("http://%s/v1/evidence/%s/slots?chain=%d&kernel=%s&tx=%s&slot=%s:0x%064x", at, is.Evidence[2:], l.ChainID, l.Kernel, l.TxHash[2:], l.Kernel, 1))
				if err != nil {
					return false
				}
				defer held.Body.Close()
				if held.StatusCode != want {
					t.Errorf("%s: the slots: %d", name, held.StatusCode)
				}
				return true
			})
			if got != want {
				t.Errorf("%s: %d", name, got)
			}
		}
	})
	t.Run("no verifier", func(t *testing.T) {
		s := store.NewMemory()
		l := built(t, s)
		is, _ := until(t, s, l, "", func(_ store.State, out string) bool { return strings.Contains(out, "evidence stays unverified") })
		if is.Phase != store.Built {
			t.Error(is.Phase)
		}
	})
	t.Run("a crash, then a start with one that works", func(t *testing.T) {
		s := store.NewMemory()
		l := built(t, s)
		start := time.Now()
		if is, _ := until(t, s, l, "crash", func(store.State, string) bool { return time.Since(start) > 3*time.Second }); is.Hold != "verifier_crashed" {
			t.Error(is.Hold, is.Detail)
		}
		if asked, err := os.ReadFile(filepath.Join(dir, "crash"+filepath.Ext(self)+".asked")); err != nil || len(asked) != 1 {
			t.Errorf("asked %d times in three seconds: %v", len(asked), err)
		}
		verified(t, s, l)
	})
	t.Run("it hangs", func(t *testing.T) {
		patience = 500 * time.Millisecond
		defer func() { patience = was }()
		s := store.NewMemory()
		l := built(t, s)
		if is, _ := until(t, s, l, "hang", phase("held")); is.Hold != "verifier_crashed" || !strings.Contains(is.Detail, "no answer") {
			t.Error(is.Hold, is.Detail)
		}
	})
	t.Run("it answers for another leg", func(t *testing.T) {
		s := store.NewMemory()
		l := built(t, s)
		if is, _ := until(t, s, l, "other", phase("held")); is.Hold != "evidence_refused:gate_mismatch" || is.Refused == "" {
			t.Error(is.Hold, is.Detail)
		}
	})
	t.Run("stopped while it is asked", func(t *testing.T) {
		s := store.NewMemory()
		l := built(t, s)
		start := time.Now()
		if is, _ := until(t, s, l, "hang", func(store.State, string) bool { return time.Since(start) > time.Second }); is.Phase != store.Built {
			t.Error("a stop is no answer:", is.Phase, is.Hold)
		}
		if time.Since(start) > 20*time.Second {
			t.Error("the stop waits for the verifier")
		}
		verified(t, s, l)
	})
	t.Run("it cannot judge now, and later it can", func(t *testing.T) {
		s := store.NewMemory()
		l := built(t, s)
		is, _ := until(t, s, l, "unsure", phase("held"))
		if is.Hold != "evidence_unverifiable:certificate_missing" || is.Retry < uint64(time.Now().Unix())+3000 {
			t.Fatal(is.Hold, is.Retry)
		}
		start := time.Now()
		if is, _ = until(t, s, l, "good", func(store.State, string) bool { return time.Since(start) > time.Second }); is.Phase != store.Held {
			t.Error("asked again before the time:", is.Phase)
		}
		is.Retry = 1
		if err := s.SetState(context.Background(), l.Key, is); err != nil {
			t.Fatal(err)
		}
		verified(t, s, l)
	})
}

// The verifier in a container of its own: the worker asks it through a socket, and while it is away no leg is let through.
func TestRunWithAVerifierBehindASocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "g")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	list, socket := filepath.Join(dir, "l"), filepath.Join(dir, "s")
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"verifier", "--socket", socket, "--file", self, "--release-list", list}
	real := networks
	defer func() { networks = real }()
	networks = func() string { return "eth0" }
	if err := command(context.Background(), args, io.Discard, 0); err == nil || !strings.Contains(err.Error(), "network_mode: none") {
		t.Error("a verifier with a network: ", err)
	}
	networks = func() string { return "" }
	c := Config{ReleaseList: list, Verifier: self, VerifierSocket: socket, Accumulate: []accumulate.Node{{Operator: "a", API: "http://127.0.0.1:1/v3"}}}
	chainAway(t, &c)
	pass := func(phase string) (store.Store, store.Leg) {
		t.Helper()
		s := store.NewMemory()
		l := built(t, s)
		ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		done := make(chan error)
		go func() { done <- run(ctx, c, s, io.Discard, 10*time.Millisecond) }()
		for is, _ := s.State(ctx, l.Key); is.Phase != phase; is, _ = s.State(ctx, l.Key) {
			if ctx.Err() != nil {
				t.Fatal(is.Phase, is.Hold, is.Detail)
			}
			select {
			case err := <-done:
				t.Fatalf("it ended: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return s, l
	}
	s, l := pass(store.Held)
	if is, _ := s.State(context.Background(), l.Key); is.Hold != "verifier_crashed" {
		t.Error(is.Hold)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- command(ctx, args, io.Discard, 0) }()
	for _, err := os.Stat(socket); err != nil; _, err = os.Stat(socket) {
		time.Sleep(10 * time.Millisecond)
	}
	pass(store.Verified)
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// An operator ends an alarm by name (T-139). For a payment the nodes must say that there is none.
func TestEndOfAnAlarm(t *testing.T) {
	ctx := context.Background()
	hash := strings.Repeat("ab", 32)
	answer := `{"jsonrpc":"2.0","id":1,"error":{"code":-33404,"message":"not found"}}`
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) }))
	defer node.Close()
	c := Config{Accumulate: []accumulate.Node{{Operator: "a", API: node.URL}, {Operator: "b", API: node.URL}}}
	raised := func() store.Store {
		s := store.NewMemory()
		for _, subject := range []string{"payment " + hash, "the list x"} {
			if _, err := s.Trouble(ctx, subject, "unread", time.Now(), 0); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	count := func(s store.Store) int { all, _ := s.Alarms(ctx); return len(all) }
	var said string
	say := func(f string, args ...any) { said += fmt.Sprintf(f, args...) }

	s := raised()
	if err := end(ctx, c, s, "payment "+hash, "eva", "a typing error", say); err != nil || count(s) != 1 || !strings.Contains(said, "eva: a typing error") {
		t.Error(err, count(s), said)
	}
	if again, err := s.Trouble(ctx, "payment "+hash, "unread", time.Now(), 0); err != nil || again || count(s) != 1 {
		t.Error("it comes back: ", again, err)
	}
	if err := end(ctx, c, s, "the list x", "eva", "gone", say); err != nil || count(s) != 0 {
		t.Error(err, count(s))
	}
	if again, err := s.Trouble(ctx, "the list x", "unread", time.Now(), 0); err != nil || !again {
		t.Error("the alarm of a list is ended for good: ", err)
	}
	for name, x := range map[string][3]string{"no reason": {"payment " + hash, "eva", ""}, "nobody": {"the list x", "", "why"}, "no such alarm": {"payment " + hash[2:] + "cd", "eva", "why"}} {
		if s := raised(); end(ctx, c, s, x[0], x[1], x[2], say) == nil || count(s) != 2 {
			t.Error(name)
		}
	}
	one := c
	one.Accumulate = c.Accumulate[:1]
	if s := raised(); end(ctx, one, s, "payment "+hash, "eva", "why", say) == nil || count(s) != 2 {
		t.Error("the word of one operator ends the alarm of a payment")
	}
	answer = `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"busy"}}`
	if s := raised(); end(ctx, c, s, "payment "+hash, "eva", "why", say) == nil || count(s) != 2 {
		t.Error("nodes that do not answer end the alarm of a payment")
	}
}

// A report of any size is no reason to fill the memory.
func TestReportWithoutAnEnd(t *testing.T) {
	f := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(f, mostReport+1); err != nil {
		t.Fatal(err)
	}
	if _, err := before(f); err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Error(err)
	}
}
