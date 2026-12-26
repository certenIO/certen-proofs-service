package accwrite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	account = "acc://w.acme/results"
	bookURL = "acc://w.acme/book"
	pageURL = "acc://w.acme/book/2"
	base    = 84532
)

var ctx = context.Background()

func keyOf(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func hashName(k ed25519.PrivateKey) string { h := hashOf(k); return hex.EncodeToString(h[:]) }

// ledger is a simulated Accumulate: one account, one key page, blocks when the test wants one. Its rules are those of the executor that matter here:
// a write is executed once, not after its end, not with an old timestamp and not without credits. The real executor is in simtest.
type ledger struct {
	mu        sync.Mutex
	now       time.Time
	records   []map[string]any
	waiting   []json.RawMessage
	last      uint64
	credits   uint64
	fee       uint64
	submitted int
	authority string
	keys      []string
	network   string
	keep      bool // nothing that was sent reaches a block
}

type envelope struct {
	Signatures []struct {
		TransactionHash string
		Timestamp       uint64
	}
	Transaction []struct {
		Header struct{ Expire struct{ AtTime time.Time } }
	}
}

// block executes what waits.
func (l *ledger) block(after time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = l.now.Add(after)
	if l.keep {
		return
	}
	for _, raw := range l.waiting {
		var e envelope
		_ = json.Unmarshal(raw, &e)
		if s := e.Signatures[0]; s.Timestamp > l.last && !l.now.After(e.Transaction[0].Header.Expire.AtTime) && l.credits >= l.fee {
			l.last, l.credits = s.Timestamp, l.credits-l.fee
			l.records = append(l.records, record(raw))
		}
	}
	l.waiting = nil
}

func record(raw json.RawMessage) map[string]any {
	var e struct{ Signatures, Transaction []json.RawMessage }
	_ = json.Unmarshal(raw, &e)
	var s struct{ TransactionHash string }
	_ = json.Unmarshal(e.Signatures[0], &s)
	return map[string]any{"entry": s.TransactionHash, "value": map[string]any{"message": map[string]any{"transaction": e.Transaction[0]},
		"signatures": map[string]any{"records": []any{map[string]any{"signatures": map[string]any{"records": []any{map[string]any{"message": map[string]any{"signature": e.Signatures[0]}}}}}}}}}
}

// plant puts data on the account that somebody else has written.
func (l *ledger) plant(t *testing.T, key ed25519.PrivateKey, page string, data []byte) string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	raw, hash, err := accumulate.Sign(accumulate.Write{Account: account, Page: page, Version: 1, Timestamp: uint64(len(l.records) + 1), Expire: 1900000000, Data: data}, key)
	if err != nil {
		t.Fatal(err)
	}
	l.records = append(l.records, record(raw))
	return fmt.Sprintf("0x%x", hash)
}

// server is one operator's node over the ledger. fault may change or refuse what it answers.
type server struct {
	l     *ledger
	fault func(method string, query map[string]any, answer map[string]any) error
	mu    sync.Mutex
	url   string
	lag   int           // how many records it does not show
	slow  time.Duration // how far its time is behind
}

func (s *server) set(f func(method string, query map[string]any, answer map[string]any) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = f
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Method string
		Params struct {
			Scope    string
			Query    map[string]any
			Envelope json.RawMessage
		}
	}
	_ = json.NewDecoder(r.Body).Decode(&q)
	l := s.l
	s.mu.Lock()
	defer s.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out any
	kind := q.Method
	if t, ok := q.Params.Query["queryType"].(string); ok {
		kind = t
	}
	records := l.records[:max(len(l.records)-s.lag, 0)]
	switch rng, _ := q.Params.Query["range"].(map[string]any); {
	case kind == "node-info":
		out = map[string]any{"network": l.network, "peerID": s.url}
	case kind == "submit":
		l.submitted++
		l.waiting = append(l.waiting, q.Params.Envelope)
		out = []any{map[string]any{"success": true}}
	case kind == "chain" && rng != nil:
		from, count := int(rng["start"].(float64)), int(rng["count"].(float64))
		page := []any{}
		for i := from; i < min(from+count, len(records)); i++ {
			m := map[string]any{"index": i}
			for k, v := range records[i] {
				m[k] = v
			}
			page = append(page, m)
		}
		out = map[string]any{"records": page, "start": from, "total": len(records), "lastBlockTime": l.now.Add(-s.slow).Format(time.RFC3339)}
	case kind == "chain":
		h := q.Params.Query["entry"].(string)
		found := false
		for _, x := range records {
			found = found || x["entry"] == h
		}
		if found {
			out = map[string]any{"entry": h, "receipt": map[string]any{"start": h, "anchor": h, "entries": []any{}, "localBlock": 7, "localBlockTime": l.now.Format(time.RFC3339)}}
		}
	default:
		switch q.Params.Scope {
		case account:
			out = map[string]any{"account": map[string]any{"type": "dataAccount", "url": account}}
		case "acc://w.acme":
			out = map[string]any{"account": map[string]any{"type": "identity", "url": "acc://w.acme", "authorities": []any{map[string]any{"url": l.authority}}}}
		case bookURL:
			out = map[string]any{"account": map[string]any{"type": "keyBook", "url": bookURL, "pageCount": 2, "authorities": []any{map[string]any{"url": bookURL}}}}
		case bookURL + "/1", pageURL:
			keys := []any{map[string]any{"publicKeyHash": hashName(keyOf(1)), "lastUsedOn": 1}}
			if q.Params.Scope == pageURL {
				keys = []any{}
				for _, k := range l.keys {
					keys = append(keys, map[string]any{"publicKeyHash": k, "lastUsedOn": l.last})
				}
			}
			out = map[string]any{"account": map[string]any{"type": "keyPage", "url": q.Params.Scope, "version": 1, "creditBalance": l.credits, "acceptThreshold": 1, "keys": keys}}
		}
	}
	if s.fault != nil {
		m, _ := out.(map[string]any)
		if err := s.fault(kind, q.Params.Query, m); err != nil {
			w.WriteHeader(502)
			return
		}
	}
	if out == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": -33404, "message": "not found"}})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"result": out})
}

// world is a ledger with two nodes, a store and a clock that all share.
type world struct {
	t       *testing.T
	l       *ledger
	nodes   []*server
	store   store.Store
	key     string
	heard   []string
	verify  func(file []byte, k store.Key) error // may spoil the verifier
	outcome map[store.Key]store.State
	now     map[string]store.State // outcomes that hold in the place of the own ones, by the hash of their core
	fix     bool                   // the switch for corrections
	chains  []uint64
	one     string // oneOperatorNetwork: then both nodes are of one operator
	read    func(n accumulate.Node) (accumulate.Record, error)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, store: store.NewMemory(), outcome: map[store.Key]store.State{}, now: map[string]store.State{}, chains: []uint64{base},
		l: &ledger{now: time.Unix(1798000000, 0).UTC(), credits: 1e6, fee: 100, authority: bookURL, keys: []string{hashName(keyOf(2)), hashName(keyOf(3))}}}
	w.l.plant(t, keyOf(9), "acc://x.acme/book/1", []byte("something that is no entry"))
	for range 2 {
		s := &server{l: w.l}
		h := httptest.NewServer(s)
		t.Cleanup(h.Close)
		s.url = h.URL
		w.nodes = append(w.nodes, s)
	}
	w.key = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(w.key, []byte(strings.Repeat("02", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) config() Config {
	return Config{OneOperatorNetwork: w.one, Account: account, Page: pageURL, KeyFile: w.key, Corrections: w.fix, OtherKeys: []string{hashName(keyOf(1)), hashName(keyOf(3))}, Chains: w.chains}
}

func (w *world) time() time.Time { w.l.mu.Lock(); defer w.l.mu.Unlock(); return w.l.now }

func (w *world) log(format string, args ...any) {
	w.heard = append(w.heard, fmt.Sprintf(format, args...))
}

func (w *world) alarms(kind string) (n int) {
	for _, x := range w.heard {
		if strings.HasPrefix(x, "ALARM") && strings.Contains(x, ": "+kind+": ") {
			n++
		}
	}
	return n
}

// writer starts one, with the true gate and a verifier that is honest unless the test says otherwise.
func (w *world) writer(s store.Store) (*Writer, error) {
	gate := &worker.Worker{Store: s, Log: w.log, Now: w.time, Build: "test"}
	var nodes []accumulate.Node
	for i, n := range w.nodes {
		operator := fmt.Sprint("op", i)
		if w.one != "" {
			operator = "op"
		}
		nodes = append(nodes, accumulate.Node{Operator: operator, API: n.url})
	}
	return New(ctx, Writer{Config: w.config(), Nodes: nodes, Store: s, Log: w.log, Now: w.time, Name: "w",
		Read: func(_ context.Context, n accumulate.Node, _ [32]byte) (accumulate.Record, error) { return w.read(n) },
		Gate: func(ctx context.Context, l store.Leg) (*worker.Verified, error) {
			return gate.Gate(ctx, honest{w, l}, l)
		},
		Recheck: func(ctx context.Context, l store.Leg, s store.State) (*worker.Verified, error) {
			return gate.Recheck(ctx, honest{w, l}, l, s)
		}})
}

func (w *world) start() *Writer {
	w.t.Helper()
	x, err := w.writer(w.store)
	if err != nil {
		w.t.Fatal(err)
	}
	return x
}

type honest struct {
	w *world
	l store.Leg
}

func (h honest) Verify(_ context.Context, file []byte) ([]byte, error) {
	if h.w.verify != nil {
		if err := h.w.verify(file, h.l.Key); err != nil {
			return nil, err
		}
	}
	var f struct{ Core json.RawMessage }
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	some := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	s, k := h.w.outcome[h.l.Key], h.l.Key
	if now, ok := h.w.now[evidence.Hash(f.Core)]; ok {
		s = now
	}
	return json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
		"actionKey": map[string]any{"chainId": fmt.Sprint(k.ChainID), "kernel": k.Kernel, "kind": k.Kind, "legIndex": h.l.Index, "txHash": k.TxHash},
		"outcome": map[string]any{"status": s.Status, "reason": some(s.Reason), "leaf": s.Leaf, "authorization": s.Authorization, "transaction": some(s.Tx),
			"block": map[string]any{"hash": s.BlockHash, "number": fmt.Sprint(s.Block), "timestamp": fmt.Sprint(s.Time)}},
		"effects": map[string]any{"declaration": nil, "verdict": s.Effect, "which": []int{}, "why": nil},
		"blocks": []any{map[string]any{"role": "the deciding block", "number": fmt.Sprint(s.Block), "hash": s.BlockHash, "basis": "caller", "level": 1}}})
}

func hexOf(b byte) string { return "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 32) }

// leg puts a leg with finished evidence into a store. n makes it another one; reason "" is a leg that ran.
func (w *world) leg(s store.Store, chainID uint64, n byte, reason string) store.Leg {
	w.t.Helper()
	g := derivation.Leg{ChainID: new(big.Int).SetUint64(chainID), Kernel: [20]byte{0xab, n}, Kind: 1, PayloadHash: [32]byte{n}, Epoch: [32]byte{5}, NotBefore: 1797990000, NotAfter: 1797999000}
	add := func(to []byte, n byte, b []byte) []byte {
		return append(binary.AppendUvarint(append(to, n), uint64(len(b))), b...)
	}
	head := append(append(add(nil, 1, []byte("acc://p.acme/intents")), 2), bytes.Repeat([]byte{n}, 32)...)
	body := add([]byte{1, 5}, 2, add(add([]byte{1, 3}, 2, derivation.EncodeIndex([]derivation.Leg{g})), 2, []byte("payload")))
	tx := add(add(nil, 1, head), 2, body)
	in, err := accumulate.Open(tx)
	if err != nil {
		w.t.Fatal(err)
	}
	l := store.Leg{Key: worker.Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: tx, Block: 3, Time: 1797990001}}
	st := store.State{Phase: store.Built, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 1000 + uint64(n), Time: 1797990500,
		BlockHash: hexOf(n), Tx: hexOf(n + 100), Leaf: hexOf(n + 50)}
	if reason != "" {
		st.Status, st.Reason, st.Authorization, st.Effect, st.Tx = "not_executed", reason, "not_proven_on_chain", "not_executed", ""
	}
	core := []byte(fmt.Sprintf(`{"leg":%d}`, n))
	st.Evidence, st.Size = evidence.Hash(core), len(core)
	file := []byte(fmt.Sprintf(`{"additions":[{"core":"%s","kind":"state"}],"core":%s,"format":"zkev-file/1","segments":[]}`, st.Evidence, core))
	st.File = evidence.Hash(file)
	if err := errors.Join(s.AddLeg(ctx, l), s.PutFile(ctx, st.File, file), s.SetState(ctx, l.Key, st)); err != nil {
		w.t.Fatal(err)
	}
	w.outcome[l.Key] = st
	return l
}

// pass is one look, then a block.
func (w *world) pass(x *Writer) {
	w.t.Helper()
	if err := x.Pass(ctx); err != nil {
		w.t.Fatal(err)
	}
	w.l.block(30 * time.Second)
}

func (w *world) passes(x *Writer, n int) {
	w.t.Helper()
	for range n {
		w.pass(x)
	}
}

func (w *world) state(l store.Leg) store.State {
	w.t.Helper()
	s, err := w.store.State(ctx, l.Key)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// entries counts the entries of a leg on the account.
func (w *world) entries(k store.Key) (n int) {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	for _, r := range w.l.records {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), hex.EncodeToString([]byte(k.TxHash))) {
			n++
		}
	}
	return n
}

func (w *world) written(l store.Leg) {
	w.t.Helper()
	s := w.state(l)
	if n := w.entries(l.Key); s.Phase != store.Written || n != 1 {
		w.t.Fatalf("%s %s %s, %d entries\n%s", s.Phase, s.Hold, s.Detail, n, strings.Join(w.heard, "\n"))
	}
	if open, err := w.store.WriteBacks(ctx, store.Claimed); err != nil || len(open) != 0 {
		w.t.Fatal("a claim is open: ", len(open), err)
	}
}

func (w *world) phases(k store.Key) string {
	w.t.Helper()
	all, err := w.store.Pushes(ctx, k)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, p := range all {
		var m struct{ Phase, HoldReason, EntryTx string }
		_ = json.Unmarshal(p.Body, &m)
		out = append(out, strings.TrimSuffix(m.Phase+":"+m.HoldReason, ":"))
	}
	return strings.Join(out, " ")
}
