package simtest

import (
	"bytes"
	"context"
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
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.com/accumulatenetwork/accumulate/pkg/api/v3/jsonrpc"
	"gitlab.com/accumulatenetwork/accumulate/pkg/build"
	. "gitlab.com/accumulatenetwork/accumulate/protocol"
	. "gitlab.com/accumulatenetwork/accumulate/test/harness"
	. "gitlab.com/accumulatenetwork/accumulate/test/helpers"
	"gitlab.com/accumulatenetwork/accumulate/test/simulator"
	acctesting "gitlab.com/accumulatenetwork/accumulate/test/testing"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/accwrite"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

var ctx = context.Background()

const (
	account = "acc://alice.acme/results"
	page    = "acc://alice.acme/book/1"
)

// net is a network of one directory and one block validator partition, with two addresses that serve its API.
type net struct {
	t       *testing.T
	sim     *Sim
	key     []byte
	nodes   []accumulate.Node
	fault   func() error // before an answer goes out
	lose    bool         // an envelope is taken and thrown away
	methods []string
	heard   []string
	states  map[store.Key]store.State
}

func start(t *testing.T, credits uint64) *net {
	t.Helper()
	alice := AccountUrl("alice")
	n := &net{t: t, key: acctesting.GenerateKey(alice), states: map[store.Key]store.State{}}
	n.sim = NewSim(t, simulator.SimpleNetwork(t.Name(), 1, 1), simulator.GenesisWithVersion(GenesisTime, ExecutorVersionV2Kourou))
	MakeIdentity(t, n.sim.DatabaseFor(alice), alice, n.key[32:])
	CreditCredits(t, n.sim.DatabaseFor(alice), alice.JoinPath("book", "1"), credits)
	MakeAccount(t, n.sim.DatabaseFor(alice), &DataAccount{Url: alice.JoinPath("results")})
	services := n.sim.S.Services()
	h, err := jsonrpc.NewHandler(jsonrpc.Querier{Querier: services}, jsonrpc.Submitter{Submitter: services})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body bytes.Buffer
			_, _ = body.ReadFrom(r.Body)
			var q struct{ Method string }
			_ = json.Unmarshal(body.Bytes(), &q)
			n.methods = append(n.methods, q.Method)
			if q.Method == "submit" && n.lose {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[{"success":true}]}`))
				return
			}
			r.Body = nopCloser{&body}
			at := n.blockTime()
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if n.fault != nil && n.fault() != nil {
				w.WriteHeader(502)
				return
			}
			_, _ = w.Write(lastBlockTime.ReplaceAll(out.Body.Bytes(), []byte(`"lastBlockTime":"`+at.Format(time.RFC3339)+`"`)))
		}))
		t.Cleanup(s.Close)
		n.nodes = append(n.nodes, accumulate.Node{Operator: fmt.Sprint(i), API: s.URL})
	}
	n.sim.StepN(5)
	return n
}

// The simulator's node gives one and the same time for ever in its status. Its blocks are a second apart, so the number of the last one tells the time.
var lastBlockTime = regexp.MustCompile(`"lastBlockTime":"[^"]*"`)

func (n *net) blockTime() time.Time {
	alice := AccountUrl("alice")
	at := GenesisTime.Add(time.Duration(n.sim.S.BlockIndexFor(alice)-1) * time.Second)
	// a check on that: the ledger holds the time of the last block in which something happened
	var l *SystemLedger
	if _, err := n.sim.Query().QueryAccountAs(ctx, PartitionUrl("BVN0").JoinPath(Ledger), nil, &l); err != nil {
		n.t.Error(err)
	} else if own := GenesisTime.Add(time.Duration(l.Index-1) * time.Second); !l.Timestamp.Equal(own) {
		n.t.Errorf("block %d is of %s, not %s", l.Index, l.Timestamp, own)
	}
	return at.UTC()
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

func (n *net) time() time.Time {
	_, at, err := n.nodes[0].Main(ctx, account, 0, nil)
	if err != nil {
		n.t.Fatal(err)
	}
	return at
}

func (n *net) writer(s store.Store) *accwrite.Writer {
	n.t.Helper()
	file := filepath.Join(n.t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(hex.EncodeToString(n.key[:32])), 0o600); err != nil {
		n.t.Fatal(err)
	}
	fault := n.fault
	n.fault = nil
	defer func() { n.fault = fault }()
	at := n.time()
	clock := func() time.Time { return at }
	log := func(f string, a ...any) { n.heard = append(n.heard, fmt.Sprintf(f, a...)) }
	gate := &worker.Worker{Store: s, Log: log, Now: clock, Build: "test"}
	w, err := accwrite.New(ctx, accwrite.Writer{Config: accwrite.Config{Account: account, Page: page, KeyFile: file, Chains: []uint64{84532}},
		Nodes: n.nodes, Store: s, Log: log, Now: clock, Name: "w",
		Gate: func(ctx context.Context, l store.Leg) (*worker.Verified, error) {
			return gate.Gate(ctx, honest{n, l}, l)
		}})
	if err != nil {
		n.t.Fatal(err)
	}
	return w
}

type honest struct {
	n *net
	l store.Leg
}

func (h honest) Verify(_ context.Context, file []byte) ([]byte, error) {
	var f struct{ Core json.RawMessage }
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	s, k := h.n.states[h.l.Key], h.l.Key
	return json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
		"actionKey": map[string]any{"chainId": fmt.Sprint(k.ChainID), "kernel": k.Kernel, "kind": k.Kind, "legIndex": 0, "txHash": k.TxHash},
		"outcome": map[string]any{"status": s.Status, "reason": nil, "leaf": s.Leaf, "authorization": s.Authorization, "transaction": s.Tx,
			"block": map[string]any{"hash": s.BlockHash, "number": fmt.Sprint(s.Block), "timestamp": fmt.Sprint(s.Time)}},
		"effects": map[string]any{"declaration": nil, "verdict": s.Effect, "which": []int{}, "why": nil}})
}

func (n *net) leg(s store.Store, i byte) store.Leg {
	n.t.Helper()
	h := func(b byte) string { return "0x" + strings.Repeat(fmt.Sprintf("%02x", b), 32) }
	add := func(to []byte, n byte, b []byte) []byte {
		return append(binary.AppendUvarint(append(to, n), uint64(len(b))), b...)
	}
	g := derivation.Leg{ChainID: big.NewInt(84532), Kernel: [20]byte{1, i}, Kind: 1, PayloadHash: [32]byte{i}, NotBefore: 1, NotAfter: 1000}
	head := append(append(add(nil, 1, []byte("acc://p.acme/intents")), 2), bytes.Repeat([]byte{i}, 32)...)
	tx := add(add(nil, 1, head), 2, add([]byte{1, 5}, 2, add(add([]byte{1, 3}, 2, derivation.EncodeIndex([]derivation.Leg{g})), 2, []byte("p"))))
	in, err := accumulate.Open(tx)
	if err != nil {
		n.t.Fatal(err)
	}
	l := store.Leg{Key: worker.Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: tx, Block: 3, Time: 5}}
	core := []byte(fmt.Sprintf(`{"n":%d}`, i))
	file := []byte(fmt.Sprintf(`{"additions":[],"core":%s}`, core))
	st := store.State{Phase: store.Built, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 1, Time: 2, BlockHash: h(i), Tx: h(i + 1), Leaf: h(i + 2),
		Evidence: evidence.Hash(core), Size: len(core), File: evidence.Hash(file)}
	if err := errors.Join(s.AddLeg(ctx, l), s.PutFile(ctx, st.File, file), s.SetState(ctx, l.Key, st)); err != nil {
		n.t.Fatal(err)
	}
	n.states[l.Key] = st
	return l
}

// one checks that there is just one entry for each leg, and nothing else, on the account.
func (n *net) one(s store.Store, legs ...store.Leg) {
	n.t.Helper()
	list, _, err := n.nodes[1].Main(ctx, account, 0, nil)
	if err != nil || len(list) != len(legs) {
		n.t.Fatalf("%d entries for %d legs: %v\n%s", len(list), len(legs), err, strings.Join(n.heard, "\n"))
	}
	for _, l := range legs {
		if st, err := s.State(ctx, l.Key); err != nil || st.Phase != store.Written {
			n.t.Fatalf("%+v %v\n%s", st, err, strings.Join(n.heard, "\n"))
		}
	}
}

// pass is one look by a writer that knows only the store, then some blocks.
func (n *net) pass(s store.Store, blocks int) {
	n.t.Helper()
	if err := n.writer(s).Pass(ctx); err != nil {
		n.t.Fatal(err)
	}
	n.sim.StepN(blocks)
}

func (n *net) balance() uint64 {
	a, err := n.nodes[0].Account(ctx, page)
	if err != nil {
		n.t.Fatal(err)
	}
	return a.CreditBalance
}

func TestWritesOnce(t *testing.T) {
	n, s := start(t, 1e6), store.NewMemory()
	a, b := n.leg(s, 1), n.leg(s, 2)
	was := n.balance()
	n.pass(s, 10)
	n.pass(s, 10)
	n.one(s, a, b)
	rows, _ := s.WriteBacks(ctx, store.Landed)
	each := (was - n.balance()) / 2
	estimate := 10*uint64((len(rows[0].Entry)+512)/256+1) + 10
	t.Logf("an entry of %d bytes costs %d hundredths of a credit, estimated %d", len(rows[0].Entry), each, estimate)
	if each == 0 || each > estimate {
		t.Error("the writer counts on less than an entry costs")
	}
	var r accumulate.Receipt
	if err := json.Unmarshal(rows[0].Receipt, &r); err != nil || len(r.Entries) == 0 {
		t.Error("no receipt: ", err)
	}
	// the stored bytes once more, and more than once: nothing is added
	for range 3 {
		_ = n.nodes[0].Submit(ctx, rows[0].Envelope)
		_ = n.nodes[1].Submit(ctx, rows[1].Envelope)
		n.sim.StepN(10)
	}
	n.one(s, a, b)
	// another store: it finds them
	s = store.NewMemory()
	n.leg(s, 1)
	n.leg(s, 2)
	n.pass(s, 3)
	n.one(s, a, b)
}

// The envelope is lost. After its end it is never executed, whoever sends it, and the leg gets a new one.
func TestAfterTheEnd(t *testing.T) {
	n, s := start(t, 1e6), store.NewMemory()
	a := n.leg(s, 1)
	n.lose = true
	n.pass(s, 5)
	open, _ := s.WriteBacks(ctx, store.Claimed)
	if len(open) != 1 {
		t.Fatal(n.heard)
	}
	for n.time().Unix() <= int64(open[0].Expire) {
		n.sim.StepN(50)
	}
	n.lose = false
	for _, x := range n.nodes {
		t.Logf("sent after its end: %v", x.Submit(ctx, open[0].Envelope))
	}
	n.sim.StepN(20)
	if list, _, err := n.nodes[0].Main(ctx, account, 0, nil); err != nil || len(list) != 0 {
		t.Fatal("executed after its end: ", len(list), err)
	}
	for range 4 {
		n.pass(s, 80)
	}
	n.one(s, a)
	if given, _ := s.WriteBacks(ctx, store.NotSent); len(given) != 1 {
		t.Fatal(len(given))
	}
}

// Answers are lost from the nth one on, until the process is gone. The next one ends with one entry.
func TestStoppedOnTheTrueExecutor(t *testing.T) {
	for i := 1; ; i++ {
		done := false
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			n, s := start(t, 1e6), store.NewMemory()
			a := n.leg(s, 1)
			left := i
			n.fault = func() error {
				if left--; left <= 0 {
					return errors.New("gone")
				}
				return nil
			}
			w := n.writer(s)
			_ = w.Pass(ctx)
			n.sim.StepN(3)
			_ = w.Pass(ctx)
			done = left > 0
			n.fault = nil
			n.sim.StepN(5)
			for range 4 {
				n.pass(s, 200)
			}
			n.one(s, a)
		})
		if done || t.Failed() {
			t.Logf("%d points", i-1)
			return
		}
	}
}

// The bytes that the writer signs are those that Accumulate's own builder makes.
func TestSignIsTheSame(t *testing.T) {
	key := acctesting.GenerateKey("k")
	end := time.Unix(1797852000, 0).UTC()
	ts := uint64(1797851438617741)
	env, err := build.Transaction().For("alice.acme", "results").ExpireAtTime(end).WriteData().DoubleHash([]byte("data")).
		SignWith("alice.acme", "book", "1").Version(3).Timestamp(ts).PrivateKey(key).Done()
	if err != nil {
		t.Fatal(err)
	}
	raw, hash, err := accumulate.Sign(accumulate.Write{Account: account, Page: page, Version: 3, Timestamp: ts, Expire: uint64(end.Unix()), Data: []byte("data")}, key)
	if err != nil {
		t.Fatal(err)
	}
	var ours struct {
		Signatures  []*ED25519Signature
		Transaction []*Transaction
	}
	if err := json.Unmarshal(raw, &ours); err != nil {
		t.Fatal(err)
	}
	mine, theirs := ours.Transaction[0], env.Transaction[0]
	if !bytes.Equal(mine.GetHash(), hash[:]) || !ours.Signatures[0].Verify(nil, mine) {
		t.Fatal("Accumulate's own code finds another hash, or no signature that holds")
	}
	if ok, _ := SignatureDidInitiate(ours.Signatures[0], mine.Header.Initiator[:], nil); !ok {
		t.Error("the signature does not begin the transaction")
	}
	// The builder takes the other of the two initiators that Accumulate knows. All else is the same.
	theirs.Header.Initiator = mine.Header.Initiator
	if theirs = theirs.Copy(); !bytes.Equal(theirs.GetHash(), hash[:]) {
		t.Fatalf("%x, want %x", hash, theirs.GetHash())
	}
}
