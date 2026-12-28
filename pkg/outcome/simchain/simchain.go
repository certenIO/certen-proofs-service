// Package simchain is for tests: a local anvil that replays the real history of a kernel on Base Sepolia (the signed transactions with
// their own bytes, so the contracts stand at their own addresses and the real proofs hold), and providers in front of it that can lie,
// lag, prune, disagree or fail. testdata holds public chain data only.
package simchain

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
)

//go:embed testdata/base-sepolia-history.json
var history []byte

// Releases is the release list of C08.
//
//go:embed testdata/release-list.json
var Releases []byte

//go:embed testdata/anchor-v5.json
var anchorV5 []byte

// Transactions of the history, by what they do.
const (
	ProveCfdc     = "0xfc1d83a3" // the proof of the intent cfdc0555
	RunCfdc       = "0x7e9e8da0" // its EXECUTE
	HeaderCfdc    = "0xa346ced5" // the light client update before it
	Run27a6       = "0x6a689fc9"
	ControlCff7   = "0x4623565e" // a CONTROL through the release's adapter
	ControlFirst  = "0x0c513680" // the CONTROL that puts the release's adapter in, through an older one
	DeployKernel  = "0x4b2f9a7e"
	LastLightDown = "0x112b8a36" // the last backfill
)

// Tx is a transaction of the history.
type Tx struct {
	Hash  common.Hash
	Raw   []byte
	From  common.Address
	To    *common.Address
	Nonce hexutil.Uint64
	Input hexutil.Bytes
	Time  uint64
}

// Sim is a chain.
type Sim struct {
	t       testing.TB
	URL     string
	RPC     *rpc.Client
	History []Tx
	Intents [][]byte // binary Accumulate transactions
	Kernel  common.Address
	next    int           // the first transaction that was not sent yet
	fresh   atomic.Uint64 // the chain id, as long as nothing was done to the chain since Start; then 0
}

// listen starts an anvil, which takes a free port itself, and gives that port. One that ends before it listens is replaced.
func listen(t testing.TB, args ...string) string {
	t.Helper()
	for try := 1; ; try++ {
		cmd := exec.Command("anvil", append([]string{"--port", "0"}, args...)...)
		cmd.Stderr = os.Stderr
		said, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("these tests need anvil (foundry) on the PATH: %v", err)
		}
		stop := time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() })
		lines, all := bufio.NewScanner(said), ""
		for lines.Scan() {
			if _, port, ok := strings.Cut(lines.Text(), "Listening on 127.0.0.1:"); ok && stop.Stop() {
				ended := make(chan struct{})
				go func() { _, _ = io.Copy(io.Discard, said); close(ended) }()
				t.Cleanup(func() { _ = cmd.Process.Kill(); <-ended; _ = cmd.Wait() })
				return strings.TrimSpace(port)
			}
			all += lines.Text() + "\n"
		}
		err = cmd.Wait()
		if try == 3 {
			t.Fatalf("anvil does not listen: %v\n%s", err, all)
		}
		t.Logf("anvil ended before it listened, try %d: %v", try, err)
	}
}

// Start runs an anvil with this chain id until the test ends. The final block is two behind the newest.
func Start(t testing.TB, chainID uint64) *Sim {
	t.Helper()
	var h struct {
		Intents      []hexutil.Bytes
		Kernel       struct{ Address common.Address }
		Transactions []struct {
			TS uint64
			Tx json.RawMessage
		}
	}
	if err := json.Unmarshal(history, &h); err != nil {
		t.Fatal(err)
	}
	s := &Sim{t: t, Kernel: h.Kernel.Address}
	for _, x := range h.Intents {
		s.Intents = append(s.Intents, x)
	}
	for _, x := range h.Transactions {
		raw, hash, err := ethproof.EncodeTxJSON(x.Tx)
		v := Tx{Hash: hash, Raw: raw, Time: x.TS}
		if err = errors.Join(err, json.Unmarshal(x.Tx, &v)); err != nil {
			t.Fatal(err)
		}
		s.History = append(s.History, v)
	}
	port := listen(t, "--chain-id", fmt.Sprint(chainID), "--timestamp", fmt.Sprint(s.History[0].Time-10),
		"--block-base-fee-per-gas", "0", "--gas-limit", "100000000", "--hardfork", "prague", "--slots-in-an-epoch", "1", "--no-request-size-limit")
	s.URL = "http://127.0.0.1:" + port
	var err error
	if s.RPC, err = rpc.Dial(s.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.RPC.Close)
	s.Do(nil, "evm_setAutomine", false)
	s.Do(nil, "anvil_setBalance", s.Kernel, "0x64") // two early legs of the history send 1 wei each
	s.fresh.Store(chainID)
	return s
}

// Do is one call to the chain itself; the test ends when it fails. The local chain may drop a connection under load (the call did
// or did not reach it): a read or a setting that is the same when made twice is asked again, a block is made again only when the
// chain shows none was made, and anything else ends the test as before.
func (s *Sim) Do(out any, method string, args ...any) {
	s.t.Helper()
	s.fresh.Store(0)
	var raw json.RawMessage
	var err error
	if method == "evm_mine" {
		err = s.mine(&raw, args...)
	} else {
		for try := 1; ; try++ {
			raw = nil
			if err = s.RPC.Call(&raw, method, args...); err == nil || try == callTries || !repeatable(method) || !dropped(err) {
				break
			}
			time.Sleep(time.Duration(try) * 100 * time.Millisecond)
		}
	}
	if err == nil && out != nil {
		err = json.Unmarshal(raw, out)
	}
	if err != nil {
		s.t.Fatalf("%s: %v", method, err)
	}
}

const callTries = 4

// repeatable: the chain is the same whether the call reached it once or twice: reads, and settings to a given value. Named one by one, so a
// call added later is not repeated until it is put here.
func repeatable(method string) bool {
	switch method {
	case "eth_blockNumber", "eth_chainId", "eth_accounts", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getBlockReceipts",
		"eth_getTransactionReceipt", "eth_getTransactionByHash", "eth_getTransactionCount", "eth_getCode", "eth_getStorageAt", "eth_getBalance",
		"eth_getProof", "eth_getLogs", "eth_call", "eth_gasPrice", "debug_traceTransaction",
		"evm_setAutomine", "evm_setNextBlockTimestamp", "anvil_setBalance", "anvil_setCode", "anvil_setStorageAt", "anvil_setNonce":
		return true
	}
	return false
}

// dropped: the connection to the local chain went away (reset, closed, cut short), so its answer, if any, was not read. Not an answer of the chain.
func dropped(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "connection reset") || strings.Contains(m, "forcibly closed") || strings.Contains(m, "wsarecv") ||
		strings.Contains(m, "broken pipe") || strings.Contains(m, "connection was aborted")
}

// mine makes one block. A dropped connection is judged by the chain's head: unchanged, it is made again; one more, it was made.
func (s *Sim) mine(raw *json.RawMessage, args ...any) error {
	before, err := s.head()
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		err = s.RPC.Call(raw, "evm_mine", args...)
		if err == nil && try > 1 {
			// made again after a drop: one block more than before, or the first was made after all and this is a second
			if now, herr := s.head(); herr != nil || now != before+1 {
				return fmt.Errorf("evm_mine made again after a dropped connection: the head is %d, it was %d (%v)", now, before, herr)
			}
		}
		if err == nil || !dropped(err) {
			return err
		}
		now, herr := s.head()
		switch {
		case herr != nil:
			return fmt.Errorf("%w; and the head cannot be read after it: %v", err, herr)
		case now == before+1:
			return nil // it was made; its answer is lost
		case now != before || try == callTries:
			return fmt.Errorf("%w; the head is %d, it was %d", err, now, before)
		}
		time.Sleep(time.Duration(try) * 100 * time.Millisecond)
	}
}

// head is the newest block's number, asked again when the connection drops.
func (s *Sim) head() (uint64, error) {
	var n hexutil.Uint64
	var err error
	for try := 1; try <= callTries; try++ {
		if err = s.RPC.Call(&n, "eth_blockNumber"); err == nil || !dropped(err) {
			break
		}
		time.Sleep(time.Duration(try) * 100 * time.Millisecond)
	}
	return uint64(n), err
}

// Find is the transaction of the history whose hash begins so.
func (s *Sim) Find(prefix string) Tx {
	s.t.Helper()
	for _, x := range s.History {
		if strings.HasPrefix(x.Hash.Hex(), prefix) {
			return x
		}
	}
	s.t.Fatalf("no transaction %s in the history", prefix)
	return Tx{}
}

// Until replays the history up to and with the transaction whose hash begins so, or up to but without it.
func (s *Sim) Until(prefix string, with bool) uint64 {
	s.t.Helper()
	end := s.Find(prefix)
	if id := s.fresh.Load(); id != 0 && s.next == 0 {
		return s.saved(id, prefix, with)
	}
	for s.next < len(s.History) {
		first := s.History[s.next]
		var group []Tx
		for _, x := range s.History[s.next:] {
			if x.Time != first.Time {
				break
			}
			if x.Hash == end.Hash && !with {
				break
			}
			group = append(group, x)
			if x.Hash == end.Hash {
				break
			}
		}
		if len(group) > 0 {
			s.Send(first.Time, group...)
			s.next += len(group)
		}
		if last := s.next - 1; s.next < len(s.History) && s.History[s.next].Hash == end.Hash && !with || s.History[last].Hash == end.Hash {
			break
		}
	}
	return s.Head()
}

// state is a chain as anvil gives it out: every block with its transactions and logs, and the state after each.
type state struct {
	sync.Mutex
	dump json.RawMessage
	next int
	tip  common.Hash
}

var states sync.Map // of those that a test of this process has replayed, by where they end

// saved is Until on a new chain. The first test that comes to an end replays the history, and the others load what it had then: the same blocks with the same hashes.
func (s *Sim) saved(chainID uint64, prefix string, with bool) uint64 {
	s.t.Helper()
	x, _ := states.LoadOrStore(fmt.Sprint(chainID, prefix, with), &state{})
	at := x.(*state)
	at.Lock()
	defer at.Unlock()
	if at.dump == nil {
		s.fresh.Store(0)
		n := s.Until(prefix, with)
		tip := s.BlockHash(n)
		var dump json.RawMessage
		s.Do(&dump, "anvil_dumpState", true)
		at.dump, at.next, at.tip = dump, s.next, tip
		return n
	}
	s.Do(nil, "anvil_loadState", at.dump)
	s.Do(nil, "evm_setAutomine", false)
	s.next = at.next
	n := s.Head()
	if tip := s.BlockHash(n); tip != at.tip {
		s.t.Fatalf("the saved chain ends with the block %s, and not with %s", tip, at.tip)
	}
	return n
}

// Skip leaves the next transaction of the history out.
func (s *Sim) Skip() { s.next++ }

// Send puts signed transactions into one block.
func (s *Sim) Send(at uint64, txs ...Tx) uint64 {
	s.t.Helper()
	for _, x := range txs {
		s.Do(nil, "anvil_setBalance", x.From, "0x3635c9adc5dea00000")
		var nonce hexutil.Uint64
		if s.Do(&nonce, "eth_getTransactionCount", x.From, "pending"); nonce != x.Nonce {
			s.Do(nil, "anvil_setNonce", x.From, x.Nonce)
		}
		s.Do(nil, "eth_sendRawTransaction", hexutil.Bytes(x.Raw))
	}
	return s.Mine(at, len(txs))
}

// Call is a call of a transaction made here.
type Call struct {
	To   common.Address
	Data []byte
}

// Calls puts calls from an account of anvil into one block.
func (s *Sim) Calls(at uint64, calls ...Call) uint64 {
	s.t.Helper()
	var accounts []common.Address
	s.Do(&accounts, "eth_accounts")
	for _, c := range calls {
		s.Do(nil, "eth_sendTransaction", map[string]any{"from": accounts[0], "to": c.To, "data": hexutil.Bytes(c.Data), "gas": "0x1c9c380",
			"maxFeePerGas": "0x3b9aca00", "maxPriorityFeePerGas": "0x0"})
	}
	return s.Mine(at, len(calls))
}

// Mine makes a block with this time and the waiting transactions, all of which must succeed.
func (s *Sim) Mine(at uint64, txs int) uint64 {
	s.t.Helper()
	s.Do(nil, "evm_setNextBlockTimestamp", at)
	s.Do(nil, "evm_mine")
	var receipts []struct {
		Status hexutil.Uint64
		Hash   common.Hash `json:"transactionHash"`
	}
	s.Do(&receipts, "eth_getBlockReceipts", "latest")
	if len(receipts) != txs {
		s.t.Fatalf("a block with %d transactions, not %d", len(receipts), txs)
	}
	for _, r := range receipts {
		if r.Status != 1 {
			var trace json.RawMessage
			_ = s.RPC.Call(&trace, "debug_traceTransaction", r.Hash, map[string]any{"tracer": "callTracer"})
			s.t.Fatalf("transaction %s reverted: %.600s", r.Hash, trace)
		}
	}
	return s.Head()
}

// Finish makes two empty blocks, so that everything before them is final.
func (s *Sim) Finish() {
	s.t.Helper()
	at := s.Time()
	s.Mine(at+1, 0)
	s.Mine(at+2, 0)
}

// Head is the newest block's number.
func (s *Sim) Head() uint64 {
	var n hexutil.Uint64
	s.Do(&n, "eth_blockNumber")
	return uint64(n)
}

// Time is the newest block's time.
func (s *Sim) Time() uint64 {
	var b struct{ Timestamp hexutil.Uint64 }
	s.Do(&b, "eth_getBlockByNumber", "latest", false)
	return uint64(b.Timestamp)
}

// BlockHash is a block's hash.
func (s *Sim) BlockHash(n uint64) common.Hash {
	var b struct{ Hash common.Hash }
	s.Do(&b, "eth_getBlockByNumber", hexutil.Uint64(n), false)
	return b.Hash
}

// Edit changes what a provider answers: it gets the true answer, and gives the one to send or an error.
type Edit func(method string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error)

// Provider is a node in front of the chain, at a host of its own.
type Provider struct {
	URL   string
	edit  atomic.Pointer[Edit]
	also  atomic.Pointer[Edit]
	ask   func(params []byte) []byte // changes a question before it goes to the chain
	Asked atomic.Int64
}

// TooLarge is the answer of Adiri's nodes to a batch of more than 100 questions.
const TooLarge = `{"jsonrpc":"2.0","id":null,"error":{"code":-32010,"message":"The batch request was too large","data":"Exceeded max limit of 100"}}`

// Set puts an edit in place; nil makes the provider honest.
func (p *Provider) Set(e Edit) {
	if e == nil {
		p.edit.Store(nil)
	} else {
		p.edit.Store(&e)
	}
}

// Also puts a second edit after the first one; nil takes it away.
func (p *Provider) Also(e Edit) {
	if e == nil {
		p.also.Store(nil)
	} else {
		p.also.Store(&e)
	}
}

// Provider starts one at 127.0.0.<host>.
func (s *Sim) Provider(host int) *Provider {
	s.t.Helper()
	p := &Provider{}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.%d:0", host))
	if err != nil {
		s.t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Asked.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
			var batch []json.RawMessage
			_ = json.Unmarshal(body, &batch)
			if len(batch) > 100 { // as the nodes of Adiri do, with one object in place of a list
				_, _ = io.WriteString(w, TooLarge)
				return
			}
			out := make([]json.RawMessage, len(batch))
			for i, b := range batch {
				out[i] = s.answer(p, b)
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		_, _ = w.Write(s.answer(p, body))
	}))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	s.t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

func (s *Sim) answer(p *Provider, body []byte) json.RawMessage {
	var q struct {
		ID     json.RawMessage
		Method string
		Params []json.RawMessage
	}
	if p.ask != nil {
		body = p.ask(body)
	}
	_ = json.Unmarshal(body, &q)
	args := make([]any, len(q.Params))
	for i, x := range q.Params {
		args[i] = x
	}
	var result json.RawMessage
	err := s.RPC.Call(&result, q.Method, args...)
	if result == nil {
		result = json.RawMessage("null")
	}
	if e := p.edit.Load(); e != nil && err == nil {
		result, err = (*e)(q.Method, q.Params, result)
	}
	if e := p.also.Load(); e != nil && err == nil {
		result, err = (*e)(q.Method, q.Params, result)
	}
	out := map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result}
	if err != nil {
		code := -32000
		var known rpc.Error
		if errors.As(err, &known) {
			code = known.ErrorCode()
		}
		out = map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": code, "message": err.Error()}}
	}
	raw, _ := json.Marshal(out)
	return raw
}
