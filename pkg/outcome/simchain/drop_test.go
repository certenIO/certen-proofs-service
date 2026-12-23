package simchain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"
)

// A local chain that drops connections, as anvil did under a whole-suite load on Windows: a call is cut off before it reaches the
// chain, after the chain did it and before its answer is read, or it is still on its way and lands later.
const (
	keep = iota
	dropBefore
	dropAfter
	dropAfterTwice // the call reaches the chain twice, then the answer is lost
	dropLate       // the call is cut off, and reaches the chain just before the next call of the same method
)

type dropper struct {
	mode  atomic.Int32
	which atomic.Value
	mu    sync.Mutex
	calls map[string]int // calls of each method that reached the chain
	late  []byte
}

func dropping(t *testing.T) (*Sim, *dropper) {
	t.Helper()
	chain := "http://127.0.0.1:" + listen(t, "--no-mining")
	d := &dropper{calls: map[string]int{}}
	d.which.Store("evm_mine")
	forward := func(body []byte) []byte {
		var q struct{ Method string }
		_ = json.Unmarshal(body, &q)
		d.mu.Lock()
		d.calls[q.Method]++
		d.mu.Unlock()
		res, err := http.Post(chain, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Errorf("the chain: %v", err)
			return nil
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return out
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mine := strings.Contains(string(body), `"`+d.which.Load().(string)+`"`)
		d.mu.Lock()
		late := d.late
		if mine {
			d.late = nil
		}
		d.mu.Unlock()
		if mine && late != nil {
			forward(late) // the call that was on its way lands first
		}
		if m := d.mode.Load(); m != keep && mine {
			d.mode.Store(keep) // one drop
			switch m {
			case dropAfter:
				forward(body)
			case dropAfterTwice:
				forward(body)
				forward(body)
			case dropLate:
				d.mu.Lock()
				d.late = body
				d.mu.Unlock()
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(forward(body))
	}))
	t.Cleanup(srv.Close)
	c, err := rpc.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &Sim{t: t, URL: srv.URL, RPC: c}, d
}

func (d *dropper) count(method string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls[method]
}

// recorder is a testing.TB whose Fatalf is noted, so that a call that must end the test can be seen to.
type recorder struct {
	testing.TB
	fatal string
}

func (r *recorder) Fatalf(format string, args ...any) { r.fatal = fmt.Sprintf(format, args...) }

func TestT90ABlockWhoseAnswerIsLostIsMadeOnce(t *testing.T) {
	s, d := dropping(t)
	for _, m := range []int32{dropBefore, dropAfter} {
		h := s.Head()
		d.mode.Store(m)
		s.Do(nil, "evm_mine")
		if got := s.Head(); got != h+1 {
			t.Fatalf("mode %d: head %d after one block from %d", m, got, h)
		}
		if d.mode.Load() != keep {
			t.Fatalf("mode %d: the connection was never dropped", m)
		}
	}
}

func TestT90TwoBlocksForOneAreNotTakenForOne(t *testing.T) {
	s, d := dropping(t)
	h := s.Head()
	d.mode.Store(dropAfterTwice)
	if err := s.mine(new(json.RawMessage)); err == nil || !strings.Contains(err.Error(), "the head is") {
		t.Fatalf("two blocks made for one call: %v", err)
	}
	if got := s.Head(); got != h+2 {
		t.Fatalf("head %d, want %d", got, h+2)
	}
}

func TestT90ABlockThatLandsAfterItWasMadeAgainIsSeen(t *testing.T) {
	s, d := dropping(t)
	h := s.Head()
	d.mode.Store(dropLate)
	err := s.mine(new(json.RawMessage))
	if err == nil || !strings.Contains(err.Error(), "made again after a dropped connection") {
		t.Fatalf("a second block made silently: %v", err)
	}
	if got := s.Head(); got != h+2 {
		t.Fatalf("head %d, want %d", got, h+2)
	}
}

func TestT90TheHeadReadOfABlockIsAskedAgain(t *testing.T) {
	s, d := dropping(t)
	h := s.Head()
	d.which.Store("eth_blockNumber")
	d.mode.Store(dropBefore)
	if err := s.mine(new(json.RawMessage)); err != nil {
		t.Fatalf("a dropped head read ended the block: %v", err)
	}
	if d.mode.Load() != keep {
		t.Fatal("the head read was never dropped")
	}
	if got := s.Head(); got != h+1 {
		t.Fatalf("head %d, want %d", got, h+1)
	}
}

func TestT90AReadOrASettingIsAskedAgain(t *testing.T) {
	s, d := dropping(t)
	for _, method := range []string{"eth_blockNumber", "eth_chainId", "evm_setAutomine"} {
		d.which.Store(method)
		d.mode.Store(dropBefore)
		args := []any{}
		if method == "evm_setAutomine" {
			args = append(args, false)
		}
		s.Do(nil, method, args...)
		if d.mode.Load() != keep {
			t.Fatalf("%s: the connection was never dropped", method)
		}
	}
}

func TestT90ADroppedSendIsNotSentAgain(t *testing.T) {
	s, d := dropping(t)
	var accounts []string
	s.Do(&accounts, "eth_accounts")
	rec := &recorder{TB: t}
	s.t = rec
	d.which.Store("eth_sendTransaction")
	d.mode.Store(dropAfter)
	s.Do(nil, "eth_sendTransaction", map[string]any{"from": accounts[0], "to": accounts[1], "value": "0x1"})
	s.t = t
	if rec.fatal == "" || !strings.HasPrefix(rec.fatal, "eth_sendTransaction:") {
		t.Fatalf("a dropped send did not end the test: %q", rec.fatal)
	}
	if n := d.count("eth_sendTransaction"); n != 1 {
		t.Fatalf("the send reached the chain %d times", n)
	}
	var pool struct{ Pending hexutil.Uint64 }
	s.Do(&pool, "txpool_status")
	if pool.Pending != 1 {
		t.Fatalf("%d transactions wait, want 1", pool.Pending)
	}
}

func TestT90OnlyCallsThatAreTheSameTwiceAreRepeated(t *testing.T) {
	for m, want := range map[string]bool{
		"eth_blockNumber": true, "eth_getBlockReceipts": true, "debug_traceTransaction": true, "evm_setNextBlockTimestamp": true,
		"anvil_setBalance": true, "eth_sendRawTransaction": false, "eth_sendTransaction": false, "evm_mine": false, "evm_revert": false,
		"evm_snapshot": false, "anvil_mine": false, "anvil_impersonateAccount": false, "eth_sendUnsignedTransaction": false, "txpool_status": false,
	} {
		if repeatable(m) != want {
			t.Errorf("repeatable(%s) = %v", m, !want)
		}
	}
	for _, e := range []error{io.EOF, io.ErrUnexpectedEOF, fmt.Errorf("post: %w", io.EOF),
		errors.New(`Post "http://127.0.0.1:1": read tcp: wsarecv: An existing connection was forcibly closed by the remote host.`),
		errors.New("read: connection reset by peer")} {
		if !dropped(e) {
			t.Errorf("not taken as dropped: %v", e)
		}
	}
	for _, e := range []error{errors.New("execution reverted"), errors.New("nonce too low"), errors.New("method not found"), errors.New("unexpected eof in data")} {
		if dropped(e) {
			t.Errorf("taken as dropped: %v", e)
		}
	}
}
