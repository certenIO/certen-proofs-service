package simchain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/rpc"
)

// A local chain that drops connections, as anvil did under a whole-suite load on Windows: a call is cut off before it reaches the
// chain, or after the chain did it and before its answer is read.
const (
	keep = iota
	dropBefore
	dropAfter
	dropAfterTwice // the call reaches the chain twice, then the answer is lost
)

func dropping(t *testing.T) (*Sim, *atomic.Int32, *atomic.Value) {
	t.Helper()
	chain := "http://127.0.0.1:" + listen(t, "--no-mining")
	var mode atomic.Int32
	var which atomic.Value
	which.Store("evm_mine")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		forward := func() []byte {
			res, err := http.Post(chain, "application/json", bytes.NewReader(body))
			if err != nil {
				t.Errorf("the chain: %v", err)
				return nil
			}
			defer res.Body.Close()
			out, _ := io.ReadAll(res.Body)
			return out
		}
		m := mode.Load()
		if m != keep && strings.Contains(string(body), `"`+which.Load().(string)+`"`) {
			mode.Store(keep) // one drop
			switch m {
			case dropAfter:
				forward()
			case dropAfterTwice:
				forward()
				forward()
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
		_, _ = w.Write(forward())
	}))
	t.Cleanup(srv.Close)
	c, err := rpc.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &Sim{t: t, URL: srv.URL, RPC: c}, &mode, &which
}

func TestT90ABlockWhoseAnswerIsLostIsMadeOnce(t *testing.T) {
	s, mode, _ := dropping(t)
	for _, m := range []int32{dropBefore, dropAfter} {
		h := s.Head()
		mode.Store(m)
		s.Do(nil, "evm_mine")
		if got := s.Head(); got != h+1 {
			t.Fatalf("mode %d: head %d after one block from %d", m, got, h)
		}
		if mode.Load() != keep {
			t.Fatalf("mode %d: the connection was never dropped", m)
		}
	}
}

func TestT90TwoBlocksForOneAreNotTakenForOne(t *testing.T) {
	s, mode, _ := dropping(t)
	h := s.Head()
	mode.Store(dropAfterTwice)
	err := s.mine(new(json.RawMessage))
	if err == nil || !strings.Contains(err.Error(), "the head is") {
		t.Fatalf("two blocks made for one call: %v", err)
	}
	if got := s.Head(); got != h+2 {
		t.Fatalf("head %d, want %d", got, h+2)
	}
}

func TestT90AReadOrASettingIsAskedAgain(t *testing.T) {
	s, mode, which := dropping(t)
	for _, method := range []string{"eth_blockNumber", "eth_chainId", "evm_setAutomine"} {
		which.Store(method)
		mode.Store(dropBefore)
		args := []any{}
		if method == "evm_setAutomine" {
			args = append(args, false)
		}
		s.Do(nil, method, args...)
		if mode.Load() != keep {
			t.Fatalf("%s: the connection was never dropped", method)
		}
	}
}

func TestT90OnlyCallsThatAreTheSameTwiceAreRepeated(t *testing.T) {
	for m, want := range map[string]bool{
		"eth_blockNumber": true, "eth_getBlockReceipts": true, "debug_traceTransaction": true, "evm_setNextBlockTimestamp": true,
		"anvil_setBalance": true, "eth_sendRawTransaction": false, "eth_sendTransaction": false, "evm_mine": false, "evm_revert": false,
		"anvil_impersonateAccount": false,
	} {
		if repeatable(m) != want {
			t.Errorf("repeatable(%s) = %v", m, !want)
		}
	}
	for _, e := range []error{io.EOF, io.ErrUnexpectedEOF, errors.New(`Post "http://127.0.0.1:1": read tcp: wsarecv: An existing connection was forcibly closed by the remote host.`),
		errors.New("read: connection reset by peer")} {
		if !dropped(e) {
			t.Errorf("not taken as dropped: %v", e)
		}
	}
	for _, e := range []error{errors.New("execution reverted"), errors.New("nonce too low"), errors.New("method not found")} {
		if dropped(e) {
			t.Errorf("taken as dropped: %v", e)
		}
	}
}
