package worker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// says is a node that answers so to eth_getProof.
func says(text string) simchain.Edit {
	return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			return nil, errors.New(text)
		}
		return r, nil
	}
}

const forgot = "missing trie node 5f1c6d0c0a8e2a3e9b7f6d5c4b3a29181716151413121110090807060504a3b2 (path ) state 0x5f1c is not available, not found"

// VJ-081: that the state is gone ends the question for good, so it is said only when every node has said it itself.
func TestTheStateOfABlockIsGone(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Mine(w.s.Time()+10, 0)
	w.s.Finish()
	c := w.worker(nil).Chains[base]
	h, err := c.Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(a, b string) error {
		t.Helper()
		for i, text := range []string{a, b} {
			if w.nodes[i].Set(nil); text != "" {
				w.nodes[i].Set(says(text))
			}
		}
		_, err := c.SlotsAt(ctx, h, map[common.Address][]common.Hash{{19: 1}: {{}}})
		return err
	}
	if err := ask(forgot, ""); err != nil {
		t.Error("one node has it still: ", err)
	}
	for _, text := range []string{forgot, "historical state 0x" + strings.Repeat("ab", 32) + " is not available", "state not available", "distance to target block exceeds maximum proof window",
		"requested block is too old, block must be within 100000 blocks of the head block number (currently 5)"} {
		if err := ask(text, forgot); !errors.Is(err, chain.ErrStateGone) {
			t.Errorf("both have lost it, %q: %v", text, err)
		}
	}
	for _, text := range []string{"internal error", "header not found", "block not found", "request rate exceeded", "method not found", "missing trie node", "state is not available yet",
		"state not available, the node is syncing", "state not available: archive requests are limited, upgrade your plan", "execution reverted"} {
		for _, both := range [][2]string{{text, forgot}, {forgot, text}, {text, text}} {
			if err := ask(both[0], both[1]); err == nil || errors.Is(err, chain.ErrStateGone) {
				t.Errorf("%q: %v", both, err)
			}
		}
	}
	// A proof that does not hold is no word about the state, and neither is a node that is away.
	lies := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			return json.RawMessage(`{"accountProof":[],"storageProof":[]}`), nil
		}
		return r, nil
	}
	ask(forgot, forgot)
	w.nodes[1].Set(lies)
	if _, err := c.SlotsAt(ctx, h, map[common.Address][]common.Hash{{19: 1}: {{}}}); err == nil || errors.Is(err, chain.ErrStateGone) {
		t.Error("a false proof: ", err)
	}
}

func TestTheProbeOfTheStateProofs(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.DeployKernel, true)
	w.s.Do(nil, "anvil_mine", "0xfa0", "0x1") // anvil changes the state of its first blocks when it gives money away, and cannot prove them
	w.s.Finish()
	x := w.worker(nil)
	c := x.Chains[base]
	var mu sync.Mutex
	methods, blocks := []string{}, []string{}
	watch := func(then simchain.Edit) simchain.Edit {
		return func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			mu.Lock()
			if methods = append(methods, m); m == "eth_getProof" {
				blocks = append(blocks, string(p[2]))
			}
			mu.Unlock()
			if then == nil {
				return r, nil
			}
			return then(m, p, r)
		}
	}
	probe := func(name string, a, b simchain.Edit, failures int) {
		t.Helper()
		methods, blocks = nil, nil
		w.nodes[0].Set(watch(a))
		w.nodes[1].Set(watch(b))
		later(x, time.Hour)
		x.probe(ctx, c)
		if n, at := x.Probed(base); n != failures || !at.Equal(x.now()) {
			t.Errorf("%s: %d failures at %s, want %d at %s", name, n, at, failures, x.now())
		}
	}
	if n, at := x.Probed(base); n != 0 || !at.IsZero() {
		t.Error("before the first one: ", n, at)
	}
	probe("honest nodes", nil, nil, 0)
	if len(methods) > 9 || len(blocks) != 1 { // the simulated chain is behind the clock, and then the final block takes two more
		t.Errorf("it asked %q", methods)
	}
	probe("one node has lost it", says(forgot), nil, 0)
	probe("both have", says(forgot), says(forgot), 1)
	probe("nobody proves", says("internal error"), says(forgot), 2)
	other := func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) { // a header that fits its hash, and is another one
		if m != "eth_getBlockByNumber" {
			return r, nil
		}
		var b map[string]any
		var h types.Header
		if err := errors.Join(json.Unmarshal(r, &b), json.Unmarshal(r, &h)); err != nil {
			return nil, err
		}
		h.Extra = []byte("another")
		b["extraData"], b["hash"] = "0x616e6f74686572", h.Hash()
		return json.Marshal(b)
	}
	probe("the nodes disagree", other, nil, 3)
	if len(blocks) != 0 {
		t.Error("a proof was asked for at a block on which they do not agree")
	}
	probe("a false proof", func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			return json.RawMessage(`{"accountProof":[],"storageProof":[]}`), nil
		}
		return r, nil
	}, says(forgot), 4)
	probe("all is well again", nil, nil, 0)

	// A node that hangs holds up the probe, and nobody else.
	free, asked := make(chan struct{}), make(chan struct{}, 2)
	hang := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			asked <- struct{}{}
			<-free
		}
		return r, nil
	}
	w.nodes[0].Set(hang)
	w.nodes[1].Set(hang)
	ended := make(chan struct{})
	go func() { defer close(ended); x.probe(ctx, c) }()
	<-asked
	began := time.Now()
	if _, err := c.Final(ctx); err != nil || time.Since(began) > 10*time.Second {
		t.Errorf("a payment waits %s for the probe: %v", time.Since(began), err)
	}
	select {
	case <-ended:
		t.Error("the probe did not wait for its answer")
	default:
	}
	close(free)
	<-ended
	w.nodes[0].Set(watch(nil))
	w.nodes[1].Set(watch(nil))

	// The program ends while a probe is on its way: that is no failure.
	gone, stop := context.WithCancel(ctx)
	stop()
	_, at := x.Probed(base)
	later(x, time.Hour)
	x.probe(gone, c)
	if n, again := x.Probed(base); n != 0 || !again.Equal(at) {
		t.Error("the end of the program counts: ", n, again)
	}

	// It goes on by itself, and ends with its context.
	methods = nil
	run, end := context.WithTimeout(ctx, 3*time.Second)
	defer end()
	x.Now = nil
	x.ProbeStates(run, 100*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if n := len(slices.DeleteFunc(methods, func(m string) bool { return m != "eth_getProof" })); n < 2 {
		t.Errorf("%d probes in three seconds", n)
	}
}

// The block is as old as that of a payment whose slots are asked for: ten minutes before the final one, at the pace of the chain.
func TestTheProbeAsksForAnOlderBlock(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Do(nil, "anvil_mine", "0xfa0", "0x1") // 4000 blocks
	w.s.Finish()
	x := w.worker(nil)
	final, err := x.Chains[base].Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var at string
	for _, n := range w.nodes {
		n.Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getProof" {
				at = string(p[2])
			}
			return r, nil
		})
	}
	x.probe(ctx, x.Chains[base])
	n, checked := x.Probed(base)
	if n != 0 || checked.IsZero() {
		t.Fatal(n, checked)
	}
	number, err := hexutil.DecodeUint64(strings.Trim(at, `"`))
	if err != nil {
		t.Fatal(at, err)
	}
	if back := final.Number.Uint64() - number; back != 3000 { // Base makes five a second
		t.Errorf("block %d, %d before the final one", number, back)
	}
}
