package worker

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// aLeg puts an executed leg of the newest final block into the store, and gives the question for a slot after it.
func aLeg(t *testing.T, x *Worker, id uint64, core string) func() error {
	t.Helper()
	h, err := x.Chains[id].Final(ctx)
	if err != nil {
		t.Fatal(err)
	}
	k := store.Key{ChainID: id, Kernel: "0x" + strings.Repeat("0a", 20), Kind: 1, TxHash: core}
	s := store.State{Phase: store.Verified, Status: "executed", Block: h.Number.Uint64(), BlockHash: h.Hash().Hex(), Evidence: core, File: core}
	if err := errors.Join(x.Store.PutFile(ctx, core, []byte(core)), x.Store.AddLeg(ctx, store.Leg{Key: k, Operators: 2}), x.Store.PutStates(ctx, map[store.Key]store.State{k: s})); err != nil {
		t.Fatal(err)
	}
	return func() error {
		_, _, err := x.Slots(ctx, core, k, map[common.Address][]common.Hash{{19: 1}: {{}}})
		return err
	}
}

// T-1: 410 ends the question for good. Behind the address of a single node several machines can stand, and one of them has pruned: its word counts when it is said again, half an
// hour later.
func TestTheWordOfASingleNodeIsConfirmed(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5})
	at := x.Now()
	x.Now = func() time.Time { return at }
	ask := aLeg(t, x, chain.Adiri, "0x"+strings.Repeat("c0", 32))
	other := aLeg(t, x, chain.Adiri, "0x"+strings.Repeat("c1", 32)) // in the same block
	gone, open := true, false
	say := func(name, text string, after time.Duration, question func() error, want bool) {
		t.Helper()
		w.node.Also(nil)
		if text != "" {
			w.node.Also(says(text))
		}
		at = at.Add(after)
		if err := question(); (text == "") != (err == nil) || errors.Is(err, chain.ErrStateGone) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	say("the first word", forgot, 0, ask, open)
	say("a minute later", forgot, time.Minute, ask, open)
	say("not yet half an hour", forgot, 28*time.Minute, ask, open)
	say("a fault is no word", "internal error", 2*time.Minute, ask, open)
	say("half an hour later", forgot, 0, ask, gone)
	say("asked again", forgot, time.Minute, ask, gone)
	say("another payment of the block", forgot, 0, other, gone)
	say("a machine that has it", "", 0, other, open)
	say("after a proof it begins anew", forgot, time.Hour, ask, open)
	say("and is confirmed", forgot, 31*time.Minute, ask, gone)

	// A restart forgets the first word, and so the question stays open for longer.
	x = &Worker{Chains: x.Chains, Releases: x.Releases, Store: x.Store, Log: x.Log, Now: x.Now}
	ask = aLeg(t, x, chain.Adiri, "0x"+strings.Repeat("c2", 32))
	say("after a restart", forgot, 0, ask, open)
	say("a while after it", forgot, 29*time.Minute, ask, open)
	say("half an hour after it", forgot, 2*time.Minute, ask, gone)

	// Who has waited long for his turn at the node has not asked later.
	x = &Worker{Chains: x.Chains, Releases: x.Releases, Store: x.Store, Log: x.Log, Now: func() time.Time { return at }}
	ask = aLeg(t, x, chain.Adiri, "0x"+strings.Repeat("c3", 32))
	say("the first word", forgot, 0, ask, open)
	w.node.Also(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			at = at.Add(time.Hour)
		}
		return says(forgot)(m, p, r)
	})
	if err := ask(); err == nil || errors.Is(err, chain.ErrStateGone) {
		t.Error("a question that was asked at once and answered late: ", err)
	}
}

// Where nodes of two operators say it in one question, that is enough, as before.
func TestTheWordOfTwoOperatorsIsEnough(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Mine(w.s.Time()+10, 0)
	w.s.Finish()
	x := w.worker(nil)
	ask := aLeg(t, x, base, "0x"+strings.Repeat("c0", 32))
	w.nodes[0].Set(says(forgot))
	w.nodes[1].Set(says(forgot))
	if err := ask(); !errors.Is(err, chain.ErrStateGone) {
		t.Error(err)
	}
}
