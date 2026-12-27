package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// signed is a committee that has signed for the blocks up to one.
type signed struct {
	c       *Chain
	to      uint64
	refuses func(*types.Header) bool // blocks that it never signed for
	hash    common.Hash              // of the last block, when it is not the one that the node shows
	fails   func(*types.Header) error
	lost    error // instead of the last block
}

func (s *signed) Certified(_ context.Context, h *types.Header) (bool, error) {
	if s.fails != nil {
		if err := s.fails(h); err != nil {
			return false, err
		}
	}
	return h.Number.Uint64() <= s.to && (s.refuses == nil || !s.refuses(h)), nil
}
func (s *signed) Last(ctx context.Context) (uint64, common.Hash, bool, error) {
	if s.lost != nil {
		return 0, common.Hash{}, false, s.lost
	}
	if s.hash != (common.Hash{}) {
		return s.to, s.hash, true, nil
	}
	h, err := s.c.Header(ctx, s.to)
	if err != nil {
		return 0, common.Hash{}, false, err
	}
	return s.to, h.Hash(), true, nil
}

// adiriWorld is a chain 2017 with the kernel on it, and an epoch of the chain and a time for every block after the history.
type adiriWorld struct {
	*world
	node *simchain.Provider
	end  uint64 // the last block of the history
	com  *signed
}

type when struct{ epoch, time uint64 }

// onAdiri replays the history up to the header of cfdc0555, and adds one block for each entry of after.
func onAdiri(t *testing.T, after ...when) (*adiriWorld, *Worker) {
	t.Helper()
	return onAdiriUntil(t, simchain.HeaderCfdc, after...)
}

func onAdiriUntil(t *testing.T, last string, after ...when) (*adiriWorld, *Worker) {
	t.Helper()
	s := simchain.Start(t, base) // the signatures of the history name this chain
	list, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	s.Until(last, true)
	w := &adiriWorld{world: &world{t: t, s: s, list: list}, node: s.Provider(1), end: s.Head()}
	for range after {
		s.Mine(s.Time()+1, 0)
	}
	s.Finish()
	newest := after[len(after)-1]
	s.Epochs(w.node, chain.Adiri, func(h *types.Header) {
		n, e := h.Number.Uint64(), when{0, h.Time}
		if n > w.end {
			e = newest
			if i := n - w.end - 1; i < uint64(len(after)) {
				e = after[i]
			}
		}
		h.Time = e.time
		binary.BigEndian.PutUint32(h.Nonce[:4], uint32(e.epoch))
	})
	return w, w.worker2017(nil)
}

func (w *adiriWorld) worker2017(s store.Store) *Worker {
	w.t.Helper()
	// Block 0 as the node shows it, and not the one of the real Adiri, which the code pins: see TestMain.
	r, err := rpc.Dial(w.node.URL)
	if err != nil {
		w.t.Fatal(err)
	}
	defer r.Close()
	var b struct{ Hash common.Hash }
	if err := r.Call(&b, "eth_getBlockByNumber", "0x0", false); err != nil {
		w.t.Fatal(err)
	}
	if b.Hash.Hex() != adiriGenesis {
		w.t.Fatalf("block 0 of the local Adiri is %s, and the tests pin %s", b.Hash, adiriGenesis)
	}
	c, err := chain.Dial(ctx, chain.Adiri, nil, []chain.Provider{{Operator: "telcoin", URL: w.node.URL}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(c.Close)
	x := &Chain{Chain: c, From: 1}
	w.com = &signed{c: x, to: w.s.Head()}
	x.Committee = w.com
	if s == nil {
		s = store.NewMemory()
	}
	return &Worker{Chains: map[uint64]*Chain{chain.Adiri: x}, Releases: w.list, Store: s, Log: w.t.Logf, Now: func() time.Time { return after }}
}

// Times after the history: the leg is on Accumulate at T, and its window ends at T + 10,000.
const T, over = 1796880000, 1796890000

func (w *adiriWorld) leg2017(epoch int, at uint64) store.Leg {
	return legOf(w.t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.ChainID, g.Epoch, g.NotBefore, g.NotAfter = big.NewInt(chain.Adiri), w.epochOf(epoch), at-60, at+10_000
	})
}

// stateOf is the state addition of a finished leg.
func stateOf(t *testing.T, x *Worker, s store.State) evidence.State {
	t.Helper()
	var f struct{ Additions []json.RawMessage }
	if err := json.Unmarshal(fileOf(t, x, s), &f); err != nil || len(f.Additions) == 0 {
		t.Fatalf("%d additions, %v", len(f.Additions), err)
	}
	var out evidence.State
	if err := json.Unmarshal(f.Additions[len(f.Additions)-1], &out); err != nil || out.Kind != "state" {
		t.Fatal(out.Kind, err)
	}
	return out
}

// On a chain with epochs a block past the window decides only when the first block of the next epoch is past it as well, and only once the
// committee has signed for all of it.
func TestAdiriWindow(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6}, when{2, over + 4000}, when{2, over + 4001})
	s := judge(t, x, w.leg2017(cfdc, T))
	D := w.end + 2
	built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, D)
	ends := stateOf(t, x, s).EpochEnds
	if ends == nil || len(ends.After) != 2 || len(ends.Before) != 0 {
		t.Fatalf("%+v", ends)
	}
	// The certificate of D's own epoch is not enough: the first block of the next is part of the answer.
	y := w.worker2017(nil)
	w.com.to = w.end + 3
	for range 2 {
		wantHold(t, judge(t, y, w.leg2017(cfdc, T)), "awaiting_committee")
	}
	w.com.to = w.s.Head()
	if again := judge(t, y, w.leg2017(cfdc, T)); again != s {
		t.Fatalf("%+v\n%+v", s, again)
	}
	if h, _, _, err := y.Chains[chain.Adiri].Committee.Last(ctx); err != nil || h != w.s.Head() {
		t.Fatal(h, err)
	}
}

// The next epoch begins before the end of the window: the leg can run again, and only a later block decides.
func TestAdiriTimeRunsBack(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{2, over - 5}, when{2, over + 1}, when{2, over + 3999}, when{3, over + 3990}, when{3, over + 4001})
	s := judge(t, x, w.leg2017(cfdc, T))
	built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, w.end+4)

	// A state that was taken when the window seemed to be over, before the next epoch opened it again, shows nothing of what came after.
	y, l := w.worker2017(nil), w.leg2017(cfdc, T)
	h, err := y.Chains[chain.Adiri].Header(ctx, w.end+2)
	if err != nil {
		t.Fatal(err)
	}
	p := &pass{w: y, leg: l}
	if err := p.open(); err != nil {
		t.Fatal(err)
	}
	soon, err := y.Chains[chain.Adiri].StateAt(ctx, h, map[common.Address][]common.Hash{w.s.Kernel: p.kernelSlots(p.rule.AfterTx != ""),
		common.HexToAddress(w.list[0].On(chain.Adiri)[0].Anchor): recordSlots(common.HexToHash(l.TxHash), 0, 4)})
	if err != nil {
		t.Fatal(err)
	}
	p.keep(soon)
	if again := judge(t, y, l); again != s {
		t.Fatalf("%+v\n%+v", s, again)
	}

	// An epoch that ended 3,591 seconds after the one before it
	w, x = onAdiri(t, when{1, T + 5}, when{1, over - 1}, when{2, over + 9}, when{2, over + 3590}, when{3, over + 3600})
	alarms := 0
	x.Log = func(f string, _ ...any) {
		if strings.HasPrefix(f, "ALARM") {
			alarms++
		}
	}
	if err := x.Store.AddLeg(ctx, w.leg2017(cfdc, T)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // and the alarm is raised once
		if err := x.Pass(ctx); err != nil {
			t.Fatal(err)
		}
		if s, _ := x.Store.State(ctx, w.leg2017(cfdc, T).Key); s.Hold != "epoch_too_short" || alarms != 1 {
			t.Fatalf("%+v, %d alarms", s, alarms)
		}
	}
}

func TestAdiriWaits(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T + 5}, when{1, over + 5}, when{1, over + 6})
	wantHold(t, judge(t, x, w.leg2017(cfdc, T)), "awaiting_next_epoch")
	w, x = onAdiri(t, when{1, T + 5}, when{1, over}, when{2, over - 2})
	if s := judge(t, x, w.leg2017(cfdc, T)); s != (store.State{}) {
		t.Fatalf("%+v", s)
	}
}

// The kernel had left the epoch before the leg came: D is the first block at T, and the two blocks where D's epoch begins are shown.
func TestAdiriEpochMoved(t *testing.T) {
	t.Parallel()
	w, x := onAdiri(t, when{1, T - 5}, when{1, T + 5}, when{1, T + 3000}, when{2, T + 5000}, when{2, T + 5001})
	s := judge(t, x, w.leg2017(old80b4, T))
	built(t, x, s, rules.NotExecuted, rules.EpochMoved, rules.VerifierNotInRelease, w.end+2)
	ends := stateOf(t, x, s).EpochEnds
	if ends == nil || len(ends.After) != 0 || len(ends.Before) != 2 {
		t.Fatalf("%+v", ends)
	}
	// The epoch before ended after T, so its late blocks decide, not the first ones of the next.
	w, x = onAdiri(t, when{1, T - 9000}, when{1, T + 5}, when{1, T + 3000}, when{2, T - 3}, when{2, T + 4}, when{2, T + 7001}, when{3, T + 7002})
	built(t, x, judge(t, x, w.leg2017(old80b4, T)), rules.NotExecuted, rules.EpochMoved, rules.VerifierNotInRelease, w.end+2)
}

// With one operator the light client's events come from the header walk, and only as far as the committee has signed. What eth_getLogs says of it
// counts for nothing. The real proof of cfdc0555 names Base Sepolia, so its leg is judged here on a chain with Adiri's rules under that number.
func TestAdiriProven(t *testing.T) {
	t.Parallel()
	w, x := onAdiriUntil(t, simchain.RunCfdc, when{0, 1796890000}, when{0, 1796890001})
	run := w.blockOf(simchain.RunCfdc)
	l := w.leg(cfdc, cfdcTime)
	there := func(x *Worker) *Worker { x.Chains[base] = x.Chains[chain.Adiri]; return x }
	s := judge(t, there(x), l)
	built(t, x, s, rules.Executed, "", rules.ProvenOnChain, run)

	y := there(w.worker2017(nil))
	w.com.to = w.blockOf(simchain.HeaderCfdc) - 1 // the header steps of the proof are missing, and that is no gap
	wantHold(t, judge(t, y, l), "awaiting_committee")
	w.com.to = run - 2 // the proof is in the block before the run
	wantHold(t, judge(t, y, l), "awaiting_committee")
	w.com.to = run - 1 // the walk reaches the proof, and the run itself has no certificate
	wantHold(t, judge(t, y, l), "awaiting_committee")
	w.com.to = run
	if again := judge(t, y, l); again != s {
		t.Fatalf("%+v\n%+v", s, again)
	}

	client := common.HexToAddress(w.list[0].On(base)[0].LightClient)
	w.node.Also(func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return result, nil
		}
		return simchain.Dropping(func(a common.Address, _ []common.Hash) bool { return a == client })(m, params, result)
	})
	if again := judge(t, there(w.worker2017(nil)), l); again != s {
		t.Fatalf("%+v\n%+v", s, again)
	}

	// The node leaves a header of the light client out of a block's receipts: the walk stops there.
	z := there(w.worker2017(nil))
	w.node.Also(func(m string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		return simchain.Dropping(func(a common.Address, _ []common.Hash) bool { return a == client })(m, params, result)
	})
	wantHold(t, judge(t, z, l), "log_gap")
	w.node.Also(nil)
	if again := judge(t, z, l); again != s {
		t.Fatalf("%+v\n%+v", s, again)
	}
}

// A run of another leaf under the leg's hash is a fact, and still no end: the leg is looked at again in every pass (note N2 of review 7).
func TestForeignLeafIsNoEnd(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := x.Store.SetState(ctx, l.Key, store.State{Phase: store.Held, Hold: "foreign_leaf"}); err != nil {
		t.Fatal(err)
	}
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Phase != store.Built || s.Hold != "" {
		t.Fatalf("%+v", s)
	}
}
