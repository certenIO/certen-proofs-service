package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// named is the real payment cfdc0555 with the storage slots of TestTheFileWithStorageSlotsAtTheRealVerifier, named before it ran. Its run is not on the chain yet.
type named struct {
	*world
	x    *Worker
	l    store.Leg
	want map[common.Address][]common.Hash
	m    *looks
}

func (w *world) naming(s store.Store) *named {
	w.t.Helper()
	x, l := w.worker(s), w.leg(cfdc, cfdcTime)
	kernel, used := common.HexToAddress(l.Kernel), usedSlot(1, l.TxHash)
	n := &named{w, x, l, map[common.Address][]common.Hash{kernel: {used, {31: 0x99}}, {19: 0x77}: {used}}, &looks{}}
	if err := errors.Join(x.Store.AddLeg(ctx, l), x.Store.NameSlots(ctx, l.Key, cfdcEnd, n.want)); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// run puts the payment into a block, so many seconds after the time that it had.
func (n *named) run(later uint64) (block uint64) {
	tx := n.s.Find(simchain.RunCfdc)
	return n.s.Send(max(tx.Time, n.s.Time())+later, tx)
}

// restart is another process on the same store.
func (n *named) restart(s store.Store) {
	now := n.x.now()
	n.x, n.m = n.worker(s), &looks{}
	n.x.Now = func() time.Time { return now }
}

func (n *named) look() error {
	n.t.Helper()
	later(n.x, time.Hour) // so that nothing waits to be tried again
	_, err := n.x.look(ctx, n.x.Chains[base], n.m)
	return err
}

func (n *named) mustLook() {
	n.t.Helper()
	if err := n.look(); err != nil {
		n.t.Fatal(err)
	}
}

// blocks are those for which a proof is kept.
func (n *named) blocks() (out []common.Hash) {
	n.t.Helper()
	all, err := n.x.Store.NamedSlots(ctx, base, 0)
	if err != nil {
		n.t.Fatal(err)
	}
	for _, l := range all {
		for _, e := range l.Kept {
			out = append(out, e.Hash)
		}
	}
	return out
}

func (n *named) keeps(name string, want ...common.Hash) {
	n.t.Helper()
	if got := n.blocks(); !slices.Equal(got, want) {
		n.t.Errorf("%s: proofs are kept for the blocks %v, want %v", name, got, want)
	}
}

func (n *named) nodes(e simchain.Edit) {
	for _, x := range n.world.nodes {
		x.Set(e)
	}
}

const window = "distance to target block exceeds maximum proof window"

// final makes the evidence of the leg, as the verifier has accepted it. The nodes have forgotten every state by now.
func (n *named) final() store.State {
	n.t.Helper()
	n.s.Finish()
	n.nodes(says(window))
	s := judge(n.t, n.x, n.l)
	if s.Phase != store.Built || s.Status != "executed" {
		n.t.Fatalf("%+v", s)
	}
	s.Phase = store.Verified
	if err := n.x.Store.SetState(ctx, n.l.Key, s); err != nil {
		n.t.Fatal(err)
	}
	return s
}

// proven asks as the gateway does. What is kept is what an honest node gives for the final block, byte for byte; and where the payment ran at the time that it had, the file is the one
// that the published verifier has judged.
func (n *named) proven(name string, s store.State) {
	n.t.Helper()
	kernel, used := common.HexToAddress(n.l.Kernel), usedSlot(1, n.l.TxHash)
	b, got, err := n.x.Slots(ctx, s.Evidence, n.l.Key, n.want)
	if err != nil || b.Hash != s.BlockHash || len(got) != 2 || len(got[kernel]) != 2 || got[kernel][used] != (common.Hash{31: 1}) || got[kernel][common.Hash{31: 0x99}] != (common.Hash{}) ||
		len(got[common.Address{19: 0x77}]) != 1 || got[common.Address{19: 0x77}][used] != (common.Hash{}) {
		n.t.Errorf("%s: %v %v %v", name, b, got, err)
		return
	}
	added, err := n.x.Store.SlotProof(ctx, s.Evidence)
	if err != nil {
		n.t.Fatal(err)
	}
	raw := fileOf(n.t, n.x, s)
	n.nodes(nil)
	y := n.worker(nil)
	if err := errors.Join(y.Store.AddLeg(ctx, n.l), y.Store.PutFile(ctx, s.File, raw), y.Store.PutStates(ctx, map[store.Key]store.State{n.l.Key: s})); err != nil {
		n.t.Fatal(err)
	}
	if _, _, err := y.Slots(ctx, s.Evidence, n.l.Key, n.want); err != nil {
		n.t.Fatal(err)
	}
	if honest, err := y.Store.SlotProof(ctx, s.Evidence); err != nil || !bytes.Equal(honest, added) {
		n.t.Errorf("%s: another proof is kept than an honest node gives: %v", name, err)
	}
	n.nodes(says(window))
	file, err := evidence.WithSlots(raw, added)
	if err != nil {
		n.t.Fatal(err)
	}
	if s.Time == n.s.Find(simchain.RunCfdc).Time && evidence.Hash(file) != slotsFileHash {
		n.t.Errorf("%s: the file is another one than the published verifier has judged: %s", name, evidence.Hash(file))
	}
}

func (n *named) unproven(name string, s store.State, says string) {
	n.t.Helper()
	if _, got, err := n.x.Slots(ctx, s.Evidence, n.l.Key, n.want); err == nil || len(got) != 0 || !strings.Contains(err.Error(), says) {
		n.t.Errorf("%s: %v %v, want an error with %q", name, got, err, says)
	}
	if _, err := n.x.Store.SlotProof(ctx, s.Evidence); !errors.Is(err, store.ErrAbsent) {
		n.t.Errorf("%s: something is kept as evidence: %v", name, err)
	}
}

// eachStore runs a test with the memory, and with PostgreSQL where there is one: again gives another connection to the same rows.
func eachStore(t *testing.T, test func(t *testing.T, first, again store.Store)) {
	t.Run("memory", func(t *testing.T) { m := store.NewMemory(); test(t, m, m) })
	t.Run("postgres", func(t *testing.T) {
		if two := twoStores(t); two != nil {
			test(t, two[0], two[1])
		}
	})
}

// The proof is taken while the block is new, outlasts a restart, says nothing of the leg, and is used when that block is final and no node has the state.
func TestNamedSlotsAreProvenBeforeTheBlockIsFinal(t *testing.T) {
	eachStore(t, func(t *testing.T, first, again store.Store) {
		n := start(t).naming(first)
		n.s.Until(simchain.RunCfdc, false)
		n.mustLook()
		n.keeps("it has not run")
		ran := n.run(0)
		n.mustLook()
		n.keeps("it has just run", n.s.BlockHash(ran))
		if s, err := n.x.Store.State(ctx, n.l.Key); err != nil || s != (store.State{}) {
			t.Errorf("the look has said something of the leg: %+v %v", s, err)
		}
		if files, err := n.x.Store.SlotProofs(ctx); err != nil || len(files) != 0 {
			t.Errorf("there is evidence before the block is final: %v %v", files, err)
		}
		if p, err := n.x.Store.Pushes(ctx, n.l.Key); err != nil || len(p) != 0 {
			t.Errorf("somebody was told: %v %v", p, err)
		}
		n.nodes(says(window)) // and from here on no node proves anything
		n.restart(again)
		n.mustLook()
		n.keeps("after a restart", n.s.BlockHash(ran))
		s := n.final()
		n.restart(again)
		n.proven("the block is final", s)
		n.proven("asked again", s)
	})
}

// Without the early proof the answer is what it was before, by its name, and a node that has the state still gives it.
func TestASlotThatWasNotProvenEarly(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.run(0)
	n.nodes(says(window))
	if err := n.look(); err == nil || !strings.Contains(err.Error(), window) {
		t.Errorf("no node has given a proof, and the look says %v", err)
	}
	n.keeps("nobody gave one")
	s := n.final()
	n.unproven("nobody has the state", s, window)
	if _, _, err := n.x.Slots(ctx, s.Evidence, n.l.Key, n.want); !errors.Is(err, chain.ErrStateGone) {
		t.Errorf("it has another name than before: %v", err)
	}
	n.world.nodes[0].Set(nil)
	n.proven("one node has it still", s)
}

// A question that fails is asked again while the block is among the newest, and one that is first seen when it is final already is asked for all the same.
func TestTheEarlyQuestionIsAskedAgain(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	n.nodes(says("internal error"))
	if n.look() == nil {
		t.Error("the first question did not fail")
	}
	asked := n.world.nodes[0].Asked.Load() + n.world.nodes[1].Asked.Load()
	if _, err := n.x.look(ctx, n.x.Chains[base], n.m); err != nil { // at once: it waits
		t.Error(err)
	}
	if more := n.world.nodes[0].Asked.Load() + n.world.nodes[1].Asked.Load() - asked; more != perLook {
		t.Errorf("a look that waits asks %d questions", more)
	}
	n.s.Finish()
	n.s.Finish()
	n.nodes(nil)
	n.mustLook()
	n.keeps("the nodes are well again, and the block is final", n.s.BlockHash(ran))
	n.proven("proven late", n.final())
}

// On a quiet chain no new block comes for a long time. A node that failed for the newest one is asked for it again all the same.
func TestTheQuestionIsAskedAgainWithoutANewBlock(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	n.nodes(says("internal error"))
	for range 4 { // each node has shown its newest block, and has failed
		if n.look() == nil {
			t.Error("no question was asked, or it did not fail")
		}
	}
	n.nodes(nil)
	n.mustLook()
	n.keeps("the nodes are well again, and there is no new block", n.s.BlockHash(ran))
}

// On Adiri a block is final as soon as it is there, and a round may see it before the look does. The proof is taken all the same.
func TestTheRoundIsFasterThanTheLook(t *testing.T) {
	eachStore(t, func(t *testing.T, first, _ store.Store) {
		n := start(t).naming(first)
		n.s.Until(simchain.RunCfdc, false)
		ran := n.run(0)
		hash := n.s.BlockHash(ran)
		if err := n.x.Store.SetState(ctx, n.l.Key, store.State{Phase: store.Observed, Status: "executed", Block: ran, BlockHash: hash.Hex(), Time: n.s.Time()}); err != nil {
			t.Fatal(err)
		}
		n.mustLook()
		if _, err := n.x.Store.EarlyAt(ctx, n.l.Key, hash); err != nil {
			t.Errorf("no proof was taken: %v", err)
		}
		if idle, err := n.x.look(ctx, n.x.Chains[base], n.m); !idle || err != nil {
			t.Error("there is nothing left to do: ", idle, err)
		}
		n.proven("it has become evidence", n.final())
	})
}

func TestAReorganisationThrowsTheProofAway(t *testing.T) {
	eachStore(t, func(t *testing.T, first, again store.Store) {
		n := start(t).naming(first)
		n.s.Until(simchain.RunCfdc, false)
		var before json.RawMessage
		n.s.Do(&before, "evm_snapshot")
		old := n.s.BlockHash(n.run(0))
		n.mustLook()
		n.keeps("the first branch", old)

		n.s.Do(nil, "evm_revert", before)
		n.s.Do(&before, "evm_snapshot")
		n.s.Mine(n.s.Find(simchain.RunCfdc).Time+1, 0)
		n.s.Mine(n.s.Find(simchain.RunCfdc).Time+2, 0)
		n.mustLook()
		n.keeps("the leg is on no branch now")
		n.restart(again)
		ran := n.run(10)
		n.mustLook()
		n.keeps("the branch that stays", n.s.BlockHash(ran))
		if n.s.BlockHash(ran) == old {
			t.Fatal("there was no reorganisation")
		}
		s := n.final()
		if s.BlockHash == old.Hex() {
			t.Fatal("the leg was judged by the old block")
		}
		n.proven("after a reorganisation", s)
	})
}

// The old block is replaced after the last look, so nobody has thrown its proof away. It is not used all the same.
func TestTheProofOfAReplacedBlockIsNotUsed(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	var before json.RawMessage
	n.s.Do(&before, "evm_snapshot")
	old := n.s.BlockHash(n.run(0))
	n.mustLook()
	n.s.Do(nil, "evm_revert", before)
	n.run(10)
	n.keeps("nobody has looked", old)
	n.unproven("it is of another block", n.final(), window)
}

// What is in the store is walked again, and compared with the final header: by the hash of the block, by its state root, and node for node.
func TestAnEarlyProofThatIsNotOfTheFinalBlock(t *testing.T) {
	w := start(t)
	n := w.naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	c := n.x.Chains[base]
	proofAt := func(number uint64) store.Early {
		t.Helper()
		h, err := c.HeaderOf(ctx, n.s.BlockHash(number))
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.SlotsAt(ctx, h, n.want)
		if err != nil {
			t.Fatal(err)
		}
		return store.Early{Block: number, Hash: h.Hash(), Root: h.Root, Nodes: got.Nodes}
	}
	before := proofAt(n.s.Head())
	right := proofAt(n.run(0))
	if before.Root == right.Root {
		t.Fatal("the run has not changed the state")
	}
	s := n.final()
	for name, change := range map[string]func(e *store.Early){
		"the hash of another block":         func(e *store.Early) { e.Hash = before.Hash },
		"another state root":                func(e *store.Early) { e.Root = before.Root },
		"the root of another block, proven": func(e *store.Early) { e.Root, e.Nodes = before.Root, before.Nodes },
		"the proofs of another block":       func(e *store.Early) { e.Nodes = before.Nodes },
		"another number":                    func(e *store.Early) { e.Block++ },
		"a node is lost":                    func(e *store.Early) { e.Nodes = e.Nodes[1:] },
		"no nodes":                          func(e *store.Early) { e.Nodes = nil },
	} {
		e := right
		change(&e)
		n.x.Store = &swapped{Store: n.x.Store, early: e}
		n.unproven(name, s, window)
		n.x.Store = n.x.Store.(*swapped).Store
	}
	n.x.Store = &swapped{Store: n.x.Store, early: right}
	n.proven("the right one", s)
}

// swapped gives this proof for whatever block is asked.
type swapped struct {
	store.Store
	early store.Early
}

func (s *swapped) EarlyAt(context.Context, store.Key, common.Hash) (store.Early, error) {
	return s.early, nil
}

func (s *swapped) Whole(ctx context.Context, core string) (string, error) {
	return s.Store.(interface {
		Whole(ctx context.Context, core string) (string, error)
	}).Whole(ctx, core)
}

// A node that leaves the run out, shows it in another block, or gives a false proof costs nothing but a look: the nodes take turns, and the final block decides.
func TestNodesThatDisagreeOnTheRun(t *testing.T) {
	logs := func(change func(l map[string]any)) simchain.Edit {
		return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" {
				return r, nil
			}
			var all []map[string]any
			if err := json.Unmarshal(r, &all); err != nil {
				return nil, err
			}
			for _, l := range all {
				change(l)
			}
			return json.Marshal(all)
		}
	}
	for name, lie := range map[string]func(n *named) simchain.Edit{
		"leaves it out": func(*named) simchain.Edit {
			return simchain.Dropping(func(common.Address, []common.Hash) bool { return true })
		},
		"shows it in the block before": func(n *named) simchain.Edit {
			at := n.s.Head() - 1
			return logs(func(l map[string]any) { l["blockNumber"], l["blockHash"] = hexutil.Uint64(at), n.s.BlockHash(at) })
		},
		"names a block that is not there": func(n *named) simchain.Edit {
			return logs(func(l map[string]any) { l["blockHash"] = common.Hash{1} })
		},
		"gives it another number": func(n *named) simchain.Edit {
			at := n.s.Head() - 1
			return logs(func(l map[string]any) { l["blockNumber"] = hexutil.Uint64(at) })
		},
		"gives another header for the hash": func(n *named) simchain.Edit {
			at := n.s.BlockHash(n.s.Head() - 1)
			return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
				if m == "eth_getBlockByHash" {
					var out json.RawMessage
					return out, n.s.RPC.CallContext(ctx, &out, m, at, false)
				}
				return r, nil
			}
		},
		"gives a false proof": func(*named) simchain.Edit {
			return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
				if m == "eth_getProof" {
					return json.RawMessage(`{"accountProof":[],"storageProof":[]}`), nil
				}
				return r, nil
			}
		},
		"is away": func(*named) simchain.Edit {
			return func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
				return nil, errors.New("internal error")
			}
		},
	} {
		for who := range 2 {
			t.Run(name, func(t *testing.T) {
				n := start(t).naming(nil)
				n.s.Until(simchain.RunCfdc, false)
				ran := n.run(0)
				n.world.nodes[who].Set(lie(n))
				n.s.Mine(n.s.Time()+5, 0) // so that it is not the newest block
				for range 4 {
					_ = n.look() // it may say what it could not prove
				}
				if !slices.Contains(n.blocks(), n.s.BlockHash(ran)) {
					t.Errorf("there is no proof of the block in which it ran: %v", n.blocks())
				}
				n.proven("and the block is final", n.final())
			})
		}
	}
}

// A log is of the leg only when it is the kernel's and names the payment.
func TestTheOtherRunsAreNotTheLegs(t *testing.T) {
	for name, change := range map[string]func(l map[string]any){
		"another payment": func(l map[string]any) { l["topics"].([]any)[1] = common.Hash{7}.Hex() },
		"another kernel":  func(l map[string]any) { l["address"] = common.Address{19: 0x55}.Hex() },
	} {
		n := start(t).naming(nil)
		other := n.l
		other.Kernel, other.TxHash = strings.ToLower(common.Address{19: 0x55}.Hex()), "0x"+strings.Repeat("cc", 32)
		if err := errors.Join(n.x.Store.AddLeg(ctx, other), n.x.Store.NameSlots(ctx, other.Key, cfdcEnd, n.want)); err != nil {
			t.Fatal(err)
		}
		n.s.Until(simchain.RunCfdc, false)
		n.run(0)
		n.nodes(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m != "eth_getLogs" {
				return r, nil
			}
			var all []map[string]any
			if err := json.Unmarshal(r, &all); err != nil {
				return nil, err
			}
			for _, l := range all {
				change(l)
			}
			return json.Marshal(all)
		})
		n.mustLook()
		n.keeps(name)
	}
}

// A chain that shows the run in one block after another fills the store no further than this.
func TestMoreForksThanAreKept(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.run(0)
	for i := range mostForks {
		if err := n.x.Store.KeepEarly(ctx, n.l.Key, store.Early{Block: 1 << 40, Hash: common.Hash{byte(i + 1)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.look(); err == nil || !strings.Contains(err.Error(), "more than 8 blocks") || len(n.blocks()) != mostForks {
		t.Errorf("%v, and %d are kept", err, len(n.blocks()))
	}
}

// One node that gives its newest block a time far ahead does not end the search for a leg whose window is open.
func TestANodeLiesAboutTheTime(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	at := time.Unix(int64(n.s.Time()), 0)
	n.x.Now = func() time.Time { return at }
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getBlockByNumber" || string(p[0]) != `"latest"` {
			return r, nil
		}
		var b map[string]any
		var h types.Header
		if err := errors.Join(json.Unmarshal(r, &b), json.Unmarshal(r, &h)); err != nil {
			return nil, err
		}
		h.Time = 1 << 40
		b["timestamp"], b["hash"] = hexutil.Uint64(h.Time), h.Hash()
		return json.Marshal(b)
	})
	n.mustLook()
	n.nodes(nil)
	ran := n.run(0)
	n.mustLook()
	n.keeps("after the lie", n.s.BlockHash(ran))
}

// One node on another branch does not throw a proof away: only the operators together do.
func TestOneNodeDoesNotThrowAProofAway(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	n.mustLook()
	hidden := n.s.BlockHash(ran - 1)
	n.world.nodes[0].Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var number hexutil.Uint64
		var out json.RawMessage
		switch {
		case m == "eth_getLogs":
			return json.RawMessage(`[]`), nil
		case m == "eth_getBlockByNumber" && json.Unmarshal(p[0], &number) == nil && uint64(number) == ran:
			return out, n.s.RPC.CallContext(ctx, &out, "eth_getBlockByHash", hidden, false)
		}
		return r, nil
	})
	n.s.Mine(n.s.Time()+5, 0)
	for range 4 {
		_ = n.look()
	}
	n.keeps("one node says that the block is another one", n.s.BlockHash(ran))
}

// The slots of a payment may be named when it has run already, while another one is on its way and there is no new block.
func TestALegThatIsNamedAfterItsBlockWasSeen(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	n := &named{w, w.worker(nil), w.leg(cfdc, cfdcTime), map[common.Address][]common.Hash{w.s.Kernel: {{31: 1}}}, &looks{}}
	other := n.l
	other.TxHash = "0x" + strings.Repeat("cc", 32)
	if err := errors.Join(n.x.Store.AddLeg(ctx, other), n.x.Store.NameSlots(ctx, other.Key, cfdcEnd, n.want)); err != nil {
		t.Fatal(err)
	}
	ran := n.run(0)
	n.mustLook()
	n.mustLook()
	n.keeps("nobody has named it")
	if err := errors.Join(n.x.Store.AddLeg(ctx, n.l), n.x.Store.NameSlots(ctx, n.l.Key, cfdcEnd, n.want)); err != nil {
		t.Fatal(err)
	}
	n.mustLook()
	n.keeps("it is named now", n.s.BlockHash(ran))
}

// What the looks cost: nothing where nobody has named a slot, two requests a look, and one where there is no new block.
func TestWhatTheLooksCost(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	n := w.naming(nil)
	bare := w.worker(nil)
	if err := bare.Store.AddLeg(ctx, n.l); err != nil {
		t.Fatal(err)
	}
	asked := func(do func()) int64 {
		before := w.nodes[0].Asked.Load() + w.nodes[1].Asked.Load()
		do()
		return w.nodes[0].Asked.Load() + w.nodes[1].Asked.Load() - before
	}
	if got := asked(func() {
		if idle, err := bare.look(ctx, bare.Chains[base], &looks{}); !idle || err != nil {
			t.Error(idle, err)
		}
	}); got != 0 {
		t.Errorf("nobody has named a slot, and the nodes are asked %d times", got)
	}
	for i, want := range []int64{2, 2, 1, 1} { // each node once, and then there is no new block
		if got := asked(n.mustLook); got != want {
			t.Errorf("look %d: %d requests, want %d", i, got, want)
		}
	}
	n.run(0)
	if got := asked(n.mustLook); got != 4 { // the tip is the block; a proof for each of the two accounts
		t.Errorf("the look that finds it: %d requests", got)
	}
	s := n.final()
	if got := asked(func() {
		if idle, err := n.x.look(ctx, n.x.Chains[base], n.m); !idle || err != nil {
			t.Error(idle, err)
		}
	}); got != 0 || s.Phase == "" {
		t.Errorf("the leg has its outcome, and the nodes are asked %d times", got)
	}

	// A leg that never gets an outcome is not looked for for ever.
	over := w.naming(nil)
	w.nodes[0].Set(nil)
	w.nodes[1].Set(nil)
	over.l.TxHash = "0x" + strings.Repeat("ab", 32)
	x := w.worker(nil)
	if err := errors.Join(x.Store.AddLeg(ctx, over.l), x.Store.NameSlots(ctx, over.l.Key, cfdcEnd, over.want)); err != nil {
		t.Fatal(err)
	}
	w.s.Mine(cfdcEnd+overdue, 0)
	m := &looks{}
	for _, want := range []bool{false, false} {
		if idle, err := x.look(ctx, x.Chains[base], m); idle != want || err != nil {
			t.Error("its last block is not over: ", idle, err)
		}
	}
	w.s.Mine(cfdcEnd+overdue+1, 0)
	for _, want := range []bool{false, true} {
		if idle, err := x.look(ctx, x.Chains[base], m); idle != want || err != nil {
			t.Error("its window is over: ", idle, err)
		}
	}
}

// Free nodes give the logs of few blocks at once, those of sepolia.base.org of 200. Such a node is asked for fewer.
func TestANodeThatGivesFewLogs(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.s.Do(nil, "anvil_mine", "0x7d0", "0x1")
	var most atomic.Uint64
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" {
			var q struct{ FromBlock, ToBlock hexutil.Uint64 }
			_ = json.Unmarshal(p[0], &q)
			if blocks := uint64(q.ToBlock-q.FromBlock) + 1; blocks > 200 {
				return nil, errors.New("eth_getLogs is limited to a 200 range")
			} else {
				most.Store(max(most.Load(), blocks))
			}
		}
		return r, nil
	})
	ran := n.run(1)
	n.mustLook()
	n.keeps("a node of few blocks", n.s.BlockHash(ran))
	if most.Load() < 100 {
		t.Errorf("it was asked for %d blocks", most.Load())
	}
}

// It goes on by itself beside the rounds, and ends with its context.
func TestTheLooksGoOnBesideTheRounds(t *testing.T) {
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.x.Now = nil
	run, end := context.WithTimeout(ctx, 30*time.Second)
	defer end()
	ended := make(chan struct{})
	go func() { defer close(ended); n.x.EarlySlots(run) }()
	go func() { _ = n.x.Run(run, 50*time.Millisecond) }()
	ran := n.run(0)
	for run.Err() == nil && len(n.blocks()) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	n.keeps("by itself", n.s.BlockHash(ran))
	if at := n.x.Beats()["named slots"]; at.IsZero() {
		t.Error("nobody would see it stand still")
	}
	end()
	<-ended

	idle, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	x := n.worker(nil)
	x.EarlySlots(idle)
	if at := x.Beats()["named slots"]; at.IsZero() {
		t.Error("without a named slot nobody would see it stand still")
	}
}

// The probe asks for a block that is as new as that of a payment when it is seen. So it is green with nodes that prove the newest block only, as long as payments are served, and red
// when they are not.
func TestTheProbeAsksAsPaymentsDo(t *testing.T) {
	w := start(t)
	w.s.Do(nil, "anvil_mine", "0xfa0", "0x1")
	w.s.Finish()
	x := w.worker(nil)
	keep := uint64(1) // of so many blocks the nodes have the state
	var at, head atomic.Uint64
	some := func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getProof" {
			return r, nil
		}
		var n hexutil.Uint64
		_ = json.Unmarshal(p[2], &n)
		at.Store(uint64(n))
		if head.Store(w.s.Head()); head.Load() >= uint64(n)+keep {
			return nil, errors.New(window)
		}
		return r, nil
	}
	w.nodes[0].Set(some)
	w.nodes[1].Set(some)
	probe := func(name string, blocks int, want int) {
		t.Helper()
		first := w.s.Head()
		mined := make(chan struct{})
		go func() {
			defer close(mined)
			if time.Sleep(50 * time.Millisecond); blocks > 0 {
				w.s.Do(nil, "anvil_mine", hexutil.Uint64(blocks), "0x1")
			}
		}()
		x.probe(ctx, x.Chains[base])
		<-mined
		if n, _ := x.Probed(base); n != want {
			t.Errorf("%s: %d failures, want %d", name, n, want)
		}
		if want := first + uint64(min(blocks, 1)); at.Load() != want {
			t.Errorf("%s: block %d, want %d", name, at.Load(), want)
		}
	}
	probe("a quiet chain", 0, 0)
	probe("one new block", 1, 0)
	probe("five since the last look, and the nodes prove the newest one only", 5, 1)
	keep = 5
	probe("they prove five", 5, 0)
	w.nodes[1].Set(func(string, []json.RawMessage, json.RawMessage) (json.RawMessage, error) {
		return nil, errors.New("internal error")
	})
	probe("payments are served by one node, and the other one is away", 1, 0)
}
