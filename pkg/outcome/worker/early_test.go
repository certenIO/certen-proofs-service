package worker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// The proof of a block that the chain has left is kept, for the chain may come back to it: the final block decides which one counts.
func TestAReorganisationKeepsBothProofs(t *testing.T) {
	t.Parallel()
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
		n.keeps("the leg is on no branch now", old)
		n.restart(again)
		ran := n.run(10)
		n.mustLook()
		n.keeps("the branch that stays", old, n.s.BlockHash(ran))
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

// The chain leaves the block with the run, and comes back to it when no node has its state any more.
func TestTheChainComesBackToABlock(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	hash := n.s.BlockHash(ran)
	n.mustLook()
	var raw json.RawMessage
	var b map[string]any
	var h types.Header
	n.s.Do(&raw, "eth_getBlockByNumber", hexutil.Uint64(ran), false)
	if err := errors.Join(json.Unmarshal(raw, &b), json.Unmarshal(raw, &h)); err != nil {
		t.Fatal(err)
	}
	h.Extra = []byte("another")
	b["extraData"], b["hash"] = hexutil.Bytes(h.Extra), h.Hash()
	other, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) { // the other branch: as many blocks, and without the run
		var number hexutil.Uint64
		switch {
		case m == "eth_getLogs":
			return json.RawMessage("[]"), nil
		case m == "eth_getBlockByNumber" && (string(p[0]) == `"latest"` || json.Unmarshal(p[0], &number) == nil && uint64(number) == ran):
			return other, nil
		}
		return r, nil
	})
	for range 3 {
		n.mustLook()
	}
	n.nodes(says(window))
	for range 3 {
		n.mustLook()
	}
	n.keeps("it is back", hash)
	n.proven("it is final after all", n.final())
}

// The old block is replaced after the last look. Its proof is not used.
func TestTheProofOfAReplacedBlockIsNotUsed(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
		"says that it was taken back": func(*named) simchain.Edit {
			return logs(func(l map[string]any) { l["removed"] = true })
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

// A log that was taken back is none of the chain, and what the node says beside it is not believed either.
func TestALogThatWasTakenBack(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.run(0)
	n.nodes(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" {
			return json.RawMessage(strings.ReplaceAll(string(r), `"removed":false`, `"removed":true`)), nil
		}
		return r, nil
	})
	if err := n.look(); err == nil || !strings.Contains(err.Error(), "another log than asked for") {
		t.Error(err)
	}
	n.keeps("it was taken back")
}

// A log is of the leg only when it is the kernel's and names the payment.
func TestTheOtherRunsAreNotTheLegs(t *testing.T) {
	t.Parallel()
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

// kept puts proofs for made-up blocks of an operator into the store.
func (n *named) made(operator string, first, blocks int, number uint64) {
	n.t.Helper()
	for i := range blocks {
		if err := n.x.Store.KeepEarly(ctx, n.l.Key, store.Early{Block: number, Hash: common.Hash{byte(first + i)}, Operator: operator}); err != nil {
			n.t.Fatal(err)
		}
	}
}

// When an operator has shown more blocks than are kept, the operators are asked about all of them, and those that are not on the chain go: also those with a number that is not
// there yet. As long as they do not answer, all stay, and it is said. The room of one operator is not that of another.
func TestMoreForksThanAreKept(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	hash := n.s.BlockHash(ran)
	var asked atomic.Int64
	n.made("a", 1, mostForks-1, 1<<40)
	n.made("a", 100, 1, ran-1)
	n.made("b", 200, mostForks, ran)
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" && string(p[0]) != `"latest"` {
			asked.Add(1)
			return nil, errors.New("internal error")
		}
		return r, nil
	})
	for i := range 2 {
		if i == 1 {
			n.world.nodes[0].Set(nil) // which knows none of them: one operator alone throws nothing away
		}
		if err := n.look(); err == nil || !strings.Contains(err.Error(), "more than 8 blocks") || len(n.blocks()) != 2*mostForks {
			t.Errorf("%v, and %d are kept", err, len(n.blocks()))
		}
		about, tries := early{leg: n.l.Key}, 0
		for was := n.m.again[about].tried; n.m.again[about].tried == was; tries++ { // the question about all of them takes some looks
			if _ = n.look(); tries == 20 || n.m.asked > mostAsked+6 {
				t.Fatalf("%d looks, and the last one has sent %d requests", tries, n.m.asked)
			}
		}
		before := asked.Load()
		for range 2 { // each node, at the same time
			delete(n.m.again, early{n.l.Key, hash}) // as if he showed another block each time
			_, _ = n.x.look(ctx, n.x.Chains[base], n.m)
		}
		if again := asked.Load() - before; before == 0 || again >= mostForks { // the last question may have been under way still; to ask again takes one for each block at least
			t.Errorf("the operators were asked %d times, and %d times again at once", before, again)
		}
	}
	if missed, err := n.x.Store.Unproven(ctx, 0); err != nil || len(missed) != 0 {
		t.Error("it has not run yet, as far as the rounds know: ", missed, err)
	}
	n.nodes(nil)
	if n.look(); !slices.Contains(n.blocks(), hash) || len(n.blocks()) >= 2*mostForks { // only so many go as one look may ask about
		t.Errorf("the operators answer again: %v", n.blocks())
	}
	if n.m.asked > mostAsked+6 {
		t.Errorf("a look at kept blocks has sent %d requests", n.m.asked)
	}

	// One that has room is not asked about, whatever another one has filled.
	m := n.worker(nil)
	if err := errors.Join(m.Store.AddLeg(ctx, n.l), m.Store.NameSlots(ctx, n.l.Key, cfdcEnd, n.want)); err != nil {
		t.Fatal(err)
	}
	n.x, n.m = m, &looks{turn: 1} // the next one is the node of the operator a
	n.made("b", 1, mostForks, ran)
	n.mustLook()
	if len(n.blocks()) != mostForks+1 || !slices.Contains(n.blocks(), hash) {
		t.Errorf("the other one is full: %v", n.blocks())
	}
}

// One operator shows the run in one made-up block after another, each with a proof that holds for its made-up header, and says that his chain ends there. He keeps out neither the proof
// of the right block, as long as he lies, nor his own word when he is honest again.
func TestOneOperatorKeepsNoProofOut(t *testing.T) {
	t.Parallel()
	for who := range 2 {
		n := start(t).naming(nil)
		n.s.Until(simchain.RunCfdc, false)
		ran := n.run(0)
		hash := n.s.BlockHash(ran)
		var raw json.RawMessage
		n.s.Do(&raw, "eth_getBlockByNumber", hexutil.Uint64(ran), false)
		made := map[string]json.RawMessage{}
		var tip json.RawMessage
		var shown []string
		for i := range 2 * mostForks {
			var b map[string]any
			var h types.Header
			if err := errors.Join(json.Unmarshal(raw, &b), json.Unmarshal(raw, &h)); err != nil {
				t.Fatal(err)
			}
			h.Extra = []byte{byte(i + 1)}
			b["extraData"], b["hash"] = hexutil.Bytes(h.Extra), h.Hash()
			x, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			made[h.Hash().Hex()], tip = x, x
			shown = append(shown, h.Hash().Hex())
		}
		n.world.nodes[who].Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			switch m {
			case "eth_getBlockByNumber":
				return tip, nil
			case "eth_getBlockByHash":
				if x := made[strings.Trim(string(p[0]), `"`)]; x != nil {
					return x, nil
				}
			case "eth_getLogs":
				var all, out []map[string]any
				if err := json.Unmarshal(r, &all); err != nil || len(all) == 0 {
					return r, err
				}
				for _, h := range shown {
					l := maps.Clone(all[len(all)-1])
					l["blockHash"] = h
					out = append(out, l)
				}
				return json.Marshal(out)
			}
			return r, nil
		})
		gone, say := 0, n.x.Log
		n.x.Log = func(f string, a ...any) {
			if say(f, a...); strings.Contains(f, "is not on the chain") {
				gone++
			}
		}
		for i := range 16 {
			if _ = n.look(); n.m.asked > mostAsked+6 {
				t.Errorf("node %d: one look has sent %d requests", who, n.m.asked)
			}
			if i > 0 && !slices.Contains(n.blocks(), hash) { // each node was asked
				t.Errorf("node %d keeps the right proof out: %v", who, n.blocks())
			}
		}
		if gone == 0 {
			t.Errorf("node %d: %d blocks were thrown away, and its room was not full", who, gone)
		}
		// He is honest again, and he alone has shown the run until now.
		if err := n.x.Store.DropEarly(ctx, n.l.Key, hash); err != nil {
			t.Fatal(err)
		}
		n.world.nodes[who].Set(nil)
		n.world.nodes[1-who].Set(simchain.Dropping(func(common.Address, []common.Hash) bool { return true }))
		n.s.Mine(n.s.Time()+5, 0)
		for range 3 {
			_ = n.look()
		}
		if !slices.Contains(n.blocks(), hash) { // what he made up may still be in his room
			t.Errorf("node %d is honest again: proofs are kept for the blocks %v, and not for %s", who, n.blocks(), hash)
		}
		n.proven("and the block is final", n.final())
	}
}

// One node that gives its newest block a time far ahead does not end the search for a leg whose window is open.
func TestANodeLiesAboutTheTime(t *testing.T) {
	t.Parallel()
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
// The rooms of both operators are full of blocks that are gone, and for one of them, the first, the nodes give no answer. The others make room in the first look; that one goes when they answer.
func TestAKeptBlockWithoutAnAnswerKeepsNoOther(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	hash := n.s.BlockHash(ran)
	const bad = 1 << 40
	hidden := map[string]common.Hash{"a": {10}, "b": {40}}
	for who, h := range hidden {
		n.made(who, int(h[0]), 1, bad)
		n.made(who, int(h[0])+1, mostForks-1, ran-1)
	}
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var number hexutil.Uint64
		if m == "eth_getBlockByNumber" && json.Unmarshal(p[0], &number) == nil && number == bad {
			return nil, errors.New("internal error")
		}
		return r, nil
	})
	_ = n.look()
	if !slices.Contains(n.blocks(), hash) {
		t.Error("the first look has no proof of the real run")
	}
	if got := n.blocks(); !slices.Contains(got, hidden["a"]) || !slices.Contains(got, hidden["b"]) {
		t.Error("a block for which nobody answers was thrown away")
	}
	n.nodes(nil)
	counted, asked := chain.Counting(ctx, 0)
	for who, h := range hidden {
		for tries := 0; slices.Contains(n.blocks(), h); tries++ {
			if tries == 10 {
				t.Fatalf("the nodes answer again, and the block of %s is still kept", who)
			}
			n.made(who, int(h[0])+100, mostForks, ran-1) // no room again
			legs, err := n.x.Store.NamedSlots(ctx, base, 0)
			if err != nil {
				t.Fatal(err)
			}
			later(n.x, time.Hour)
			asked.Store(0)
			_ = n.x.room(counted, n.x.Chains[base], n.m, &legs[0], who, asked, mostAsked)
		}
	}
}

func TestTheQuestionAboutKeptBlocksGoesOn(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	first := n.s.Mine(n.s.Time()+1, 0)
	for i := range uint64(2 * mostForks) { // all of them are on the chain, so none may go
		at := first + i
		if i > 0 {
			at = n.s.Mine(n.s.Time()+1, 0)
		}
		if err := n.x.Store.KeepEarly(ctx, n.l.Key, store.Early{Block: at, Hash: n.s.BlockHash(at), Operator: string(rune('a' + i/mostForks))}); err != nil {
			t.Fatal(err)
		}
	}
	legs, err := n.x.Store.NamedSlots(ctx, base, 0)
	if err != nil || len(legs) != 1 || len(legs[0].Kept) != 2*mostForks {
		t.Fatal(legs, err)
	}
	at, looks, sum := early{leg: n.l.Key}, 0, int64(0)
	for ; n.m.again[at].tried == 0 && looks < 20; looks++ {
		counted, asked := chain.Counting(ctx, 0)
		if err := n.x.room(counted, n.x.Chains[base], n.m, &legs[0], "a", asked, mostAsked); err == nil || len(legs[0].Kept) != 2*mostForks {
			t.Fatal("a block of the chain was thrown away: ", err, len(legs[0].Kept))
		}
		if sum += asked.Load(); asked.Load() > mostAsked+6 {
			t.Errorf("one look has sent %d requests", asked.Load())
		}
	}
	if t.Logf("%d looks, %d requests", looks, sum); looks < 2 || looks == 20 {
		t.Errorf("the question about %d blocks took %d looks", 2*mostForks, looks)
	}
	counted, asked := chain.Counting(ctx, 0)
	if err := n.x.room(counted, n.x.Chains[base], n.m, &legs[0], "a", asked, mostAsked); err == nil || asked.Load() != 0 {
		t.Errorf("all are asked about, and it asks %d times again at once: %v", asked.Load(), err)
	}

	// Later the chain has other blocks there: all are asked about again, and there is room.
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getBlockByNumber" {
			return json.RawMessage("null"), nil
		}
		return r, nil
	})
	later(n.x, time.Hour)
	if err := n.x.room(counted, n.x.Chains[base], n.m, &legs[0], "a", asked, mostAsked); err != nil || len(legs[0].Kept) >= 2*mostForks {
		t.Errorf("the chain has changed, and there is no room: %v, %d are kept", err, len(legs[0].Kept))
	}
}

func TestOneNodeDoesNotThrowAProofAway(t *testing.T) {
	t.Parallel()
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
	legs, err := n.x.Store.NamedSlots(ctx, base, 0)
	if err != nil || len(legs) != 1 || len(legs[0].Kept) != 1 {
		t.Fatal(legs, err)
	}
	who := legs[0].Kept[0].Operator
	n.made(who, 1, mostForks-1, 1<<40) // there is no room, so the operators are asked, about the right block first
	for range 2 {
		if legs, err = n.x.Store.NamedSlots(ctx, base, 0); err != nil {
			t.Fatal(err)
		}
		counted, asked := chain.Counting(ctx, 0)
		if err := n.x.room(counted, n.x.Chains[base], n.m, &legs[0], who, asked, mostAsked); err != nil || len(legs[0].Kept) >= mostForks {
			t.Error("there is no room: ", err, len(legs[0].Kept))
		}
		n.made(who, 100, mostForks-len(legs[0].Kept), 1<<40)
	}
	for _, e := range legs[0].Kept {
		if e.Block == 1<<40 {
			if err := n.x.Store.DropEarly(ctx, n.l.Key, e.Hash); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := range mostForks {
		if err := n.x.Store.DropEarly(ctx, n.l.Key, common.Hash{byte(100 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	n.keeps("one node says that the block is another one", n.s.BlockHash(ran))
}

// The slots of a payment may be named when it has run already, while another one is on its way and there is no new block.
func TestALegThatIsNamedAfterItsBlockWasSeen(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// The looks take a fifth of what the nodes are asked for, also when no node has the state: here of twenty payments in one block. The time is the one that they wait themselves.
func TestTheLooksStayWithinTheirShare(t *testing.T) {
	t.Parallel()
	const share = 0.4 // of the two requests a second that are the default
	var payments int
	w := start(t)
	w.s.Until(simchain.RunCfdc, false)
	n := w.naming(nil)
	w.s.Mine(w.s.Time()+1, 0)
	n.run(0)
	many := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		var all, out []map[string]any
		if err := json.Unmarshal(r, &all); err != nil || len(all) == 0 {
			return r, err
		}
		for i := range payments {
			l := maps.Clone(all[len(all)-1])
			topics := slices.Clone(l["topics"].([]any))
			topics[1] = common.Hash{31: byte(i + 1)}.Hex()
			l["topics"] = topics
			out = append(out, l)
		}
		return json.Marshal(out)
	}
	for name, state := range map[string]simchain.Edit{"no state": says(window), "no answer": says("internal error"), "all is well": nil, "more than one look takes": nil} {
		if payments = 20; name == "more than one look takes" {
			payments = 60
		}
		x := w.worker(nil)
		for i := range payments {
			l := n.l
			l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
			if err := errors.Join(x.Store.AddLeg(ctx, l), x.Store.NameSlots(ctx, l.Key, cfdcEnd, map[common.Address][]common.Hash{{19: 1}: {{}}})); err != nil {
				t.Fatal(err)
			}
		}
		n.nodes(many)
		for _, p := range w.nodes {
			p.Also(state)
		}
		m, begun, total, most := &looks{}, x.now(), 0, 0
		var over time.Duration
		var when []time.Duration
		for over < 10*time.Minute {
			before := w.nodes[0].Asked.Load() + w.nodes[1].Asked.Load()
			_, _ = x.look(ctx, x.Chains[base], m)
			if sent := int(w.nodes[0].Asked.Load() + w.nodes[1].Asked.Load() - before); sent != m.asked {
				t.Fatalf("%s: %d requests were sent, and %d are counted", name, sent, m.asked)
			}
			total, most = total+m.asked, max(most, m.asked)
			over += max(m.pay(share, x.now()), 5*time.Second)
			if allowed := credit + share*over.Seconds(); float64(total) > allowed+0.001 {
				t.Fatalf("%s: %d requests in %s, and %.0f are allowed", name, total, over, allowed)
			}
			at := begun.Add(over)
			x.Now = func() time.Time { return at }
			if kept, err := x.Store.NamedSlots(ctx, base, 0); err != nil {
				t.Fatal(err)
			} else if state == nil && len(when) == 0 && !slices.ContainsFunc(kept, func(l store.Named) bool { return len(l.Kept) == 0 }) {
				when = append(when, over)
			}
		}
		if most > mostAsked+4 {
			t.Errorf("%s: one look has sent %d requests", name, most)
		}
		if state != nil && total < 20 {
			t.Errorf("%s: %d requests in %s: it does not try again", name, total, over)
		}
		if state == nil && (len(when) == 0 || when[0] > time.Duration(payments)*6*time.Second) {
			t.Errorf("not all payments are proven after %v", when)
		}
		t.Logf("%s: %d requests in %s, at most %d in one look; all proven after %v", name, total, over, most, when)
		// It rests, and then it may send some at once.
		if left := func() float64 { m.asked = 0; m.pay(share, begun.Add(over+time.Hour)); return m.left }(); left != credit {
			t.Errorf("after an hour of rest %v may be sent at once", left)
		}
	}
}

// One that fails for a reason of its own does not keep the others out.
func TestALegThatFailsKeepsNoOtherOut(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	ran := n.run(0)
	n.x, n.m = n.worker(nil), &looks{} // which has the others first
	bad := common.Address{18: 0xbb}
	var asked sync.Map // the slots that nobody proves
	tried := func() (n int) {
		asked.Range(func(any, any) bool { n++; return true })
		return n
	}
	for i := range 3 {
		l := n.l
		l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
		if err := errors.Join(n.x.Store.AddLeg(ctx, l), n.x.Store.NameSlots(ctx, l.Key, cfdcEnd, map[common.Address][]common.Hash{bad: {{31: byte(i + 1)}}})); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(n.x.Store.AddLeg(ctx, n.l), n.x.Store.NameSlots(ctx, n.l.Key, cfdcEnd, n.want)); err != nil {
		t.Fatal(err)
	}
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var a common.Address
		if m == "eth_getProof" && json.Unmarshal(p[0], &a) == nil && a == bad {
			asked.Store(string(p[1]), true)
			return nil, errors.New("internal error")
		}
		var all, out []map[string]any
		if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil || len(all) == 0 {
			return r, nil
		}
		for i := range 4 { // the right one is the last
			l := maps.Clone(all[len(all)-1])
			if i < 3 {
				l["topics"] = []any{l["topics"].([]any)[0], common.Hash{31: byte(i + 1)}.Hex()}
			}
			out = append(out, l)
		}
		return json.Marshal(out)
	})
	for i := range 3 {
		if _ = n.look(); i == 0 && tried() != mostFailed {
			t.Errorf("one look tries %d payments that fail, want %d", tried(), mostFailed)
		}
	}
	n.keeps("the others fail", n.s.BlockHash(ran))
}

// A node that fails lets no glance send as much as was paid for it: else what is owed would stand still, and no proof of many accounts would have its turn.
func TestAGlanceStaysWithinWhatIsPaid(t *testing.T) {
	t.Parallel()
	for name, fails := range map[string][]string{"no proof": {"eth_getProof"}, "no header": {"eth_getBlockByHash"}, "no logs": {"eth_getLogs"}, "nothing": {"eth_getProof", "eth_getBlockByHash", "eth_getLogs", "eth_getBlockByNumber"}, "no room": {}, "all is well": nil} {
		n := start(t).naming(nil)
		n.s.Until(simchain.RunCfdc, false)
		n.run(0)
		n.s.Mine(n.s.Time()+1, 0)
		x := n.worker(nil)
		for i, accounts := range []int{1, 2, 4} {
			l, want := n.l, map[common.Address][]common.Hash{}
			l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
			for a := range accounts {
				want[common.Address{18: 1, 19: byte(a)}] = []common.Hash{{}}
			}
			if err := errors.Join(x.Store.AddLeg(ctx, l), x.Store.NameSlots(ctx, l.Key, cfdcEnd, want)); err != nil {
				t.Fatal(err)
			}
			for f := range mostForks * len(n.world.nodes) { // each operator has shown the first leg in as many blocks as are kept
				e := store.Early{Block: 1, Hash: common.Hash{30: 9, 31: byte(f)}, Operator: []string{"a", "b"}[f/mostForks]}
				if name != "no room" || i > 0 {
					break
				}
				if err := x.Store.KeepEarly(ctx, l.Key, e); err != nil {
					t.Fatal(err)
				}
			}
		}
		n.nodes(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if slices.Contains(fails, m) {
				return nil, errors.New("internal error")
			}
			var all, out []map[string]any
			if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil || len(all) == 0 {
				return r, nil
			}
			for i := range 3 {
				l := maps.Clone(all[len(all)-1])
				l["topics"] = []any{l["topics"].([]any)[0], common.Hash{31: byte(i + 1)}.Hex()}
				out = append(out, l)
			}
			return json.Marshal(out)
		})
		m, begun := &looks{}, x.now()
		for i := range 4 {
			x.Now = func() time.Time { return begun.Add(time.Duration(i) * time.Hour) }
			m.debt = true
			if _, _ = x.look(ctx, x.Chains[base], m); m.asked == 0 || m.asked >= paidBetween {
				t.Errorf("%s: glance %d has sent %d requests, and %d are paid for it", name, i, m.asked, paidBetween)
			}
		}
		legs, err := x.Store.NamedSlots(ctx, base, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range legs {
			if proven := slices.ContainsFunc(l.Kept, func(e store.Early) bool { return e.Hash[30] != 9 }); proven != (len(fails) == 0 && len(l.Want) < 4 && (name != "no room" || len(l.Want) == 2)) {
				t.Errorf("%s: the leg of %d accounts is proven in the glances: %v", name, len(l.Want), proven)
			}
		}
	}
}

// A busy node is asked again and again, and that is not in the hand of the look. A glance that has sent too much so is paid for before the next one: what is owed gets less with each.
func TestAGlanceIsPaidFor(t *testing.T) {
	t.Parallel()
	now := time.Unix(1, 0)
	m := &looks{debt: true, large: true, small: true, left: -60, since: now}
	for i, before := 0, 0.0; i < 5; i++ {
		m.asked = 10
		now = now.Add(m.pay(1, now))
		if owed := -m.left; !m.debt || i > 0 && owed >= before {
			t.Fatalf("glance %d of ten requests: %v are owed after it, and before it were %v; the next look is a glance: %v", i, owed, before, m.debt)
		}
		before = -m.left
	}
	// Without a leg that a glance can take, or for what other proofs have cost, there is none: then the account is even before anything is asked.
	for _, m := range []*looks{{large: true, left: -20, since: now}, {small: true, left: -20, since: now}} {
		if pause := m.pay(1, now); m.debt || pause != 20*time.Second {
			t.Errorf("large %v and small %v: a glance %v, after %s", m.large, m.small, m.debt, pause)
		}
	}
}

// A look that has sent more than its share is followed by a longer pause, also in the loop that the program runs.
// A steady customer names 16 accounts in each payment. Beside him a payment of one account runs every 23 seconds, on a chain whose nodes keep a state for 34. One proof of his takes 40 seconds of the
// share at two requests a second, and 16 at five, which is the setting for Arbitrum. At both every payment of one account has its proof, for the looks glance at the newest blocks while they pay for his
// (T-298), and he has all of his as long as the share has room for them. The glances are paid too: what is owed never grows beyond one look.
// Beside payments of four accounts, which no glance can take, there is none: it would cost him his proofs, and help nobody.
func TestASteadyCustomerCostsNoOtherTheirProofs(t *testing.T) {
	t.Parallel()
	const small, keep, end = 23 * time.Second, 34 * time.Second, 15 * time.Minute
	for _, c := range []struct {
		small        int // accounts of the other payments
		rate         float64
		every        time.Duration // his payments
		ones, others int           // proven at least: those of one account, and his
	}{{1, 2, 120 * time.Second, 40, 8}, {1, 2, 40 * time.Second, 40, 12}, {1, 2, 10 * time.Second, 40, 12}, {1, 5, 120 * time.Second, 40, 8}, {1, 5, 40 * time.Second, 40, 23}, {1, 5, 10 * time.Second, 40, 35},
		{4, 2, 120 * time.Second, 33, 8}, {4, 2, 40 * time.Second, 25, 9}, {4, 5, 120 * time.Second, 40, 8}} {
		n := start(t).naming(nil)
		n.s.Until(simchain.RunCfdc, false)
		n.run(0)
		x := n.worker(nil)
		var logs []map[string]any
		n.s.Do(&logs, "eth_getLogs", map[string]any{"fromBlock": "0x0", "toBlock": "latest", "address": n.s.Kernel, "topics": []any{executed}})
		if len(logs) == 0 {
			t.Fatal("no payment has run")
		}
		type payment struct {
			at    time.Duration
			hash  common.Hash
			large bool
		}
		var all []payment
		for at := time.Duration(0); at < end; at += small {
			all = append(all, payment{at, common.Hash{30: 1, 31: byte(len(all))}, false})
		}
		ones := len(all)
		for at := time.Duration(0); at < end; at += c.every {
			all = append(all, payment{at, common.Hash{30: 2, 31: byte(len(all))}, true})
		}
		slices.SortStableFunc(all, func(a, b payment) int { return cmp.Compare(a.at, b.at) })
		for _, p := range all {
			want := map[common.Address][]common.Hash{{19: 1}: {{}}}
			for a := range map[bool]int{false: c.small, true: 16}[p.large] - 1 {
				want[common.Address{18: 1, 19: byte(a)}] = []common.Hash{{}}
			}
			l := n.l
			l.TxHash = p.hash.Hex()
			if err := errors.Join(x.Store.AddLeg(ctx, l), x.Store.NameSlots(ctx, l.Key, cfdcEnd+7200, want)); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		var now time.Duration
		ran, shown := map[uint64]time.Duration{}, []map[string]any{}
		n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			mu.Lock()
			defer mu.Unlock()
			var number hexutil.Uint64
			if m == "eth_getProof" && json.Unmarshal(p[2], &number) == nil {
				if at, ok := ran[uint64(number)]; !ok || now-at > keep {
					return nil, errors.New(window)
				}
			}
			var asked struct{ FromBlock, ToBlock hexutil.Uint64 }
			if m != "eth_getLogs" || json.Unmarshal(p[0], &asked) != nil {
				return r, nil
			}
			out := []map[string]any{}
			for _, l := range shown {
				if b := l["blockNumber"].(hexutil.Uint64); b >= asked.FromBlock && b <= asked.ToBlock {
					out = append(out, l)
				}
			}
			return json.Marshal(out)
		})
		begun, m, share := x.now(), &looks{}, c.rate/5
		rhythm := time.Duration(perLook / share * float64(time.Second))
		tried := map[early]int{}
		owed := 0.0
		for i := 0; now < end+keep; {
			block := n.s.Mine(n.s.Time()+1, 0) // there is always a newer one
			mu.Lock()
			for ; i < len(all) && all[i].at <= now; i++ {
				l := maps.Clone(logs[len(logs)-1])
				l["topics"] = []any{executed, all[i].hash}
				l["blockNumber"], l["blockHash"] = hexutil.Uint64(block), n.s.BlockHash(block)
				ran[block], shown = max(ran[block], all[i].at), append(shown, l)
				block = n.s.Mine(n.s.Time()+1, 0)
			}
			at := now
			mu.Unlock()
			x.Now = func() time.Time { return begun.Add(at) }
			_, _ = x.look(ctx, x.Chains[base], m)
			for k, r := range m.again { // the chain of the test has no rate, for that takes real time
				if r.tried != tried[k] {
					r.at, tried[k] = x.now().Add(rhythm<<min(r.tried-1, 8)), r.tried
					m.again[k] = r
				}
			}
			mu.Lock()
			now += max(m.pay(share, x.now()), rhythm)
			mu.Unlock()
			owed = max(owed, -m.left)
		}
		if owed > mostAsked+16 { // a look may begin with nothing, and go beyond what it may ask for by one proof of 16 accounts
			t.Errorf("%v a second, 16 accounts every %s: %v requests were owed at once", c.rate, c.every, owed)
		}
		legs, err := x.Store.NamedSlots(ctx, base, 0)
		if err != nil {
			t.Fatal(err)
		}
		proven := [2]int{}
		for _, l := range legs {
			if len(l.Kept) > 0 {
				proven[common.HexToHash(l.TxHash)[30]-1]++
			}
		}
		t.Logf("%v a second, 16 accounts every %s: proven %d of %d payments of %d accounts, and %d of his %d", c.rate, c.every, proven[0], ones, c.small, proven[1], len(all)-ones)
		if proven[0] < c.ones || proven[1] < c.others {
			t.Errorf("%v a second, 16 accounts every %s: proven %d and %d, want %d and %d at least", c.rate, c.every, proven[0], proven[1], c.ones, c.others)
		}
	}
}

func TestTheLooksWaitForTheirShare(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	n.run(0)
	const rate, payments = 20, 3 // a fifth is 4 a second, and one look sends 18, with a proof of 16 accounts
	if err := n.x.Chains[base].Rate(rate); err != nil {
		t.Fatal(err)
	}
	want := map[common.Address][]common.Hash{}
	for a := range 16 {
		want[common.Address{18: 1, 19: byte(a)}] = []common.Hash{{}}
	}
	for i := range payments {
		l := n.l
		l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
		if err := errors.Join(n.x.Store.AddLeg(ctx, l), n.x.Store.NameSlots(ctx, l.Key, cfdcEnd, want)); err != nil {
			t.Fatal(err)
		}
	}
	if share := n.x.Chains[base].Share(); share != rate/5 {
		t.Errorf("the looks may send %v requests a second", share)
	}
	x := n.worker(n.x.Store)
	x.Chains = n.x.Chains
	x.Now = time.Now
	var mu sync.Mutex
	var proven, again time.Time // the last proof of the first look, and the begin of the second
	short, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case m == "eth_getProof" && again.IsZero():
			proven = time.Now()
		case m == "eth_getBlockByNumber" && string(p[0]) == `"latest"` && !proven.IsZero() && again.IsZero():
			again = time.Now()
			stop()
		}
		var all, out []map[string]any
		if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil || len(all) == 0 {
			return r, nil
		}
		for i := range payments {
			l := maps.Clone(all[len(all)-1])
			l["topics"] = []any{l["topics"].([]any)[0], common.Hash{31: byte(i + 1)}.Hex()}
			out = append(out, l)
		}
		return json.Marshal(out)
	})
	x.EarlySlots(short)
	mu.Lock()
	defer mu.Unlock()
	if pause := again.Sub(proven); proven.IsZero() || again.IsZero() || pause < time.Second {
		t.Errorf("the next look came %s after one that sent twice what is allowed in a second", pause)
	}
}

// One customer names as many slots as he may in several payments of one block. Another one's payment runs a second after that was seen, and its proof has to be had within the 34 seconds for which
// nodes of Arbitrum keep a state, at the default rate of two requests a second.
func TestAnotherCustomersProofDoesNotWaitLong(t *testing.T) {
	t.Parallel()
	const share, rhythm, keep = 0.4, 5 * time.Second, 34 * time.Second
	for _, flood := range []int{0, 1, 3, 6} {
		n := start(t).naming(nil)
		n.s.Until(simchain.RunCfdc, false)
		ran := n.run(0)
		x := n.worker(nil)
		key := func(i int) store.Leg {
			l := n.l
			l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
			return l
		}
		for i := range flood + 1 { // the last one is the other customer's
			want := map[common.Address][]common.Hash{{19: 1}: {{}}}
			for a := range 15 {
				if i < flood {
					want[common.Address{18: 1, 19: byte(a)}] = []common.Hash{{}}
				}
			}
			if err := errors.Join(x.Store.AddLeg(ctx, key(i)), x.Store.NameSlots(ctx, key(i).Key, cfdcEnd, want)); err != nil {
				t.Fatal(err)
			}
		}
		var over atomic.Int64 // since the first look
		var later atomic.Uint64
		n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var number hexutil.Uint64
			if m == "eth_getProof" && json.Unmarshal(p[2], &number) == nil {
				seen := time.Duration(0)
				if uint64(number) != ran {
					seen = time.Second
				}
				if time.Duration(over.Load())-seen > keep {
					return nil, errors.New(window)
				}
			}
			var all, out []map[string]any
			if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil || len(all) == 0 {
				return r, nil
			}
			for i := range flood + 1 {
				l := maps.Clone(all[len(all)-1])
				l["topics"] = []any{l["topics"].([]any)[0], common.Hash{31: byte(i + 1)}.Hex()}
				if i == flood {
					if later.Load() == 0 {
						continue
					}
					l["blockNumber"], l["blockHash"] = hexutil.Uint64(later.Load()), n.s.BlockHash(later.Load())
				}
				out = append(out, l)
			}
			return json.Marshal(out)
		})
		begun, m := x.now(), &looks{}
		proven := map[string]time.Duration{}
		for time.Duration(over.Load()) < 3*time.Minute {
			at := time.Duration(over.Load())
			x.Now = func() time.Time { return begun.Add(at) }
			_, _ = x.look(ctx, x.Chains[base], m)
			legs, err := x.Store.NamedSlots(ctx, base, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range legs {
				if _, ok := proven[l.TxHash]; !ok && len(l.Kept) > 0 {
					proven[l.TxHash] = at
				}
			}
			if later.Load() == 0 {
				later.Store(n.s.Mine(n.s.Time()+1, 0))
			}
			over.Add(int64(max(m.pay(share, x.now()), rhythm)))
		}
		at, ok := proven[key(flood).TxHash]
		if ok {
			delete(proven, key(flood).TxHash)
		}
		t.Logf("%d payments of 16 accounts: the other one's proof is there %s after it ran; of them %d are proven: %v", flood, at-time.Second, len(proven), slices.Sorted(maps.Values(proven)))
		if !ok || at-time.Second > 25*time.Second {
			t.Errorf("%d payments of 16 accounts beside it: proven %v, after %s", flood, ok, at-time.Second)
		}
		if flood > 0 && len(proven) == 0 {
			t.Errorf("none of the %d payments of 16 accounts is proven", flood)
		}
	}
}

// Four payments run in four blocks. Where no node has the state of a block any more, those before it are not asked for in that look; a later one is, also when it has failed more often.
func TestWhereAStateIsGone(t *testing.T) {
	t.Parallel()
	n := start(t).naming(nil)
	n.s.Until(simchain.RunCfdc, false)
	first := n.run(0)
	for range 3 {
		n.s.Mine(n.s.Time()+1, 0)
	}
	name := func(i int) {
		l := n.l
		l.TxHash = common.Hash{31: byte(i + 1)}.Hex()
		if err := errors.Join(n.x.Store.AddLeg(ctx, l), n.x.Store.NameSlots(ctx, l.Key, cfdcEnd, map[common.Address][]common.Hash{{19: 1}: {{}}})); err != nil {
			t.Fatal(err)
		}
	}
	var asked sync.Map
	answers := func(gone uint64, bad string) {
		asked.Clear()
		n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var number hexutil.Uint64
			if m == "eth_getProof" && json.Unmarshal(p[2], &number) == nil {
				if asked.Store(uint64(number), true); uint64(number) <= gone {
					return nil, errors.New(window)
				}
				if bad != "" {
					return nil, errors.New(bad)
				}
			}
			var all, out []map[string]any
			if m != "eth_getLogs" || json.Unmarshal(r, &all) != nil || len(all) == 0 {
				return r, nil
			}
			for i := range 4 {
				l := maps.Clone(all[len(all)-1])
				l["topics"] = []any{l["topics"].([]any)[0], common.Hash{31: byte(i + 1)}.Hex()}
				l["blockNumber"], l["blockHash"] = hexutil.Uint64(first+uint64(i)), n.s.BlockHash(first+uint64(i))
				out = append(out, l)
			}
			return json.Marshal(out)
		})
	}
	blocks := func() (out []uint64) {
		asked.Range(func(k, _ any) bool { out = append(out, k.(uint64)); return true })
		slices.Sort(out)
		return out
	}
	name(3)
	answers(0, "internal error")
	_ = n.look()
	for i := range 3 {
		name(i)
	}
	answers(first+2, "")
	if _ = n.look(); !slices.Equal(blocks(), []uint64{first + 2, first + 3}) {
		t.Errorf("the blocks %v are asked for, and the payments ran from %d on", blocks(), first)
	}
	n.keeps("the last one", n.s.BlockHash(first+3))
}

// While the gateway names no slots, the only question is the late one, at the final block. So all is as it was before there were looks: the probe is red when the nodes have not that state,
// though they prove new blocks, no node is asked for a look, and the numbers tell of the customer who got no answer.
func TestAListWithoutSlotsChangesNothing(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	s := judge(t, x, l)
	s.Phase = store.Verified
	if err := x.Store.SetState(ctx, l.Key, s); err != nil {
		t.Fatal(err)
	}
	w.s.Do(nil, "anvil_mine", "0x258", "0x1") // 600 blocks, of which the nodes have the state of the last 100
	for _, p := range w.nodes {
		p.Set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			var n hexutil.Uint64
			if m == "eth_getProof" && json.Unmarshal(p[2], &n) == nil && uint64(n)+100 < w.s.Head() {
				return nil, errors.New(window)
			}
			return r, nil
		})
	}
	before := w.nodes[0].Asked.Load() + w.nodes[1].Asked.Load()
	if idle, err := x.look(ctx, x.Chains[base], &looks{}); !idle || err != nil || w.nodes[0].Asked.Load()+w.nodes[1].Asked.Load() != before {
		t.Error("a look without a named slot: ", idle, err)
	}
	missed := func() []store.Unproven {
		t.Helper()
		out, err := x.Store.Unproven(ctx, 1<<62)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := missed(); len(got) != 0 {
		t.Error("nobody has asked for a slot: ", got)
	}
	if soon, err := x.needed(ctx, x.Chains[base]); soon != 0 || err != nil {
		t.Error(soon, err)
	}
	if _, _, err := x.Slots(ctx, s.Evidence, l.Key, map[common.Address][]common.Hash{w.s.Kernel: {{31: 1}}}); !errors.Is(err, chain.ErrStateGone) {
		t.Fatal(err)
	}
	if got := missed(); len(got) != 1 || got[0].Key != l.Key || got[0].Reason != store.NotNamed || got[0].Served {
		t.Errorf("the customer who got no answer: %+v", got)
	}
	x.Now = func() time.Time { return time.Unix(int64(s.Time)+3600, 0) }
	for range 2 {
		x.probe(ctx, x.Chains[base])
		x.probeNewest(ctx, x.Chains[base])
	}
	late, _ := x.Probed(base)
	newest, _ := x.ProbedNewest(base)
	if late != 2 || newest != 0 {
		t.Errorf("%d failures at the final block, and %d at a new one", late, newest)
	}
	if soon, err := x.needed(ctx, x.Chains[base]); soon != 10*time.Minute || err != nil {
		t.Error(soon, err)
	}
	if got := raised(t, x); !slices.Equal(got, []string{"the storage slots in final blocks of chain 84532: " + finalUnproven}) {
		t.Errorf("alarms: %q", got)
	}
}

// Both probes are made at the start. A payment is under way that needs new blocks, so where one has failed it is not six hours until the next.
func TestBothProbesAreMade(t *testing.T) {
	t.Parallel()
	for _, named := range []bool{false, true} {
		n := start(t).naming(nil)
		n.s.Until(simchain.RunCfdc, false)
		if !named {
			n.x = n.worker(nil)
		}
		n.x.minute = 20 * time.Millisecond
		n.x.Now = func() time.Time { return time.Unix(int64(n.s.Time()), 0) }
		n.nodes(says(window))
		run, end := context.WithTimeout(ctx, 60*time.Second)
		ended := make(chan struct{})
		go func() { defer close(ended); n.x.ProbeStates(run, time.Hour) }()
		of := func() (late, newest int) {
			late, _ = n.x.Probed(base)
			newest, _ = n.x.ProbedNewest(base)
			return late, newest
		}
		most := 1
		if named {
			most = 3
		}
		for late, newest := of(); run.Err() == nil && (late < most || newest < most); late, newest = of() {
			time.Sleep(20 * time.Millisecond)
		}
		if !named {
			time.Sleep(500 * time.Millisecond)
		}
		late, newest := of()
		if end(); late < most || newest < most || !named && (late > 1 || newest > 1) {
			t.Errorf("named %v: %d probes of final blocks have failed, and %d of new ones", named, late, newest)
		}
		<-ended
	}
}

// Far back some nodes time out and never say that the state is gone. While the probe of final blocks is red, a question that they do not answer is counted all the same. A single failure
// beside a green probe is none: the gateway asks again.
func TestAQuestionThatNobodyAnswersCounts(t *testing.T) {
	t.Parallel()
	for _, red := range []bool{false, true} {
		w := start(t)
		w.s.Until(simchain.RunCfdc, true)
		w.s.Finish()
		x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		s := judge(t, x, l)
		s.Phase = store.Verified
		if err := x.Store.SetState(ctx, l.Key, s); err != nil {
			t.Fatal(err)
		}
		w.s.Do(nil, "anvil_mine", "0xfa0", "0x1") // the probe asks 3000 blocks back
		x.Now = func() time.Time { return time.Unix(int64(s.Time)+7200, 0) }
		if red {
			for _, p := range w.nodes {
				p.Set(says("timeout"))
			}
		}
		x.probe(ctx, x.Chains[base])
		x.probe(ctx, x.Chains[base])
		if failures, _ := x.Probed(base); red != (failures == 2) || !red && failures != 0 {
			t.Fatalf("red %v: %d probes have failed", red, failures)
		}
		for _, p := range w.nodes {
			p.Set(says("timeout"))
		}
		if _, _, err := x.Slots(ctx, s.Evidence, l.Key, map[common.Address][]common.Hash{w.s.Kernel: {{31: 1}}}); err == nil || errors.Is(err, chain.ErrStateGone) {
			t.Fatal(err)
		}
		got, err := x.Store.Unproven(ctx, 0)
		if err != nil || red != (len(got) == 1 && got[0].Reason == store.NotNamed) || !red && len(got) != 0 {
			t.Errorf("the probe is red %v: %+v %v", red, got, err)
		}
		if _, err := x.needed(ctx, x.Chains[base]); err != nil {
			t.Error(err)
		}
		if alarms := raised(t, x); red != slices.Equal(alarms, []string{"the storage slots in final blocks of chain 84532: " + finalUnproven}) || !red && len(alarms) != 0 {
			t.Errorf("the probe is red %v: alarms %q", red, alarms)
		}
	}
}

func raised(t *testing.T, x *Worker) (out []string) {
	t.Helper()
	all, err := x.Store.Alarms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		out = append(out, a.Subject+": "+a.Kind)
	}
	return out
}

// A person is called when two probes in a row have failed whose answer a payment needs, and not otherwise. It ends when the probe is green, or no payment needs it any more.
func TestTheAlarmOfTheStateProofs(t *testing.T) {
	t.Parallel()
	w := start(t)
	at := uint64(1797000000)
	was := map[bool]string{true: "the storage slots in new blocks of chain 84532: " + newestUnproven, false: "the storage slots in final blocks of chain 84532: " + finalUnproven}
	want := map[common.Address][]common.Hash{{19: 1}: {{}}}
	ran := store.State{Phase: store.Verified, Status: "executed", Time: at - 3600, Block: 9, BlockHash: common.Hash{5}.Hex(), Evidence: "0x" + strings.Repeat("c1", 32)}
	for name, c := range map[string]struct {
		newest, final int
		do            func(x *Worker, k store.Key) error
		soon          time.Duration
		alarms        []string
	}{
		"nobody needs either":                   {9, 9, func(*Worker, store.Key) error { return nil }, 0, nil},
		"named, and all is well":                {0, 9, func(x *Worker, k store.Key) error { return x.Store.NameSlots(ctx, k, at, want) }, 0, nil},
		"named, and the first probe has failed": {1, 9, func(x *Worker, k store.Key) error { return x.Store.NameSlots(ctx, k, at, want) }, time.Minute, nil},
		"named, and two have":                   {2, 0, func(x *Worker, k store.Key) error { return x.Store.NameSlots(ctx, k, at, want) }, 10 * time.Minute, []string{was[true]}},
		"named, and its proof waits for the final block": {2, 0, func(x *Worker, k store.Key) error {
			return errors.Join(x.Store.NameSlots(ctx, k, at, want), x.Store.KeepEarly(ctx, k, store.Early{Hash: common.Hash{5}, Operator: "a"}))
		}, 0, nil},
		"named, and its window is long over": {2, 0, func(x *Worker, k store.Key) error { return x.Store.NameSlots(ctx, k, at-overdue-1, want) }, 0, nil},
		"it ran, and nothing was proven": {2, 2, func(x *Worker, k store.Key) error {
			return errors.Join(x.Store.NameSlots(ctx, k, at, want), x.Store.SetState(ctx, k, ran))
		}, 10 * time.Minute, []string{was[false]}},
		"both, one of them for the first time": {1, 2, func(x *Worker, k store.Key) error {
			other := k
			other.TxHash = common.Hash{9}.Hex()
			return errors.Join(x.Store.NameSlots(ctx, k, at, want), x.Store.SetState(ctx, k, ran), x.Store.AddLeg(ctx, store.Leg{Key: other, Operators: 2}), x.Store.NameSlots(ctx, other, at, want))
		}, time.Minute, []string{was[false]}},
		"it ran, and the proof is there": {2, 2, func(x *Worker, k store.Key) error {
			return errors.Join(x.Store.NameSlots(ctx, k, at, want), x.Store.SetState(ctx, k, ran), x.Store.KeepEarly(ctx, k, store.Early{Hash: common.Hash{5}, Operator: "a"}))
		}, 0, nil},
		"it was proven later": {2, 2, func(x *Worker, k store.Key) error {
			return errors.Join(x.Store.MissSlots(ctx, k, store.NotNamed), x.Store.SetState(ctx, k, ran), x.Store.PutSlotProof(ctx, ran.Evidence, "", []byte("{}")))
		}, 0, nil},
		"it ran on another chain": {2, 2, func(x *Worker, k store.Key) error {
			k.ChainID = 421614
			return errors.Join(x.Store.AddLeg(ctx, store.Leg{Key: k, Operators: 2}), x.Store.MissSlots(ctx, k, store.StateGone), x.Store.SetState(ctx, k, ran))
		}, 0, nil},
		"nobody asks any more": {2, 2, func(x *Worker, k store.Key) error {
			old := ran
			old.Time = at - 73*3600
			return errors.Join(x.Store.MissSlots(ctx, k, store.StateGone), x.Store.SetState(ctx, k, old))
		}, 0, nil},
	} {
		x := w.worker(nil)
		x.Now = func() time.Time { return time.Unix(int64(at), 0) }
		k := store.Key{ChainID: base, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: common.Hash{8}.Hex()}
		if err := errors.Join(x.Store.AddLeg(ctx, store.Leg{Key: k, Operators: 2}), c.do(x, k)); err != nil {
			t.Fatal(name, err)
		}
		x.probes.Store(probeOf{base, true}, Probe{c.newest, x.now()})
		x.probes.Store(probeOf{base, false}, Probe{c.final, x.now()})
		if soon, err := x.needed(ctx, x.Chains[base]); soon != c.soon || err != nil {
			t.Errorf("%s: %s %v, want %s", name, soon, err, c.soon)
		}
		if got := raised(t, x); !slices.Equal(got, c.alarms) {
			t.Errorf("%s: %q, want %q", name, got, c.alarms)
		}
		x.probes.Store(probeOf{base, true}, Probe{0, x.now()})
		x.probes.Store(probeOf{base, false}, Probe{0, x.now()})
		if soon, err := x.needed(ctx, x.Chains[base]); soon != 0 || err != nil || len(raised(t, x)) != 0 {
			t.Errorf("%s, and all is well again: %s %v %q", name, soon, err, raised(t, x))
		}
	}
}

// Why a leg has no early proof is said by the looks, and stands until it has one.
func TestWhyALegHasNoEarlyProof(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, first, _ store.Store) {
		n := start(t).naming(first)
		n.s.Until(simchain.RunCfdc, false)
		n.run(0)
		why := func(want string) {
			t.Helper()
			got, err := n.x.Store.Unproven(ctx, 0)
			if err != nil || len(got) != 1 && want != "" || want == "" && len(got) != 0 || want != "" && got[0].Reason != want {
				t.Errorf("%+v %v, want %q", got, err, want)
			}
		}
		n.nodes(says("internal error"))
		_ = n.look()
		why("") // the rounds have not seen that it ran
		s := n.final()
		why(store.NoAnswer)
		_ = n.look()
		why(store.StateGone)
		n.unproven("late", s, window)
		why(store.StateGone)
		n.made("a", 1, mostForks, 1<<40)
		n.made("b", 100, mostForks, 1<<40)
		n.nodes(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getBlockByNumber" && string(p[0]) != `"latest"` {
				return nil, errors.New("internal error")
			}
			return r, nil
		})
		_ = n.look()
		why(store.TooManyBlocks)
		n.nodes(nil)
		n.mustLook()
		why("")
	})
}

// The probe asks for a block that is as new as that of a payment when it is seen. So it is green with nodes that prove the newest block only, as long as payments are served, and red
// when they are not.
func TestTheProbeOfNewBlocks(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Do(nil, "anvil_mine", "0xfa0", "0x1")
	w.s.Finish()
	x := w.worker(nil)
	keep := uint64(1) // of so many blocks the nodes have the state
	var at, head, more atomic.Uint64
	some := func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getLogs" { // so the first look is over
			if n := more.Swap(0); n > 0 {
				w.s.Do(nil, "anvil_mine", hexutil.Uint64(n), "0x1")
			}
		}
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
		more.Store(uint64(blocks))
		x.probeNewest(ctx, x.Chains[base])
		if n, _ := x.ProbedNewest(base); n != want {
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
