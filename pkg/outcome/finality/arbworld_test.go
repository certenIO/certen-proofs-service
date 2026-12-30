package finality

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal/synthworld"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
)

// A whole leg of Arbitrum over Ethereum, as in lift/pkg/finality/arbfinal/build/prover_test.go, whose world is of its package alone. The headers of Ethereum come from
// elsewhere: fakeL1 is what else a node says.

type collector struct{ nodes [][]byte }

func (c *collector) Put(_ []byte, v []byte) error {
	c.nodes = append(c.nodes, append([]byte(nil), v...))
	return nil
}
func (c *collector) Delete([]byte) error { return nil }

func trimmed(w common.Hash) []byte {
	i := 0
	for i < 32 && w[i] == 0 {
		i++
	}
	b, _ := rlp.EncodeToBytes(w[i:])
	return b
}

func hdr(parent common.Hash, state, txRoot, rcRoot common.Hash, number, ts uint64, mix []byte) []byte {
	items := []any{parent.Bytes(), bytes.Repeat([]byte{0x1d}, 32), make([]byte, 20), state.Bytes(), txRoot.Bytes(), rcRoot.Bytes(),
		make([]byte, 256), uint64(0), number, uint64(30_000_000), uint64(1), ts, []byte("x"), mix, make([]byte, 8)}
	raw, err := rlp.EncodeToBytes(items)
	if err != nil {
		panic(err)
	}
	return raw
}

type stateT struct {
	root    common.Hash
	acct    *trie.Trie
	storage map[common.Address]*trie.Trie
}

func buildState(assertion, parent [32]byte, cfg arbfinal.ParentConfig, status uint64) *stateT {
	word := func(a common.Address) common.Hash { var h common.Hash; copy(h[12:], a[:]); return h }
	node := common.BigToHash(new(big.Int).Lsh(new(big.Int).SetUint64(status), 200))
	roll := trie.NewEmpty(nil)
	for s, v := range map[common.Hash]common.Hash{
		synthworld.AdminSlot: word(synthworld.AdminLogic), synthworld.UserSlot: word(synthworld.UserLogic),
		arbfinal.NodeSlot(assertion, 117): node, arbfinal.ConfigSlot(parent, 117, 1): common.Hash(arbfinal.ConfigHash(cfg)),
		common.BigToHash(big.NewInt(123)): {},
	} {
		if v == (common.Hash{}) {
			continue
		}
		if err := roll.Update(crypto.Keccak256(s[:]), trimmed(v)); err != nil {
			panic(err)
		}
	}
	st := &stateT{acct: trie.NewEmpty(nil), storage: map[common.Address]*trie.Trie{synthworld.Rollup: roll, synthworld.AdminLogic: trie.NewEmpty(nil), synthworld.UserLogic: trie.NewEmpty(nil)}}
	for addr, code := range map[common.Address]common.Hash{synthworld.Rollup: crypto.Keccak256Hash([]byte("rollup proxy")), synthworld.AdminLogic: synthworld.AdminCode, synthworld.UserLogic: synthworld.UserCode} {
		enc, _ := rlp.EncodeToBytes([]any{uint64(1), big.NewInt(0), st.storage[addr].Hash(), code.Bytes()})
		if err := st.acct.Update(crypto.Keccak256(addr[:]), enc); err != nil {
			panic(err)
		}
	}
	st.root = st.acct.Hash()
	return st
}

// addAccount puts an account with the given code hash and storage into the state and recomputes the root.
func (s *stateT) addAccount(addr common.Address, code common.Hash, storage map[common.Hash]common.Hash) {
	sto := trie.NewEmpty(nil)
	for k, v := range storage {
		if err := sto.Update(crypto.Keccak256(k[:]), trimmed(v)); err != nil {
			panic(err)
		}
	}
	if len(storage) > 0 {
		s.storage[addr] = sto
	}
	enc, _ := rlp.EncodeToBytes([]any{uint64(1), big.NewInt(0), sto.Hash(), code.Bytes()})
	if err := s.acct.Update(crypto.Keccak256(addr[:]), enc); err != nil {
		panic(err)
	}
	s.root = s.acct.Hash()
}

func (s *stateT) proof(addr common.Address, slots []common.Hash) *arbbuild.StateProof {
	var c collector
	if err := s.acct.Prove(crypto.Keccak256(addr[:]), &c); err != nil {
		panic(err)
	}
	out := &arbbuild.StateProof{Account: c.nodes, Storage: map[common.Hash][][]byte{}}
	for _, sl := range slots {
		if s.storage[addr] == nil {
			continue // an absent or storage-less account: eth_getProof answers the account proof and empty storage proofs
		}
		var sc collector
		if err := s.storage[addr].Prove(crypto.Keccak256(sl[:]), &sc); err != nil {
			panic(err)
		}
		out.Storage[sl] = sc.nodes
	}
	return out
}

type fakeL1 struct {
	arbbuild.L1 // no headers
	head        uint64
	headers     map[uint64][]byte
	logs        []arbbuild.Log
	blocks      map[uint64]*arbbuild.L1Block
	states      map[uint64]*stateT
	spoil       func(common.Address, *arbbuild.StateProof)
}

func (f *fakeL1) Providers() []string                  { return []string{"https://l1.example"} }
func (f *fakeL1) Head(context.Context) (uint64, error) { return f.head, nil }

func (f *fakeL1) Logs(_ context.Context, _ common.Address, topics [][]common.Hash, from, to uint64) ([]arbbuild.Log, error) {
	var out []arbbuild.Log
	for _, l := range f.logs {
		if l.Block < from || l.Block > to {
			continue
		}
		ok := true
		for i, alts := range topics {
			if len(alts) == 0 {
				continue
			}
			m := false
			for _, a := range alts {
				if i < len(l.Topics) && l.Topics[i] == a {
					m = true
				}
			}
			ok = ok && m
		}
		if ok {
			out = append(out, l)
		}
	}
	return out, nil
}
func (f *fakeL1) Block(_ context.Context, n uint64) (*arbbuild.L1Block, error) {
	if b, ok := f.blocks[n]; ok {
		return b, nil
	}
	return nil, errors.New("block not served")
}
func (f *fakeL1) Proof(_ context.Context, addr common.Address, slots []common.Hash, block uint64) (*arbbuild.StateProof, error) {
	st, ok := f.states[block]
	if !ok {
		return nil, errors.New("no state at block")
	}
	p := st.proof(addr, slots)
	if f.spoil != nil {
		f.spoil(addr, p)
	}
	return p, nil
}

type fakeL2 struct {
	byNum map[uint64][]byte
}

func (f *fakeL2) Providers() []string { return []string{"https://l2.example"} }
func (f *fakeL2) HeaderByHash(_ context.Context, hash [32]byte) ([]byte, error) {
	for _, h := range f.byNum {
		if crypto.Keccak256Hash(h) == common.Hash(hash) {
			return h, nil
		}
	}
	return nil, errors.New("unknown l2 hash")
}
func (f *fakeL2) HeaderByNumber(_ context.Context, n uint64) ([]byte, error) {
	if h, ok := f.byNum[n]; ok {
		return h, nil
	}
	return nil, errors.New("unknown l2 block")
}
func (f *fakeL2) Headers(_ context.Context, from, to uint64) ([][]byte, error) {
	var out [][]byte
	for n := from; n <= to; n++ {
		h, ok := f.byNum[n]
		if !ok {
			return nil, errors.New("l2 header missing")
		}
		out = append(out, h)
	}
	return out, nil
}

type fakeLC struct {
	lc  ethl1.LC
	err error
}

func (f *fakeLC) LC(context.Context) (ethl1.LC, error) { return f.lc, f.err }

type arbWorld struct {
	assertion arbbuild.Assertion
	l1        *fakeL1
	leg       lift.BlockRef
	p         *arbbuild.Prover
}

const (
	wLeg      = 400_000_000
	wAbove    = 5
	wCreated  = 11_999_000
	wK        = 11_999_900
	wTxIndex  = 1
	wHead     = 12_000_090
	wFinalTop = 12_000_040
)

func createdLog(a arbbuild.Assertion, block uint64) arbbuild.Log {
	data := make([]byte, 25*32)
	put := func(i int, b []byte) { copy(data[32*i+32-len(b):], b) }
	u := func(i int, v uint64) { binary.BigEndian.PutUint64(data[32*i+24:], v) }
	put(2, a.ParentCfg.WasmModuleRoot[:])
	put(3, a.ParentCfg.RequiredStake[:])
	put(4, a.ParentCfg.ChallengeManager[:])
	u(5, a.ParentCfg.ConfirmPeriodBlocks)
	u(6, a.ParentCfg.NextInboxPosition)
	put(13, a.After.BlockHash[:])
	put(14, a.After.SendRoot[:])
	u(15, a.After.InboxPosition)
	u(16, a.After.PositionInMessage)
	u(17, uint64(a.After.MachineStatus))
	put(18, a.After.EndHistoryRoot[:])
	put(19, a.SeqAcc[:])
	return arbbuild.Log{Block: block, BlockHash: crypto.Keccak256Hash([]byte(fmt.Sprint("blk", block))), Topics: []common.Hash{arbbuild.TopicAssertionCreated, a.Hash, a.Parent}, Data: data}
}

// newArbWorld builds the chains the fakes serve: an L2 chain leg..leg+wAbove, an assertion over its top, the confirmation at wK.
func newArbWorld(t *testing.T) *arbWorld {
	t.Helper()
	w := &arbWorld{}
	mix := func() []byte {
		m := make([]byte, 32)
		binary.BigEndian.PutUint64(m[8:16], wCreated-300)
		return m
	}
	l2 := &fakeL2{byNum: map[uint64][]byte{}}
	prev := common.Hash(crypto.Keccak256Hash([]byte("l2 parent")))
	var top []byte
	for i := uint64(0); i <= wAbove; i++ {
		raw := hdr(prev, crypto.Keccak256Hash([]byte("s")), common.Hash{}, common.Hash{}, wLeg+i, 1_700_000_000+i, mix())
		l2.byNum[wLeg+i] = raw
		prev = crypto.Keccak256Hash(raw)
		top = raw
	}
	legRaw := l2.byNum[wLeg]
	lh, _ := lift.ReadHeader(legRaw)
	w.leg = lift.BlockRef{Chain: lift.ChainArbitrumSepolia, Number: wLeg, Hash: lh.Hash, HeaderRLP: legRaw}

	a := arbbuild.Assertion{Parent: crypto.Keccak256Hash([]byte("parent")), SeqAcc: crypto.Keccak256Hash([]byte("seq")),
		After:     arbfinal.AfterState{BlockHash: crypto.Keccak256Hash(top), SendRoot: crypto.Keccak256Hash([]byte("send")), InboxPosition: 881475, MachineStatus: 1, EndHistoryRoot: crypto.Keccak256Hash([]byte("ehr"))},
		ParentCfg: arbfinal.ParentConfig{ConfirmPeriodBlocks: 20, NextInboxPosition: 881475}}
	a.Hash = arbfinal.AssertionHash(a.Parent, a.After, a.SeqAcc)
	w.assertion = a

	// L1: confirmation block K with a transaction list, a receipt list and the Rollup state; S above it.
	signer := types.LatestSignerForChainID(big.NewInt(11155111))
	key, _ := crypto.GenerateKey()
	var txs, rcs [][]byte
	for i := 0; i < 3; i++ {
		to, data := common.HexToAddress("0x00000000000000000000000000000000000000aa"), []byte{byte(i)}
		var logs []*types.Log
		if i == wTxIndex {
			to, data = synthworld.Rollup, synthworld.ConfirmCall(synthworld.SelConfirm)
			logs = []*types.Log{{Address: synthworld.Rollup, Topics: []common.Hash{synthworld.TopicConfirm, a.Hash}, Data: make([]byte, 64)}}
		}
		tx, err := types.SignTx(types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(11155111), Nonce: uint64(i), GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(10), Gas: 500000, To: &to, Value: big.NewInt(0), Data: data}), signer, key)
		if err != nil {
			t.Fatal(err)
		}
		tb, _ := tx.MarshalBinary()
		rb, _ := (&types.Receipt{Type: tx.Type(), Status: 1, CumulativeGasUsed: uint64(100000 * (i + 1)), Logs: logs}).MarshalBinary()
		txs, rcs = append(txs, tb), append(rcs, rb)
	}
	txTrie, rcTrie := trie.NewEmpty(nil), trie.NewEmpty(nil)
	for i := range txs {
		k, _ := rlp.EncodeToBytes(uint64(i))
		_ = txTrie.Update(k, txs[i])
		_ = rcTrie.Update(k, rcs[i])
	}
	st := buildState(a.Hash, a.Parent, a.ParentCfg, 2)
	l1 := &fakeL1{head: wHead, headers: map[uint64][]byte{}, blocks: map[uint64]*arbbuild.L1Block{}, states: map[uint64]*stateT{wK: st, wK + 2: st}}
	parent := crypto.Keccak256Hash([]byte("l1 parent"))
	for n := uint64(wK - 5); n <= wHead; n++ {
		state, tr, rr := crypto.Keccak256Hash([]byte(fmt.Sprint("st", n))), types.EmptyRootHash, types.EmptyRootHash
		if n == wK || n == wK+2 {
			state = st.root
		}
		if n == wK {
			tr, rr = txTrie.Hash(), rcTrie.Hash()
		}
		raw := hdr(parent, state, tr, rr, n, 1_790_000_000+n*12, make([]byte, 32))
		l1.headers[n] = raw
		parent = crypto.Keccak256Hash(raw)
	}
	l1.blocks[wK] = &arbbuild.L1Block{Number: wK, Hash: crypto.Keccak256Hash(l1.headers[wK]), HeaderRLP: l1.headers[wK], Txs: txs, Receipts: rcs}
	l1.logs = []arbbuild.Log{
		createdLog(a, wCreated),
		{Block: wK, BlockHash: l1.blocks[wK].Hash, TxHash: crypto.Keccak256Hash(txs[wTxIndex]), TxIndex: wTxIndex, Topics: []common.Hash{synthworld.TopicConfirm, a.Hash}},
	}
	w.l1 = l1
	lc, pinsRaw := synthworld.L1Head(crypto.Keccak256Hash(l1.headers[wFinalTop]))
	pins, err := lift.ParsePinsOverride(pinsRaw)
	if err != nil {
		t.Fatal(err)
	}
	w.p = &arbbuild.Prover{Pins: pins, L1: l1, L2: l2, LC: &fakeLC{lc: lc}, Store: arbbuild.NewMemStore(), StateAhead: 2, LogChunk: 500}
	return w
}
