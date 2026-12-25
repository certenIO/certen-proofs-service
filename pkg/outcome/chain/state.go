package chain

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
)

// Account is what a state proof shows of one account.
type Account struct {
	CodeHash common.Hash
	Slots    map[common.Hash]common.Hash
}

// Read walks from the header's state root to every slot in want. It gives the values and the nodes it used, as a file holds them (NodeSet).
func (s State) Read(want map[common.Address][]common.Hash) (map[common.Address]Account, [][]byte, error) {
	out, used := map[common.Address]Account{}, [][]byte{}
	for address, slots := range want {
		got, walked, err := s.account(address, slots)
		if err != nil {
			return nil, nil, err
		}
		if got == nil {
			return nil, nil, fmt.Errorf("there is no account %s", address)
		}
		used = append(used, walked...)
		out[address] = *got
	}
	return out, NodeSet(used), nil
}

// Slots are values of storage slots, and the nodes that prove them from one state root, as a file holds them (NodeSet).
type Slots struct {
	Values map[common.Address]map[common.Hash]common.Hash
	Nodes  [][]byte
}

// Slots walks from the header's state root to every slot in want. An account that is proven not to be there has zero in each. A missing node is an error, and never a zero.
func (s State) Slots(want map[common.Address][]common.Hash) (Slots, error) {
	out, used := map[common.Address]map[common.Hash]common.Hash{}, [][]byte{}
	for a, slots := range want {
		got, walked, err := s.account(a, slots)
		if err != nil {
			return Slots{}, err
		}
		used = append(used, walked...)
		out[a] = map[common.Hash]common.Hash{}
		for _, slot := range slots {
			if got != nil {
				out[a][slot] = got.Slots[slot]
			} else {
				out[a][slot] = common.Hash{}
			}
		}
	}
	return Slots{out, NodeSet(used)}, nil
}

// account walks from the header's state root to these slots of one account, and gives the nodes on the way. nil: the state is proven to have no such account.
func (s State) account(address common.Address, slots []common.Hash) (*Account, [][]byte, error) {
	raw, used, err := ethproof.ProofWalk(s.Header.Root, crypto.Keccak256(address[:]), s.Nodes)
	if err != nil || raw == nil {
		return nil, used, err
	}
	var a types.StateAccount
	if err := rlp.DecodeBytes(raw, &a); err != nil {
		return nil, nil, err
	}
	got := Account{common.BytesToHash(a.CodeHash), map[common.Hash]common.Hash{}}
	for _, slot := range slots {
		if a.Root == types.EmptyRootHash {
			got.Slots[slot] = common.Hash{}
			continue
		}
		raw, walked, err := ethproof.ProofWalk(a.Root, crypto.Keccak256(slot[:]), s.Nodes)
		if err != nil {
			return nil, nil, err
		}
		used = append(used, walked...)
		var v []byte
		if raw != nil {
			if err := rlp.DecodeBytes(raw, &v); err != nil {
				return nil, nil, err
			}
		}
		got.Slots[slot] = common.BytesToHash(v)
	}
	return &got, used, nil
}

// NodeSet is the one form of a set of trie nodes in a file: each once, ascending by hash.
func NodeSet(nodes [][]byte) [][]byte {
	by := map[common.Hash][]byte{}
	for _, n := range nodes {
		by[crypto.Keccak256Hash(n)] = n
	}
	keys := make([]common.Hash, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i][:], keys[j][:]) < 0 })
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = by[k]
	}
	return out
}
