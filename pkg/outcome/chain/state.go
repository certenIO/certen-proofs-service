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
		raw, walked, err := ethproof.ProofWalk(s.Header.Root, crypto.Keccak256(address[:]), s.Nodes)
		if err != nil {
			return nil, nil, err
		}
		used = append(used, walked...)
		var a types.StateAccount
		if raw == nil {
			return nil, nil, fmt.Errorf("there is no account %s", address)
		}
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
		out[address] = got
	}
	return out, NodeSet(used), nil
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
