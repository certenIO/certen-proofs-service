package simchain

import (
	"bytes"
	"encoding/json"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

// Epochs makes a provider show the chain as another one, with epochs, as Adiri is: of changes each header, above all its nonce and its time, and the
// blocks are hashed and linked again. The contracts inside ran with the old times.
func (s *Sim) Epochs(p *Provider, id uint64, of func(h *types.Header)) {
	var mu sync.Mutex
	chain := [][2]common.Hash{} // block by block: the hash that anvil has, and the one shown
	raws := map[common.Hash][]byte{}
	extend := func(to uint64) {
		for n := uint64(len(chain)); n <= to; n++ {
			var raw json.RawMessage
			s.Do(&raw, "eth_getBlockByNumber", hexutil.Uint64(n), false)
			var h types.Header
			var old struct{ Hash common.Hash }
			if json.Unmarshal(raw, &h) != nil || json.Unmarshal(raw, &old) != nil {
				panic("anvil gave no header")
			}
			if n > 0 {
				h.ParentHash = chain[n-1][1]
			}
			of(&h)
			chain = append(chain, [2]common.Hash{old.Hash, h.Hash()})
			raws[old.Hash], _ = json.Marshal(&h)
		}
	}
	p.ask = func(q []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		for _, x := range chain {
			q = bytes.ReplaceAll(q, []byte(x[1].Hex()), []byte(x[0].Hex()))
		}
		return q
	}
	p.Set(func(method string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		mu.Lock()
		defer mu.Unlock()
		extend(s.Head())
		if method == "eth_chainId" {
			return json.Marshal(hexutil.Uint64(id))
		}
		if method == "eth_getBlockByNumber" || method == "eth_getBlockByHash" {
			var block, header map[string]json.RawMessage
			var old struct{ Hash common.Hash }
			if json.Unmarshal(result, &block) != nil || block == nil || json.Unmarshal(result, &old) != nil {
				return result, nil
			}
			_ = json.Unmarshal(raws[old.Hash], &header)
			for k, v := range header {
				block[k] = v
			}
			result, _ = json.Marshal(block)
		}
		for _, x := range chain {
			result = bytes.ReplaceAll(result, []byte(x[0].Hex()), []byte(x[1].Hex()))
		}
		return result, nil
	})
}
