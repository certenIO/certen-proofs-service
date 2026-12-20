package simchain

import (
	"bytes"
	"encoding/json"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// Forge makes a provider show one block, named by the hash it shows today, with another header, and everything else as if that were the block.
// The function it gives makes the provider honest again.
func Forge(p *Provider, shown common.Hash, change func(*types.Header)) (undo func()) {
	asks, also := p.ask, p.also.Load()
	var forged common.Hash
	p.ask = func(q []byte) []byte {
		if forged != (common.Hash{}) {
			q = bytes.ReplaceAll(q, []byte(forged.Hex()), []byte(shown.Hex()))
		}
		if asks != nil {
			q = asks(q)
		}
		return q
	}
	p.Also(func(method string, params []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if also != nil {
			var err error
			if result, err = (*also)(method, params, result); err != nil {
				return nil, err
			}
		}
		if method == "eth_getBlockByNumber" || method == "eth_getBlockByHash" {
			var block, header map[string]json.RawMessage
			var h types.Header
			var is struct{ Hash common.Hash }
			if json.Unmarshal(result, &block) != nil || json.Unmarshal(result, &is) != nil || is.Hash != shown || json.Unmarshal(result, &h) != nil {
				return result, nil
			}
			change(&h)
			forged = h.Hash()
			raw, _ := json.Marshal(&h)
			_ = json.Unmarshal(raw, &header)
			for k, v := range header {
				block[k] = v
			}
			result, _ = json.Marshal(block)
		}
		if forged != (common.Hash{}) {
			result = bytes.ReplaceAll(result, []byte(shown.Hex()), []byte(forged.Hex()))
		}
		return result, nil
	})
	return func() { p.ask = asks; p.also.Store(also) }
}
