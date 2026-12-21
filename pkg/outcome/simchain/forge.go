package simchain

import (
	"bytes"
	"encoding/json"
	"maps"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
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

// Ahead makes a provider give its newest block another number, with a right hash and right state proofs, also when it is asked for that number.
func (s *Sim) Ahead(p *Provider, number uint64) (undo func()) {
	head, asks, also := s.Head(), p.ask, p.also.Load()
	p.ask = func(q []byte) []byte {
		q = bytes.ReplaceAll(q, []byte(`"`+hexutil.EncodeUint64(number)+`"`), []byte(`"`+hexutil.EncodeUint64(head)+`"`))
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
		if method != "eth_getBlockByNumber" || string(params[0]) != `"latest"` && string(params[0]) != `"`+hexutil.EncodeUint64(head)+`"` {
			return result, nil
		}
		var h types.Header
		var b, changed map[string]json.RawMessage
		_, _ = json.Unmarshal(result, &h), json.Unmarshal(result, &b)
		h.Number.SetUint64(number)
		raw, _ := json.Marshal(&h)
		_ = json.Unmarshal(raw, &changed)
		maps.Copy(b, changed)
		return json.Marshal(b)
	})
	return func() { p.ask = asks; p.also.Store(also) }
}
