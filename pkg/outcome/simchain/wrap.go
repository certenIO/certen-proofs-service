package simchain

import (
	"encoding/json"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// Accepts is the code of a verifier that answers 1 to everything. Forwarder is a contract whose input is 32 bytes of target and the call
// for it. Hider does the same with every byte of that call turned over, so that only a trace shows it.
var (
	Accepts   = common.FromHex("0x600160005260206000f3")
	Forwarder = common.FromHex("0x602036038060206000376000600082600060006000355af115601d57005b5f5ffd")
	// [n = size-32, i = 0] while i < n { mem[i] = not(calldata[32+i]); i += 32 }, then the same call
	Hider = common.FromHex("0x6020360380" + "5f5b" + "8181101560" + "1c57" + "8060200135198152602001600656" + "5b5050" + "5f5f825f5f5f355af115602d57005b5f5ffd")
)

// Code puts code at an address.
func (s *Sim) Code(a common.Address, code []byte) { s.Do(nil, "anvil_setCode", a, hexutil.Bytes(code)) }

// Through is the call of a forwarder that brings x to its target.
func Through(via common.Address, to common.Address, input []byte) Call {
	return Call{via, append(common.LeftPadBytes(to[:], 32), input...)}
}

// Hidden is Through for a Hider.
func Hidden(via common.Address, to common.Address, input []byte) Call {
	b := make([]byte, len(input))
	for i := range input {
		b[i] = ^input[i]
	}
	return Call{via, append(common.LeftPadBytes(to[:], 32), b...)}
}

// Dropping takes every log out of the answers to eth_getLogs, and of the receipts, that hide says is to be hidden.
func Dropping(hide func(address common.Address, topics []common.Hash) bool) Edit {
	return func(method string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		type entry struct {
			Address common.Address
			Topics  []common.Hash
		}
		drop := func(logs []json.RawMessage) []json.RawMessage {
			out := []json.RawMessage{}
			for _, raw := range logs {
				var l entry
				_ = json.Unmarshal(raw, &l)
				if !hide(l.Address, l.Topics) {
					out = append(out, raw)
				}
			}
			return out
		}
		switch method {
		case "eth_getLogs":
			var logs []json.RawMessage
			_ = json.Unmarshal(result, &logs)
			return json.Marshal(drop(logs))
		case "eth_getBlockReceipts":
			var receipts []map[string]json.RawMessage
			_ = json.Unmarshal(result, &receipts)
			for _, r := range receipts {
				var logs []json.RawMessage
				_ = json.Unmarshal(r["logs"], &logs)
				r["logs"], _ = json.Marshal(drop(logs))
			}
			return json.Marshal(receipts)
		}
		return result, nil
	}
}
