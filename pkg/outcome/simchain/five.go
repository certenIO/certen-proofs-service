package simchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// The invented programs of P_intent that the anchor of Five is made for.
var IntentProgramA, IntentProgramB = common.Hash(bytes.Repeat([]byte{0xa5}, 32)), common.Hash(bytes.Repeat([]byte{0xb5}, 32))

// The invented programs of P_batch.
var BatchProgramA, BatchProgramB = common.Hash(bytes.Repeat([]byte{0xba}, 32)), common.Hash(bytes.Repeat([]byte{0xbb}, 32))

// Five puts the anchor for P_intent version 5, the contract's own code, to the address of another anchor. It believes every proof, as its two
// verifiers get code that does. It gives the hash of the anchor's code.
func (s *Sim) Five(at, lightClient, verifierA, verifierB common.Address, rules ...uint32) common.Hash {
	s.t.Helper()
	var f struct{ CreationCode hexutil.Bytes }
	if err := json.Unmarshal(anchorV5, &f); err != nil {
		s.t.Fatal(err)
	}
	args := words(lightClient.Bytes(), IntentProgramA[:], IntentProgramB[:], BatchProgramA[:], BatchProgramB[:], []byte{0xc0}, []byte{byte(len(rules))})
	for _, r := range rules {
		args = append(args, words(binary.BigEndian.AppendUint32(nil, r))...)
	}
	var code hexutil.Bytes // what a creation returns is the code, with the values of its constructor in it
	s.Do(&code, "eth_call", map[string]any{"data": hexutil.Bytes(append(f.CreationCode, args...))}, "latest")
	s.Code(verifierA, Accepts)
	s.Code(verifierB, Accepts)
	s.Code(at, code)
	return crypto.Keccak256Hash(code)
}

func words(of ...[]byte) []byte {
	var out []byte
	for _, x := range of {
		out = append(out, common.LeftPadBytes(x, 32)...)
	}
	return out
}

// ProofFive is the call that proves on the anchor for version 5 what the transaction v4 of the history proved on the one for version 4, with these rules
// and these flags beside the ones that the entry itself decides (4 and 8).
func (s *Sim) ProofFive(chainID uint64, v4 Tx, rules, flags uint32) Call {
	s.t.Helper()
	in := v4.Input[4:]
	at := new(big.Int).SetBytes(in[:32]).Uint64()
	word := func(i uint64) []byte { return in[at+32+32*i : at+64+32*i] }
	id, chain := sha256.Sum256([]byte("ZKLC/P_intent/v5")), new(big.Int).SetUint64(chainID).Bytes()
	list := sha256.Sum256(words([]byte{0x20}, []byte{1}, chain))
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	values := words(id[:], []byte{5}, word(2), word(3), word(4), list[:], v4.To[:], word(7), word(8), word(9), word(10), u32(rules),
		u32(binary.BigEndian.Uint32(word(12)[28:])&12|flags), nil, word(14), word(15), word(16))
	const heads = 4 * 32
	a, b := bytesArg(bytes.Repeat([]byte{0xa1}, 356)), bytesArg(bytes.Repeat([]byte{0xb1}, 260)) // invented, as long as real ones are
	chains := uint32(heads + 32 + len(values))
	args := words([]byte{heads}, u32(chains), u32(chains+64), u32(chains+64+uint32(len(a))), u32(uint32(len(values))))
	args = slices.Concat(args, values, words([]byte{1}, chain), a, b)
	return Call{*v4.To, append(crypto.Keccak256([]byte("proveIntent(bytes,uint256[],bytes,bytes)"))[:4], args...)}
}

// bytesArg is a value of type bytes as an argument of a call.
func bytesArg(b []byte) []byte {
	return append(words(binary.BigEndian.AppendUint32(nil, uint32(len(b)))), common.RightPadBytes(b, (len(b)+31)/32*32)...)
}

// call gives the input of a call. An argument longer than a word is one of a type without a fixed length, and stands behind the others.
func call(signature string, args ...[]byte) []byte {
	var head, tail []byte
	for _, a := range args {
		if len(a) > 32 {
			head = append(head, words(binary.BigEndian.AppendUint32(nil, uint32(32*len(args)+len(tail))))...)
			tail = append(tail, a...)
			continue
		}
		head = append(head, common.LeftPadBytes(a, 32)...)
	}
	return slices.Concat(crypto.Keccak256([]byte(signature))[:4], head, tail)
}

// BatchFive are the two calls that record on the anchor for version 5, out of a batch, what the transaction v4 of the history proved on the one for
// version 4: the first shows the batch's section, the second opens the payment in it. The batch starts from the light client's newest header, and the
// payment's own header, at the height after the one of v4 and with the time given, is not on the light client. Two other payments are in the section.
func (s *Sim) BatchFive(chainID uint64, v4 Tx, seconds uint64, rules, flags uint32) (section, leaf Call) {
	s.t.Helper()
	in := v4.Input[4:]
	at := new(big.Int).SetBytes(in[:32]).Uint64()
	word := func(i uint64) []byte { return in[at+32+32*i : at+64+32*i] }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	hash := func(b ...[]byte) []byte { h := sha256.Sum256(slices.Concat(b...)); return h[:] }
	var client, head hexutil.Bytes
	s.Do(&client, "eth_call", map[string]any{"to": v4.To, "data": hexutil.Bytes(crypto.Keccak256([]byte("LIGHT_CLIENT()"))[:4])}, "latest")
	s.Do(&head, "eth_call", map[string]any{"to": common.BytesToAddress(client), "data": hexutil.Bytes(crypto.Keccak256([]byte("head()"))[:4])}, "latest")

	height := new(big.Int).SetBytes(word(3)).Uint64() + 1
	mine := words(word(8), word(7), word(9), word(14), u64(height), bytes.Repeat([]byte{0xd1}, 32), u64(seconds), word(10), u32(rules),
		u32(binary.BigEndian.Uint32(word(12)[28:])&12|flags))
	// The payment is the third of three: its path is one step, with the other two on the left.
	pair := hash([]byte{1}, bytes.Repeat([]byte{0xe1}, 32), bytes.Repeat([]byte{0xe2}, 32))
	root := hash([]byte{1}, pair, hash([]byte{0}, mine))
	chain := new(big.Int).SetUint64(chainID).Bytes()
	shown := words(word(2), v4.To[:], head[:32], head[32:64], head[64:96], head[96:128], head[128:160], head[96:128], u64(height+9), bytes.Repeat([]byte{0xd2}, 32),
		[]byte{3}, root, hash(words([]byte{0x20}, []byte{1}, chain)))
	other := append(words(word(2), bytes.Repeat([]byte{0x77}, 20)), shown[64:]...) // the section of another chain stands before it
	all := append(other, shown...)
	values := words(hash([]byte("ZKLC/P_batch/v1")), []byte{1}, hash(all))
	section = Call{*v4.To, call("proveBatch(bytes,uint256[],bytes,uint256,bytes,bytes)", bytesArg(values), words([]byte{1}, chain), bytesArg(all), []byte{1},
		bytesArg(bytes.Repeat([]byte{0xa2}, 356)), bytesArg(bytes.Repeat([]byte{0xb2}, 260)))}
	leaf = Call{*v4.To, call("recordLeaf(bytes,bytes,bytes32[],uint256)", bytesArg(shown), bytesArg(mine), words([]byte{1}, pair), nil)}
	return section, leaf
}
