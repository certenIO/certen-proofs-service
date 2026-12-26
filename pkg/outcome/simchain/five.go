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

// Five puts the anchor for P_intent version 5, the contract's own code, to the address of another anchor. It believes every proof, as its two
// verifiers get code that does. It gives the hash of the anchor's code.
func (s *Sim) Five(at, lightClient, verifierA, verifierB common.Address, rules ...uint32) common.Hash {
	s.t.Helper()
	var f struct{ CreationCode hexutil.Bytes }
	if err := json.Unmarshal(anchorV5, &f); err != nil {
		s.t.Fatal(err)
	}
	args := words(lightClient.Bytes(), IntentProgramA[:], IntentProgramB[:], []byte{0x80}, []byte{byte(len(rules))})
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
	// Two invented proofs of the lengths that real ones have.
	proof := func(size int, fill byte) []byte {
		return append(words(u32(uint32(size))), common.RightPadBytes(bytes.Repeat([]byte{fill}, size), (size+31)/32*32)...)
	}
	a, b := proof(356, 0xa1), proof(260, 0xb1)
	chains := uint32(heads + 32 + len(values))
	args := words([]byte{heads}, u32(chains), u32(chains+64), u32(chains+64+uint32(len(a))), u32(uint32(len(values))))
	args = slices.Concat(args, values, words([]byte{1}, chain), a, b)
	return Call{*v4.To, append(crypto.Keccak256([]byte("proveIntent(bytes,uint256[],bytes,bytes)"))[:4], args...)}
}
