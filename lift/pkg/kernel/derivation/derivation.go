// Copied from certen-contracts/kernel-spec/validator-kit/derivation/derivation.go (kernel-spec draft of 2026-12-04).
// Byte-identical to the source below this header; do not edit here, change the source and re-copy.

// Package derivation implements CERTEN kernel derivation version 1 (kernel-spec/derivation/DERIVATION_V1.md).
// Draft, unaudited. Pure functions; the caller reads Accumulate.
package derivation

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/sha3"
)

const (
	Version   = 1
	MaxLegs   = 16
	head      = 96
	legSize   = 256
	MaxWindow = 7 * 24 * 3600

	KindExecute = 1
	KindControl = 2
)

// Magic is word 0 of every index: "CERTEN-KERNEL-INDEX" then zero bytes.
var Magic = func() (m [32]byte) { copy(m[:], "CERTEN-KERNEL-INDEX"); return }()

// LeafTag is keccak256("certen:kernel:v1").
var LeafTag = Keccak([]byte("certen:kernel:v1"))

// Leg is one batch for one kernel on one chain.
type Leg struct {
	ChainID     *big.Int
	Kernel      [20]byte
	Kind        uint8
	PayloadHash [32]byte
	Epoch       [32]byte
	NotBefore   uint64
	NotAfter    uint64
	AfterTx     [32]byte
}

func Keccak(b ...[]byte) (out [32]byte) {
	h := sha3.NewLegacyKeccak256()
	for _, x := range b {
		h.Write(x)
	}
	copy(out[:], h.Sum(nil))
	return
}

func Sha256(b ...[]byte) (out [32]byte) {
	h := sha256.New()
	for _, x := range b {
		h.Write(x)
	}
	copy(out[:], h.Sum(nil))
	return
}

func word(x *big.Int) []byte { out := make([]byte, 32); x.FillBytes(out); return out }
func u64w(x uint64) []byte {
	out := make([]byte, 32)
	binary.BigEndian.PutUint64(out[24:], x)
	return out
}

// EncodeIndex builds item 0 for the given legs. It does not check them; ParseIndex does.
func EncodeIndex(legs []Leg) []byte {
	var b bytes.Buffer
	b.Write(Magic[:])
	b.Write(u64w(Version))
	b.Write(u64w(uint64(len(legs))))
	for _, g := range legs {
		b.Write(word(g.ChainID))
		k := make([]byte, 32)
		copy(k[12:], g.Kernel[:])
		b.Write(k)
		b.Write(u64w(uint64(g.Kind)))
		b.Write(g.PayloadHash[:])
		b.Write(g.Epoch[:])
		b.Write(u64w(g.NotBefore))
		b.Write(u64w(g.NotAfter))
		b.Write(g.AfterTx[:])
	}
	return b.Bytes()
}

var ErrIndex = errors.New("derivation: ill-formed index")

// ParseIndex applies section 4, D-4, D-5 and D-6. Any broken rule voids the whole index.
func ParseIndex(index []byte) ([]Leg, error) {
	if len(index) < head+legSize || !bytes.Equal(index[0:32], Magic[:]) {
		return nil, ErrIndex
	}
	if new(big.Int).SetBytes(index[32:64]).Cmp(big.NewInt(Version)) != 0 {
		return nil, ErrIndex
	}
	nb := new(big.Int).SetBytes(index[64:96])
	if nb.Sign() == 0 || nb.Cmp(big.NewInt(MaxLegs)) > 0 {
		return nil, ErrIndex
	}
	n := int(nb.Int64())
	if len(index) != head+legSize*n {
		return nil, ErrIndex
	}
	legs := make([]Leg, 0, n)
	control := false
	u64max := new(big.Int).SetUint64(^uint64(0))
	for i := 0; i < n; i++ {
		r := index[head+legSize*i : head+legSize*(i+1)]
		f := func(j int) []byte { return r[32*j : 32*(j+1)] }
		chain := new(big.Int).SetBytes(f(0))
		if chain.Sign() == 0 {
			return nil, ErrIndex
		}
		kw := f(1)
		if !allZero(kw[:12]) || allZero(kw[12:]) {
			return nil, ErrIndex
		}
		kind := new(big.Int).SetBytes(f(2))
		if !(kind.Cmp(big.NewInt(KindExecute)) == 0 || kind.Cmp(big.NewInt(KindControl)) == 0) {
			return nil, ErrIndex
		}
		nbf, naf := new(big.Int).SetBytes(f(5)), new(big.Int).SetBytes(f(6))
		if naf.Cmp(u64max) > 0 || nbf.Cmp(naf) > 0 || new(big.Int).Sub(naf, nbf).Cmp(big.NewInt(MaxWindow)) > 0 {
			return nil, ErrIndex
		}
		var g Leg
		g.ChainID = chain
		copy(g.Kernel[:], kw[12:])
		g.Kind = uint8(kind.Uint64())
		copy(g.PayloadHash[:], f(3))
		copy(g.Epoch[:], f(4))
		g.NotBefore, g.NotAfter = nbf.Uint64(), naf.Uint64()
		copy(g.AfterTx[:], f(7))
		for _, p := range legs {
			if p.ChainID.Cmp(g.ChainID) == 0 && p.Kernel == g.Kernel {
				return nil, ErrIndex
			}
		}
		control = control || g.Kind == KindControl
		legs = append(legs, g)
	}
	if control && n != 1 {
		return nil, ErrIndex
	}
	return legs, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// MerkleHash is Accumulate's entry Merkle hash over leaf hashes: no prefixes, the largest power of two
// strictly below the count goes left, zero items give 32 zero bytes.
func MerkleHash(hs [][32]byte) [32]byte {
	switch len(hs) {
	case 0:
		return [32]byte{}
	case 1:
		return hs[0]
	}
	p := 1
	for p*2 < len(hs) {
		p *= 2
	}
	l, r := MerkleHash(hs[:p]), MerkleHash(hs[p:])
	return Sha256(l[:], r[:])
}

// EntryHashFromItemHashes is the DoubleHash entry hash: sha256(MerkleHash(item hashes)).
func EntryHashFromItemHashes(hs [][32]byte) [32]byte { m := MerkleHash(hs); return Sha256(m[:]) }

// EntryHash of a DoubleHash entry from its items.
func EntryHash(items [][]byte) [32]byte {
	hs := make([][32]byte, len(items))
	for i, it := range items {
		hs[i] = Sha256(it)
	}
	return EntryHashFromItemHashes(hs)
}

// Body bytes of a WriteData with the entry removed (D-1): the only two accepted.
var (
	BodyWriteData             = []byte{0x01, 0x05}
	BodyWriteDataWriteToState = []byte{0x01, 0x05, 0x04, 0x01}
)

// TxHash recomputes the Accumulate transaction hash from the header bytes, the body bytes without the entry,
// and the entry hash. A validator never takes a hash that a body supplies for itself.
func TxHash(header, bodyWithoutEntry []byte, entryHash [32]byte) [32]byte {
	hh, bw := Sha256(header), Sha256(bodyWithoutEntry)
	bh := Sha256(bw[:], entryHash[:])
	return Sha256(hh[:], bh[:])
}

// Leaf is the kernel's leaf (KERNEL_SPEC 1.3) for one leg.
func Leaf(g Leg, accountID, txHash [32]byte) [32]byte {
	k := make([]byte, 32)
	copy(k[12:], g.Kernel[:])
	return Keccak(LeafTag[:], u64w(Version), word(g.ChainID), k, accountID[:], u64w(uint64(g.Kind)), g.PayloadHash[:],
		txHash[:], g.Epoch[:], u64w(g.NotBefore), u64w(g.NotAfter), g.AfterTx[:])
}

// Derive is the on-chain part (DerivationV1.derive), byte for byte: the leaf for (chainID, kernel) from an
// opened index. ok is false when the index is ill formed, does not name the pair, or the count is wrong.
func Derive(index []byte, others [][32]byte, txHash, accountID [32]byte, kernel [20]byte, chainID *big.Int) (ok bool, leaf, entry [32]byte, notAfter uint64) {
	legs, err := ParseIndex(index)
	if err != nil {
		return
	}
	var g *Leg
	for i := range legs {
		if legs[i].ChainID.Cmp(chainID) == 0 && legs[i].Kernel == kernel {
			g = &legs[i]
		}
	}
	if g == nil || len(others) != len(legs) {
		return
	}
	entry = EntryHashFromItemHashes(append([][32]byte{Sha256(index)}, others...))
	return true, Leaf(*g, accountID, txHash), entry, g.NotAfter
}
