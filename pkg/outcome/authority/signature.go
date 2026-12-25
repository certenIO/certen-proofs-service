package authority

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/ripemd160"
)

// deepest is the most delegations that Accumulate takes.
const deepest = 20

// Types of signatures, by number.
const (
	legacyED25519 = 1
	ed25519Type   = 2
	rcd1          = 3
	btc           = 8
	btcLegacy     = 9
	eth           = 10
	delegated     = 11
	authorityVote = 13
	rsaSha256     = 14
	ecdsaSha256   = 15
	typedData     = 16
)

// typeName is Accumulate's name of a signature's type.
func typeName(t uint64) string {
	for _, m := range unions["signature"] {
		if m.n == t {
			return m.name
		}
	}
	return ""
}

func (x one) text(name string) string  { s, _ := x[name].(string); return s }
func (x one) num(name string) uint64   { n, _ := x[name].(uint64); return n }
func (x one) bytes(name string) []byte { b, _ := x[name].([]byte); return b }
func (x one) texts(name string) (out []string) {
	for _, v := range x.list(name) {
		out = append(out, v.(string))
	}
	return out
}
func (x one) list(name string) []any { l, _ := x[name].([]any); return l }
func (x one) hash(name string) [32]byte {
	h, _ := x[name].([32]byte)
	return h
}

// unwrap gives the signature of the key itself and the pages that it signs for, the nearest first.
func unwrap(x one) (inner one, way []string, ok bool) {
	for x.num("type") == delegated {
		way = append(way, x.text("delegator"))
		if x, ok = x["signature"].(one); !ok || len(way) > deepest || way[len(way)-1] == "" {
			return nil, nil, false
		}
	}
	slices.Reverse(way)
	return x, way, x.num("type") != authorityVote
}

// metadata is the hash of a signature without the signature itself: what a key signs beside the transaction.
func metadata(x one) [32]byte {
	b, err := encodeUnion("signature", bare(x))
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

func bare(x one) one {
	y := one{}
	for k, v := range x {
		inner, wraps := v.(one)
		switch {
		case wraps:
			y[k] = bare(inner)
		case k != "signature" && k != "transactionHash":
			y[k] = v
		}
	}
	return y
}

// beginning is the older form of what a signature signs. It holds neither the vote nor a memo.
func beginning(x one) (h [32]byte, ok bool) {
	inner, way, ok := unwrap(x)
	t := inner.num("type")
	key, signer, version, at := inner.bytes("publicKey"), inner.text("signer"), inner.num("signerVersion"), inner.num("timestamp")
	if !ok || t == rsaSha256 || t == ecdsaSha256 || len(key) == 0 || signer == "" || version == 0 || at == 0 {
		return h, false
	}
	leaves := [][32]byte{sha256.Sum256(key), sha256.Sum256([]byte(signer)), sha256.Sum256(binary.AppendUvarint(nil, version)),
		sha256.Sum256(binary.AppendUvarint(nil, at))}
	for _, d := range way {
		leaves = append(leaves, sha256.Sum256([]byte(d)))
	}
	return list(leaves), true
}

// form says what a signature holds under.
type form uint8

const (
	invalid form = iota
	whole        // everything in it, the vote too
	older        // only what beginning covers
)

// verify judges a signature of a key, with what stands around it, over a transaction. raw is the transaction's encoding, which only
// typedData signs. The rules are those of Accumulate's executor, for each type.
func verify(x one, tx [32]byte, raw []byte, network string) form {
	inner, _, ok := unwrap(x)
	if !ok {
		return invalid
	}
	key, sig := inner.bytes("publicKey"), inner.bytes("signature")
	var holds func(digest []byte) bool
	switch t := inner.num("type"); t {
	case legacyED25519, ed25519Type, rcd1:
		if len(key) != ed25519.PublicKeySize {
			return invalid
		}
		holds = func(d []byte) bool { return ed25519.Verify(key, d, sig) }
	case btc, btcLegacy:
		r, s, ok := looseDER(sig)
		holds = func(d []byte) bool { return ok && onSecp256k1(key, d, r, s) }
	case eth, typedData:
		if len(sig) == 65 {
			sig = sig[:64]
		}
		holds = func(d []byte) bool {
			return len(sig) == 64 && onSecp256k1(key, d, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		}
		if t == typedData {
			id, _ := inner["chainID"].(*big.Int)
			d, err := typedDigest(raw, x)
			if err != nil || id == nil || id.Cmp(networkID(network)) != 0 || !holds(d) {
				return invalid
			}
			return whole
		}
	case rsaSha256:
		k, err := x509.ParsePKCS1PublicKey(key)
		holds = func(d []byte) bool { return err == nil && rsa.VerifyPKCS1v15(k, crypto.SHA256, d, sig) == nil }
	case ecdsaSha256:
		k, _ := x509.ParsePKIXPublicKey(key)
		p, ok := k.(*ecdsa.PublicKey)
		holds = func(d []byte) bool { return ok && ecdsa.VerifyASN1(p, d, sig) }
	default:
		return invalid
	}
	digest := func(first [32]byte) []byte {
		b := first[:]
		if inner.num("type") == legacyED25519 {
			b = binary.AppendUvarint(b, inner.num("timestamp"))
		}
		d := sha256.Sum256(append(b, tx[:]...))
		return d[:]
	}
	if holds(digest(metadata(x))) {
		return whole
	}
	if h, ok := beginning(x); ok && holds(digest(h)) {
		return older
	}
	return invalid
}

// keyHash is what a page holds for a key.
func keyHash(t uint64, key []byte) []byte {
	sum := sha256.Sum256(key)
	switch t {
	case rcd1:
		if len(key) != 32 {
			return nil
		}
		once := sha256.Sum256(append([]byte{1}, key...))
		sum = sha256.Sum256(once[:])
	case btc, btcLegacy:
		h := ripemd160.New()
		h.Write(sum[:])
		return h.Sum(nil)
	case eth, typedData:
		p := point(key)
		if p == nil {
			return nil
		}
		return ethcrypto.PubkeyToAddress(*p).Bytes()
	}
	return sum[:]
}

// point reads a key on secp256k1 as Accumulate does: of a short one, only the last bit of the first byte counts.
func point(key []byte) *ecdsa.PublicKey {
	var p *ecdsa.PublicKey
	var err error
	switch {
	case len(key) == 33:
		k := bytes.Clone(key)
		k[0] = 2 | k[0]&1
		p, err = ethcrypto.DecompressPubkey(k)
	case len(key) == 65 && key[0] == 4:
		p, err = ethcrypto.UnmarshalPubkey(key)
	}
	if err != nil {
		return nil
	}
	return p
}

// onSecp256k1 verifies without the rule of a low s, which Accumulate does not have.
func onSecp256k1(key, digest []byte, r, s *big.Int) bool {
	p := point(key)
	n := ethcrypto.S256().Params().N
	if p == nil || len(digest) != 32 || r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return false
	}
	if new(big.Int).Lsh(s, 1).Cmp(n) > 0 {
		s = new(big.Int).Sub(n, s) // holds exactly when the other one does
	}
	return ethcrypto.VerifySignature(ethcrypto.FromECDSAPub(p), digest, append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// looseDER reads a signature as Accumulate's own reader does for the types of Bitcoin: only the tags and that the lengths fit.
func looseDER(b []byte) (r, s *big.Int, ok bool) {
	if len(b) < 8 || b[0] != 0x30 || len(b) < int(b[1])+2 {
		return nil, nil, false
	}
	b = b[2:]
	next := func() *big.Int {
		if len(b) < 3 || b[0] != 2 || b[1] == 0 || len(b) < 2+int(b[1]) {
			return nil
		}
		v := new(big.Int).SetBytes(b[2 : 2+int(b[1])])
		b = b[2+int(b[1]):]
		return v
	}
	if r = next(); r == nil {
		return nil, nil, false
	}
	s = next()
	return r, s, s != nil
}

// networkID is the chain id that Accumulate gives a network for typed data.
func networkID(network string) *big.Int {
	name := []byte(lower(network))
	if string(name) == "mainnet" {
		return big.NewInt(281)
	}
	h := sha256.Sum256(name)
	return big.NewInt(281 | int64(binary.BigEndian.Uint16(h[30:]))<<16)
}

func hexed(b []byte) string { return hex.EncodeToString(b) }
