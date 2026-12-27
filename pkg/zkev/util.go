package zkev

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strconv"

	"golang.org/x/crypto/sha3"
)

// word is 32 bytes: a hash, or a big-endian number.
type word = [32]byte

// address is an account of the target chain.
type address = [20]byte

func keccak(parts ...[]byte) word {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	var out word
	h.Sum(out[:0])
	return out
}

func sha(parts ...[]byte) word {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out word
	h.Sum(out[:0])
	return out
}

func hexOf(b []byte) string { return "0x" + hex.EncodeToString(b) }

// unhex reads hex digits whose form the reader of the file has checked.
func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func unhexWord(s string) (w word) { copy(w[:], unhex(s)); return }

func unhexAddress(s string) (a address) { copy(a[:], unhex(s)); return }

func wordOf(n uint64) (w word) { binary.BigEndian.PutUint64(w[24:], n); return }

func wordOfAddress(a address) (w word) { copy(w[12:], a[:]); return }

// lowAddress is the address in the last 20 bytes of a word. The others are not compared (ZKEV1.md A.5, A.6).
func lowAddress(w word) (a address) { copy(a[:], w[12:]); return }

func wordOfBig(n *big.Int) (w word) { n.FillBytes(w[:]); return }

// low64 gives the number in a word, and whether it is below 2^64.
func low64(w word) (uint64, bool) {
	for _, b := range w[:24] {
		if b != 0 {
			return 0, false
		}
	}
	return binary.BigEndian.Uint64(w[24:]), true
}

func isZero(w word) bool { return w == word{} }

func dec(n uint64) string { return strconv.FormatUint(n, 10) }

// addTo is the word plus a small number, modulo 2^256.
func addTo(w word, n uint64) word {
	for i := 31; i >= 0 && n > 0; i-- {
		n += uint64(w[i])
		w[i] = byte(n)
		n >>= 8
	}
	return w
}

func less(a, b word) bool { return bytes.Compare(a[:], b[:]) < 0 }

// failure ends the check: the file is wrong, or, with unverifiable, above what this verifier takes.
type failure struct {
	name, detail string
	unverifiable bool
}

func (f *failure) Error() string { return f.name + ": " + f.detail }

func fail(name, detail string) error { return &failure{name: name, detail: detail} }

func tooLarge(detail string) error {
	return &failure{name: "too_large", detail: detail, unverifiable: true}
}
