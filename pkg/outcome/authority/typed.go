package authority

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Typed data (EIP-712) as Accumulate signs it. Its types are made from the message: a field that is empty is in no type. Only a WriteData with a
// DoubleHash entry and the header fields 1 to 4 are written here, since no other transaction has a core that is proven.

// typedField is a field that is there: its type, and its 32 bytes.
type typedField struct {
	name, kind string
	word       []byte
	in         *typed // a struct
}

// typed is a struct, its fields sorted by name.
type typed struct {
	name   string
	fields []typedField
}

func (t *typed) add(name, kind string, word []byte) {
	t.fields = append(t.fields, typedField{name, kind, word, nil})
}
func (t *typed) nest(name string, in *typed) {
	t.fields = append(t.fields, typedField{name, in.name, nil, in})
}

// types gathers the text of each struct's type.
func (t *typed) types(all map[string]string) {
	parts := []string{}
	for _, f := range t.fields {
		parts = append(parts, f.kind+" "+f.name)
		if f.in != nil {
			f.in.types(all)
		}
	}
	all[t.name] = t.name + "(" + strings.Join(parts, ",") + ")"
}

func (t *typed) hash() []byte {
	all := map[string]string{}
	t.types(all)
	names := []string{}
	for n := range all {
		if n != t.name {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	head := all[t.name]
	for _, n := range names {
		head += all[n]
	}
	out := ethcrypto.Keccak256([]byte(head))
	for _, f := range t.fields {
		if f.in != nil {
			f.word = f.in.hash()
		}
		out = append(out, f.word...)
	}
	return ethcrypto.Keccak256(out)
}

func textWord(s string) []byte { return ethcrypto.Keccak256([]byte(s)) }
func numWord(n uint64) []byte  { return binary.BigEndian.AppendUint64(make([]byte, 24), n) }

func textsWord(list []string) []byte {
	var all []byte
	for _, s := range list {
		all = append(all, textWord(s)...)
	}
	return ethcrypto.Keccak256(all)
}

var errTyped = errors.New("no typed data that is known here")

// typedDigest is what a key signs: raw is the transaction, x the signature with everything around it.
func typedDigest(raw []byte, x one) ([]byte, error) {
	header, entry, state, err := writeData(raw)
	if err != nil {
		return nil, err
	}
	head := &typed{name: "TransactionHeader"}
	if h := header.hash("initiator"); h != [32]byte{} {
		head.add("initiator", "bytes32", h[:])
	}
	if s := header.text("memo"); s != "" {
		head.add("memo", "string", textWord(s))
	}
	if b := header.bytes("metadata"); len(b) > 0 {
		head.add("metadata", "bytes", ethcrypto.Keccak256(b))
	}
	head.add("principal", "string", textWord(header.text("principal")))

	data := &typed{name: "DoubleHashDataEntry"}
	if items := entry.list("data"); len(items) > 0 {
		var all []byte
		for _, d := range items {
			all = append(all, ethcrypto.Keccak256(d.([]byte))...)
		}
		data.add("data", "bytes[]", ethcrypto.Keccak256(all))
	}
	either := &typed{name: "DataEntry"}
	either.nest("doubleHash", data)
	body := &typed{name: "WriteData"}
	body.nest("entry", either)
	if state {
		body.add("writeToState", "bool", numWord(1))
	}

	inner, way, ok := unwrap(x)
	if !ok {
		return nil, errTyped
	}
	sig := &typed{name: "SignatureMetadata"}
	if b := inner.bytes("data"); len(b) > 0 {
		sig.add("data", "bytes", ethcrypto.Keccak256(b))
	}
	if len(way) > 0 {
		slices.Reverse(way) // the outermost first
		sig.add("delegators", "string[]", textsWord(way))
	}
	if s := inner.text("memo"); s != "" {
		sig.add("memo", "string", textWord(s))
	}
	if b := inner.bytes("publicKey"); len(b) > 0 {
		sig.add("publicKey", "bytes", ethcrypto.Keccak256(b))
	}
	if s := inner.text("signer"); s != "" {
		sig.add("signer", "string", textWord(s))
	}
	if n := inner.num("signerVersion"); n != 0 {
		sig.add("signerVersion", "uint64", numWord(rounded(n)))
	}
	if n := inner.num("timestamp"); n != 0 {
		sig.add("timestamp", "uint64", numWord(rounded(n)))
	}
	sig.add("type", "string", textWord(typeName(inner.num("type"))))
	if v := inner.num("vote"); v != 0 {
		sig.add("vote", "string", textWord(enums["vote"][v]))
	}

	all := &typed{name: "Transaction"}
	all.nest("header", head)
	all.nest("signature", sig)
	all.nest("writeData", body)

	domain := &typed{name: "EIP712Domain"}
	domain.add("name", "string", textWord("Accumulate"))
	domain.add("version", "string", textWord("1.0.0"))
	id := numWord(0)
	if n := bigOf(inner["chainID"]); n != nil && n.BitLen() <= 256 {
		n.FillBytes(id)
	}
	domain.add("chainId", "uint256", id)
	return ethcrypto.Keccak256([]byte{0x19, 1}, domain.hash(), all.hash()), nil
}

// rounded is a number after its way through JSON's floating point, which Accumulate sends it.
func rounded(n uint64) uint64 { return uint64(float64(n)) }

// writeData opens a transaction that writes data.
func writeData(raw []byte) (header, entry one, state bool, err error) {
	part := func(n byte) []byte {
		if len(raw) == 0 || raw[0] != n {
			err = errTyped
			return nil
		}
		size, k := binary.Uvarint(raw[1:])
		if k <= 0 || size > uint64(len(raw)-1-k) {
			err = errTyped
			return nil
		}
		b := raw[1+k : 1+k+int(size)]
		raw = raw[1+k+int(size):]
		return b
	}
	h := part(1)
	b := part(2)
	if err != nil || len(raw) > 0 {
		return nil, nil, false, errTyped
	}
	if header, err = decode("header", h); err != nil {
		return nil, nil, false, err
	}
	for _, k := range []string{"expire", "holdUntil", "authorities"} {
		if header[k] != nil {
			return nil, nil, false, errTyped
		}
	}
	if !bytes.HasPrefix(b, []byte{1, 5}) {
		return nil, nil, false, errTyped
	}
	raw = b[2:]
	e := part(2)
	if err != nil {
		return nil, nil, false, err
	}
	if len(raw) > 0 && !bytes.Equal(raw, []byte{4, 1}) {
		return nil, nil, false, errTyped
	}
	if entry, err = decodeUnion("entry", e); err != nil || entry.num("type") != 3 {
		return nil, nil, false, errTyped
	}
	return header, entry, len(raw) > 0, nil
}
