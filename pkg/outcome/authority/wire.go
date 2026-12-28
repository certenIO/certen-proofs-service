// Package authority shows who approved a leg: the addition "authority" of zkev/1 (ZKEV1.md 9.6). It captures the accounts of the
// approvers from Accumulate, builds the addition, and checks one by the same rules as the offline verifier.
package authority

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// kind is how a field is written.
type kind uint8

const (
	number kind = iota
	text
	link // a URL
	txid
	blob
	hash32
	flag
	big256
	moment
	enum
	object // a struct of one form
	union  // a struct whose first field names its form
	bitSet // a set, as a number; its JSON is a list of places
)

type field struct {
	n    byte
	name string // its name in JSON; empty: the JSON has its fields beside the others
	kind kind
	of   string
	many bool
	kept bool // written also when it is empty
}

// one is a decoded struct. A union has its type under "type".
type one map[string]any

var enums = map[string][]string{
	"vote": {"accept", "reject", "abstain", "suggest"},
	"book": {"normal", "validator", "operator"},
	"kind": {15: "updateKeyPage", 21: "updateAccountAuth"}, // the two that a page may forbid
}

type member struct {
	n    uint64
	name string // in JSON
}

var unions = map[string][]member{
	"account": {{2, "identity"}, {9, "keyPage"}, {10, "keyBook"}, {11, "dataAccount"}, {15, "liteIdentity"}},
	"body": {{1, "createIdentity"}, {12, "createKeyPage"}, {13, "createKeyBook"}, {15, "updateKeyPage"}, {17, "burnCredits"}, {22, "updateKey"},
		{49, "syntheticCreateIdentity"}, {52, "syntheticDepositCredits"}},
	"entry":     {{1, "accumulate"}, {3, "doubleHash"}},
	"operation": {{1, "update"}, {2, "remove"}, {3, "add"}, {4, "setThreshold"}, {5, "updateAllowed"}, {6, "setRejectThreshold"}, {7, "setResponseThreshold"}},
	"signature": {{1, "legacyED25519"}, {2, "ed25519"}, {3, "rcd1"}, {8, "btc"}, {9, "btclegacy"}, {10, "eth"}, {11, "delegated"}, {13, "authority"},
		{14, "rsaSha256"}, {15, "ecdsaSha256"}, {16, "typedData"}},
	"message": {{6, "signatureRequest"}, {7, "creditPayment"}},
}

// keySignature is what most signatures of a key hold.
func keySignature(more ...field) []field {
	return append([]field{{n: 2, name: "publicKey", kind: blob}, {n: 3, name: "signature", kind: blob}, {n: 4, name: "signer", kind: link},
		{n: 5, name: "signerVersion"}, {n: 6, name: "timestamp"}, {n: 7, name: "vote", kind: enum, of: "vote"},
		{n: 8, name: "transactionHash", kind: hash32}, {n: 9, name: "memo", kind: text}, {n: 10, name: "data", kind: blob}}, more...)
}

func entryOf(names ...string) []field {
	var out []field
	for i, x := range names {
		out = append(out, field{n: byte(i + 2), name: x, kind: object, of: "keyParams"})
	}
	return out
}

var threshold = []field{{n: 2, name: "threshold"}}

var forms = map[string][]field{
	"auth":      {{n: 1, name: "authorities", kind: object, of: "authorityEntry", many: true}},
	"keyParams": {{n: 1, name: "keyHash", kind: blob}, {n: 2, name: "delegate", kind: link}},
	"keySpec":   {{n: 1, name: "publicKeyHash", kind: blob}, {n: 2, name: "lastUsedOn"}, {n: 3, name: "delegate", kind: link}},
	"origin":    {{n: 1, name: "cause", kind: txid}, {n: 3, name: "initiator", kind: link}, {n: 4, name: "feeRefund"}, {n: 5, name: "index"}},
	"expire":    {{n: 1, name: "atTime", kind: moment}},
	"hold":      {{n: 1, name: "minorBlock"}},

	"decision": {{n: 1, name: "signerVersion"}, {n: 2, name: "keyCount"}, {n: 3, name: "acceptThreshold"}, {n: 4, name: "rejectThreshold"},
		{n: 5, name: "responseThreshold"}, {n: 6, name: "signatures", kind: hash32, many: true}},
	"authorityEntry": {{n: 1, name: "url", kind: link}, {n: 2, name: "disabled", kind: flag}},
	"header": {{n: 1, name: "principal", kind: link}, {n: 2, name: "initiator", kind: hash32}, {n: 3, name: "memo", kind: text}, {n: 4, name: "metadata", kind: blob},
		{n: 5, name: "expire", kind: object, of: "expire"}, {n: 6, name: "holdUntil", kind: object, of: "hold"}, {n: 7, name: "authorities", kind: link, many: true}},

	"account:identity": {{n: 2, name: "url", kind: link}, {n: 3, kind: object, of: "auth", kept: true}},
	"account:keyPage": {{n: 2, name: "url", kind: link}, {n: 3, name: "creditBalance"}, {n: 4, name: "acceptThreshold"}, {n: 5, name: "rejectThreshold"},
		{n: 6, name: "responseThreshold"}, {n: 7, name: "blockThreshold"}, {n: 8, name: "version"}, {n: 9, name: "keys", kind: object, of: "keySpec", many: true},
		{n: 10, name: "transactionBlacklist", kind: bitSet}},
	"account:keyBook": {{n: 2, name: "url", kind: link}, {n: 3, name: "bookType", kind: enum, of: "book"}, {n: 4, kind: object, of: "auth", kept: true},
		{n: 5, name: "pageCount"}},
	"account:dataAccount":  {{n: 2, name: "url", kind: link}, {n: 3, kind: object, of: "auth", kept: true}, {n: 4, name: "entry", kind: union, of: "entry"}},
	"account:liteIdentity": {{n: 2, name: "url", kind: link}, {n: 3, name: "creditBalance"}, {n: 4, name: "lastUsedOn"}},

	"entry:accumulate": {{n: 2, name: "data", kind: blob, many: true}},
	"entry:doubleHash": {{n: 2, name: "data", kind: blob, many: true}},

	"body:createIdentity": {{n: 2, name: "url", kind: link}, {n: 3, name: "keyHash", kind: blob}, {n: 4, name: "keyBookUrl", kind: link},
		{n: 6, name: "authorities", kind: link, many: true}},
	"body:createKeyPage": {{n: 2, name: "keys", kind: object, of: "keyParams", many: true}},
	"body:createKeyBook": {{n: 2, name: "url", kind: link}, {n: 3, name: "publicKeyHash", kind: blob}, {n: 5, name: "authorities", kind: link, many: true}},
	"body:updateKeyPage": {{n: 2, name: "operation", kind: union, of: "operation", many: true}},
	"body:burnCredits":   {{n: 2, name: "amount"}},
	"body:updateKey":     {{n: 2, name: "newKeyHash", kind: blob}},
	"body:syntheticCreateIdentity": {{n: 2, kind: object, of: "origin", kept: true},
		{n: 3, name: "accounts", kind: union, of: "account", many: true}},
	"body:syntheticDepositCredits": {{n: 2, kind: object, of: "origin", kept: true}, {n: 3, name: "amount"}, {n: 4, name: "acmeRefundAmount", kind: big256},
		{n: 5, name: "isRefund", kind: flag}},

	"operation:update": entryOf("oldEntry", "newEntry"), "operation:remove": entryOf("entry"), "operation:add": entryOf("entry"),
	"operation:setThreshold": threshold, "operation:setRejectThreshold": threshold, "operation:setResponseThreshold": threshold,
	"operation:updateAllowed": {{n: 2, name: "allow", kind: enum, of: "kind", many: true}, {n: 3, name: "deny", kind: enum, of: "kind", many: true}},

	"signature:legacyED25519": {{n: 2, name: "timestamp"}, {n: 3, name: "publicKey", kind: blob}, {n: 4, name: "signature", kind: blob},
		{n: 5, name: "signer", kind: link}, {n: 6, name: "signerVersion"}, {n: 7, name: "vote", kind: enum, of: "vote"}, {n: 8, name: "transactionHash", kind: hash32}},
	"signature:ed25519": keySignature(), "signature:rcd1": keySignature(), "signature:btc": keySignature(), "signature:btclegacy": keySignature(),
	"signature:eth": keySignature(), "signature:rsaSha256": keySignature(), "signature:ecdsaSha256": keySignature(),
	"signature:typedData": keySignature(field{n: 11, name: "chainID", kind: big256}),
	"signature:delegated": {{n: 2, name: "signature", kind: union, of: "signature"}, {n: 3, name: "delegator", kind: link}},
	"signature:authority": {{n: 2, name: "origin", kind: link}, {n: 3, name: "authority", kind: link}, {n: 4, name: "vote", kind: enum, of: "vote"},
		{n: 5, name: "txID", kind: txid}, {n: 6, name: "cause", kind: txid}, {n: 7, name: "delegator", kind: link, many: true}, {n: 8, name: "memo", kind: text},
		{n: 9, name: "decision", kind: object, of: "decision"}}, // since KourouPatch1

	"message:signatureRequest": {{n: 2, name: "authority", kind: link}, {n: 3, name: "txID", kind: txid}, {n: 4, name: "cause", kind: txid}},
	"message:creditPayment": {{n: 2, name: "paid"}, {n: 3, name: "payer", kind: link}, {n: 4, name: "initiator", kind: flag}, {n: 5, name: "txID", kind: txid},
		{n: 6, name: "cause", kind: txid}},
}

// The one spelling of a URL and of a transaction's id (SPEC-B B-2.3 and B-2.8).
var (
	urlText  = regexp.MustCompile(`^acc://[A-Za-z0-9.-]+(/[A-Za-z0-9._~$&+=:@-]+)*$`)
	txidText = regexp.MustCompile(`^acc://[0-9a-f]{64}@[A-Za-z0-9.-]+(/[A-Za-z0-9._~$&+=:@-]+)*$`)
)

func spelled(k kind, s string) bool {
	switch k {
	case link:
		return urlText.MatchString(s)
	case txid:
		return txidText.MatchString(s)
	}
	return utf8.ValidString(s)
}

const emptyStruct = 0x80 // stands for a struct without any field

var errWire = errors.New("no strict encoding")

// encode writes a struct of a form.
func encode(form string, x one) ([]byte, error) {
	out, err := encodeFields(nil, forms[form], x)
	if err == nil && len(out) == 0 {
		out = []byte{emptyStruct}
	}
	return out, err
}

func encodeUnion(kind string, x one) ([]byte, error) {
	t, ok := x["type"].(uint64)
	for _, m := range unions[kind] {
		if ok && m.n == t {
			return encodeFields(binary.AppendUvarint([]byte{1}, t), forms[kind+":"+m.name], x)
		}
	}
	return nil, fmt.Errorf("%w: a %s of type %d", errWire, kind, t)
}

func encodeFields(out []byte, fields []field, x one) ([]byte, error) {
	for _, f := range fields {
		var v any = x // the fields of a nested struct without a name stand beside the others
		if f.name != "" {
			if v = x[f.name]; v == nil {
				continue
			}
		}
		list, ok := v.([]any)
		if !f.many {
			list, ok = []any{v}, true
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s is no list", errWire, f.name)
		}
		for _, v := range list {
			var err error
			if out, err = encodeField(append(out, f.n), f, v); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func encodeField(out []byte, f field, v any) ([]byte, error) {
	sized := func(b []byte) []byte { return append(binary.AppendUvarint(out, uint64(len(b))), b...) }
	switch v := v.(type) {
	case uint64:
		return binary.AppendUvarint(out, v), nil
	case int64:
		return binary.AppendVarint(out, v), nil
	case bool:
		return append(out, map[bool]byte{true: 1}[v]), nil
	case string:
		if !spelled(f.kind, v) {
			return nil, fmt.Errorf("%w: %s", errWire, f.name)
		}
		return sized([]byte(v)), nil
	case [32]byte:
		return append(out, v[:]...), nil
	case []byte:
		return sized(v), nil
	case *big.Int:
		return sized(v.Bytes()), nil
	case one:
		b, err := []byte(nil), error(nil)
		if f.kind == union {
			b, err = encodeUnion(f.of, v)
		} else {
			b, err = encode(f.of, v)
		}
		return sized(b), err
	}
	return nil, fmt.Errorf("%w: %s", errWire, f.name)
}

// decode reads a struct of a form. It takes only what encode writes, so one meaning has one spelling.
func decode(form string, raw []byte) (one, error) {
	x := one{}
	if len(raw) != 1 || raw[0] != emptyStruct {
		if err := decodeFields(x, forms[form], raw); err != nil {
			return nil, err
		}
	}
	return same(x, raw, func() ([]byte, error) { return encode(form, x) })
}

// mostDelegations is how many delegations a signature may have around it: Accumulate takes no more, and the time to read one grows with the square and more.
const mostDelegations = 64

// tooDeep counts the delegated signatures that stand around one another, without reading them.
func tooDeep(raw []byte) bool {
	// the numbers are read as decodeUnion reads them, which takes a longer writing of one before it refuses it
	for depth := 0; len(raw) > 1 && raw[0] == 1; depth++ {
		t, n := binary.Uvarint(raw[1:])
		if n <= 0 || t != 11 || len(raw) <= 1+n || raw[1+n] != 2 {
			return false
		}
		if depth == mostDelegations {
			return true
		}
		_, m := binary.Uvarint(raw[2+n:])
		if m <= 0 {
			return false
		}
		raw = raw[2+n+m:]
	}
	return false
}

func decodeUnion(kind string, raw []byte) (one, error) {
	if len(raw) < 2 || raw[0] != 1 || kind == "signature" && tooDeep(raw) {
		return nil, errWire
	}
	t, n := binary.Uvarint(raw[1:])
	for _, m := range unions[kind] {
		if n > 0 && m.n == t {
			x := one{"type": t}
			if err := decodeFields(x, forms[kind+":"+m.name], raw[1+n:]); err != nil {
				return nil, err
			}
			return same(x, raw, func() ([]byte, error) { return encodeUnion(kind, x) })
		}
	}
	return nil, fmt.Errorf("%w: a %s of type %d", errWire, kind, t)
}

func same(x one, raw []byte, again func() ([]byte, error)) (one, error) {
	if b, err := again(); err != nil || !bytes.Equal(b, raw) {
		return nil, errWire
	}
	return x, nil
}

func decodeFields(x one, fields []field, raw []byte) error {
	for _, f := range fields {
		for seen := false; len(raw) > 0 && raw[0] == f.n && (f.many || !seen); seen = true {
			v, rest, err := decodeField(f, raw[1:])
			if err != nil {
				return err
			}
			raw = rest
			switch {
			case f.many:
				list, _ := x[f.name].([]any)
				x[f.name] = append(list, v)
			case f.name == "":
				for k, v := range v.(one) {
					x[k] = v
				}
			default:
				x[f.name] = v
			}
		}
	}
	if len(raw) > 0 {
		return fmt.Errorf("%w: a field that does not belong there", errWire)
	}
	return nil
}

func decodeField(f field, raw []byte) (any, []byte, error) {
	switch f.kind {
	case hash32:
		if len(raw) < 32 || [32]byte(raw) == ([32]byte{}) {
			return nil, nil, errWire
		}
		return [32]byte(raw), raw[32:], nil
	case moment:
		v, n := binary.Varint(raw)
		if n <= 0 {
			return nil, nil, errWire
		}
		return v, raw[n:], nil
	}
	v, n := binary.Uvarint(raw)
	if n <= 0 {
		return nil, nil, errWire
	}
	raw = raw[n:]
	switch f.kind {
	case number, enum, bitSet, flag:
		if v == 0 && !f.many && f.kind != bitSet || f.kind == flag && v != 1 || f.kind == enum && !named(f.of, v) {
			return nil, nil, errWire
		}
		if f.kind == flag {
			return true, raw, nil
		}
		return v, raw, nil
	}
	if v > uint64(len(raw)) || v == 0 && !f.many && f.kind != big256 {
		return nil, nil, errWire
	}
	b, raw := raw[:v], raw[v:]
	switch f.kind {
	case text, link, txid:
		return string(b), raw, nil
	case blob:
		return bytes.Clone(b), raw, nil
	case big256:
		return new(big.Int).SetBytes(b), raw, nil
	case object:
		x, err := decode(f.of, b)
		return x, raw, err
	case union:
		x, err := decodeUnion(f.of, b)
		return x, raw, err
	}
	return nil, nil, errWire
}

func named(of string, v uint64) bool { return v < uint64(len(enums[of])) && enums[of][v] != "" }

// fromJSON reads a union as an API shows it. A node is not believed: whoever calls this compares the hash of the encoding with the chain's
// entry. What is not known here is left out, and then the hash differs.
func fromJSON(kind string, raw json.RawMessage) (one, error) {
	v, err := numbered(raw)
	if err != nil {
		return nil, err
	}
	return unionJSON(kind, v)
}

func numbered(raw json.RawMessage) (v map[string]any, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return v, d.Decode(&v)
}

func unionJSON(kind string, v map[string]any) (one, error) {
	for x, depth := v, 0; kind == "signature" && x != nil; depth++ {
		if x, _ = x["signature"].(map[string]any); depth > mostDelegations {
			return nil, fmt.Errorf("%w: a signature delegated more than %d times", errWire, mostDelegations)
		}
	}
	name, _ := v["type"].(string)
	for _, m := range unions[kind] {
		if strings.EqualFold(m.name, name) {
			x := one{"type": m.n}
			return x, fieldsJSON(x, forms[kind+":"+m.name], v)
		}
	}
	return nil, fmt.Errorf("%w: a %s that is not known here: %.40q", errWire, kind, name)
}

func fieldsJSON(x one, fields []field, v map[string]any) error {
	for _, f := range fields {
		if f.name == "" {
			if err := fieldsJSON(x, forms[f.of], v); err != nil {
				return err
			}
			continue
		}
		w := v[f.name]
		if w == nil {
			continue
		}
		list, isList := w.([]any)
		if !f.many {
			list, isList = []any{w}, true
		}
		if !isList {
			return fmt.Errorf("%w: %s", errWire, f.name)
		}
		var all []any
		for _, w := range list {
			y, err := valueJSON(f, w)
			if err != nil {
				return fmt.Errorf("%s: %w", f.name, err)
			}
			if y != nil {
				all = append(all, y)
			}
		}
		if f.many && len(all) > 0 {
			x[f.name] = all
		} else if len(all) > 0 {
			x[f.name] = all[0]
		}
	}
	return nil
}

// valueJSON gives nil for a zero value that is not written. In a list every value is written.
func valueJSON(f field, v any) (any, error) {
	unless := func(zero bool, x any) (any, error) {
		if zero && !f.many {
			return nil, nil
		}
		return x, nil
	}
	switch v := v.(type) {
	case json.Number:
		var u uint64
		if f.kind != number || json.Unmarshal([]byte(v), &u) != nil {
			return nil, errWire
		}
		return unless(u == 0, u)
	case bool:
		if f.kind != flag {
			return nil, errWire
		}
		return unless(!v, v)
	case []any:
		if f.kind != bitSet {
			return nil, errWire
		}
		sum := uint64(0)
		for _, x := range v {
			switch x {
			case "updateKeyPage":
				sum |= 1 << 1
			case "updateAccountAuth":
				sum |= 1 << 2
			default:
				return nil, errWire
			}
		}
		return sum, nil
	case map[string]any:
		if f.kind == union {
			return unionJSON(f.of, v)
		}
		x := one{}
		if f.kind != object {
			return nil, errWire
		}
		if err := fieldsJSON(x, forms[f.of], v); err != nil {
			return nil, err
		}
		return unless(len(x) == 0 && f.of == "keyParams", x) // elsewhere a pointer, whose empty struct is written
	case string:
		return textJSON(f, v, unless)
	}
	return nil, errWire
}

func textJSON(f field, s string, unless func(bool, any) (any, error)) (any, error) {
	switch f.kind {
	case text, link, txid:
		return unless(s == "", s)
	case blob, hash32:
		b, err := hex.DecodeString(s)
		if err != nil || f.kind == hash32 && len(b) != 32 {
			return nil, errWire
		}
		if f.kind == hash32 {
			return unless([32]byte(b) == [32]byte{}, [32]byte(b))
		}
		return unless(len(b) == 0, b)
	case big256:
		if n, ok := new(big.Int).SetString(s, 10); ok && n.Sign() >= 0 {
			return n, nil
		}
	case moment:
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return unless(t.IsZero(), t.Unix())
		}
	case enum:
		for i, name := range enums[f.of] {
			if name != "" && strings.EqualFold(name, s) {
				return unless(i == 0, uint64(i))
			}
		}
	}
	return nil, errWire
}
