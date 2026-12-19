// Package canon is the canonical JSON of the write-back entry (DESIGN_SPEC 9 W3): UTF-8, object keys sorted by code
// point, no insignificant whitespace, no floats, Uint<8/16/32> as JSON numbers, Uint<64> and wider as decimal
// strings, byte strings as lowercase 0x-hex, no duplicate keys. Values are built from the typed constructors below
// (Obj, Arr, Str, Num, Dec, Hex), so a non-canonical value cannot be expressed; Parse reads canonical bytes back
// strictly (re-encoding must give the same bytes).
package canon

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Value is a canonical JSON value.
type Value interface{ enc(*bytes.Buffer) }

type (
	object map[string]Value
	array  []Value
	str    string
	num    uint32
	boolV  bool
	null   struct{}
)

// Obj is an object; keys must be distinct (a map cannot hold duplicates).
func Obj(m map[string]Value) Value { return object(m) }

// Arr is an array.
func Arr(v ...Value) Value { return array(v) }

// Str is a UTF-8 string (refused at encoding if not valid UTF-8).
func Str(s string) Value { return str(s) }

// Num is a Uint<8>, Uint<16> or Uint<32>: a JSON number.
func Num(n uint32) Value { return num(n) }

// Dec is a Uint<64> or wider: a decimal string.
func Dec(n uint64) Value { return str(strconv.FormatUint(n, 10)) }

// DecBig is an unsigned big integer as a decimal string.
func DecBig(n *big.Int) Value { return str(n.String()) }

// Hex is a byte string: lowercase 0x-hex.
func Hex(b []byte) Value { return str("0x" + hex.EncodeToString(b)) }

// Bool and Null for completeness of the reader.
func Bool(b bool) Value { return boolV(b) }
func Null() Value       { return null{} }

func (o object) enc(b *bytes.Buffer) {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return lessCodePoint(keys[i], keys[j]) })
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		str(k).enc(b)
		b.WriteByte(':')
		o[k].enc(b)
	}
	b.WriteByte('}')
}

func (a array) enc(b *bytes.Buffer) {
	b.WriteByte('[')
	for i, v := range a {
		if i > 0 {
			b.WriteByte(',')
		}
		v.enc(b)
	}
	b.WriteByte(']')
}

// str: JSON string with only the escapes JSON requires (quote, backslash, controls as \u00XX), non-ASCII as UTF-8.
func (s str) enc(b *bytes.Buffer) {
	b.WriteByte('"')
	for _, r := range string(s) {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

func (n num) enc(b *bytes.Buffer)   { b.WriteString(strconv.FormatUint(uint64(n), 10)) }
func (v boolV) enc(b *bytes.Buffer) { b.WriteString(strconv.FormatBool(bool(v))) }
func (null) enc(b *bytes.Buffer)    { b.WriteString("null") }

// lessCodePoint orders by Unicode code point (Go strings compare by UTF-8 bytes, which is the same order for valid
// UTF-8; written out so the rule is explicit).
func lessCodePoint(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	for i := 0; i < len(ra) && i < len(rb); i++ {
		if ra[i] != rb[i] {
			return ra[i] < rb[i]
		}
	}
	return len(ra) < len(rb)
}

// Encode is the canonical bytes of v. Every string must be valid UTF-8.
func Encode(v Value) ([]byte, error) {
	if err := check(v); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	v.enc(&b)
	return b.Bytes(), nil
}

func check(v Value) error {
	switch x := v.(type) {
	case object:
		for k, e := range x {
			if !utf8.ValidString(k) {
				return errors.New("canon: key is not UTF-8")
			}
			if e == nil {
				return fmt.Errorf("canon: key %q has no value", k)
			}
			if err := check(e); err != nil {
				return err
			}
		}
	case array:
		for _, e := range x {
			if e == nil {
				return errors.New("canon: array element has no value")
			}
			if err := check(e); err != nil {
				return err
			}
		}
	case str:
		if !utf8.ValidString(string(x)) {
			return errors.New("canon: string is not UTF-8")
		}
	case nil:
		return errors.New("canon: no value")
	}
	return nil
}

// Parse reads canonical bytes: duplicate keys, floats, signs, exponents, numbers above Uint<32>, whitespace, trailing
// data and any byte sequence that does not re-encode to itself are refused.
func Parse(data []byte) (Value, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("canon: not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := parse(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, errors.New("canon: trailing data")
	}
	again, err := Encode(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, data) {
		return nil, errors.New("canon: not in canonical form")
	}
	return v, nil
}

func parse(d *json.Decoder) (Value, error) {
	t, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("canon: %w", err)
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			o := object{}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, fmt.Errorf("canon: %w", err)
				}
				k := kt.(string)
				if _, dup := o[k]; dup {
					return nil, fmt.Errorf("canon: duplicate key %q", k)
				}
				if o[k], err = parse(d); err != nil {
					return nil, err
				}
			}
			d.Token()
			return o, nil
		case '[':
			a := array{}
			for d.More() {
				v, err := parse(d)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			d.Token()
			return a, nil
		}
	case string:
		return str(x), nil
	case json.Number:
		s := string(x)
		if strings.ContainsAny(s, ".eE+-") {
			return nil, fmt.Errorf("canon: number %s is not a Uint<32>", s)
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("canon: number %s is not a Uint<32>", s)
		}
		return num(n), nil
	case bool:
		return boolV(x), nil
	case nil:
		return null{}, nil
	}
	return nil, errors.New("canon: unexpected token")
}
