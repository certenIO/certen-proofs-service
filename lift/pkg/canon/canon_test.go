package canon

import (
	"math/big"
	"strings"
	"testing"
)

func TestEncodeCanonical(t *testing.T) {
	v := Obj(map[string]Value{
		"z": Num(1), "a": Arr(Dec(18446744073709551615), Hex([]byte{0xAB, 0x01}), Str("é\"\\\n")),
		"é": Bool(true), "B": Null(), "m": DecBig(new(big.Int).Lsh(big.NewInt(1), 100)),
		"aa": Obj(map[string]Value{}), "a\u0000": Arr(),
	})
	b, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"B":null,"a":["18446744073709551615","0xab01","é\"\\\u000a"],"a\u0000":[],"aa":{},"m":"1267650600228229401496703205376","z":1,"é":true}`
	if string(b) != want {
		t.Fatalf("\n%s\n%s", b, want)
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := Encode(back); string(again) != want {
		t.Fatal("round trip")
	}
}

// Code-point order equals UTF-8 byte order; an astral character sorts after every BMP one.
func TestKeyOrder(t *testing.T) {
	b, _ := Encode(Obj(map[string]Value{"\U0001F600": Num(1), "￿": Num(2), "~": Num(3)}))
	if string(b) != "{\"~\":3,\"￿\":2,\"\U0001F600\":1}" {
		t.Fatal(string(b))
	}
	if !lessCodePoint("a", "ab") || lessCodePoint("ab", "a") || lessCodePoint("a", "a") {
		t.Fatal("prefix order")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"duplicate key":   `{"a":1,"a":2}`,
		"whitespace":      `{"a": 1}`,
		"unsorted":        `{"b":1,"a":2}`,
		"float":           `{"a":1.0}`,
		"exponent":        `{"a":1e3}`,
		"negative":        `{"a":-1}`,
		"above Uint32":    `{"a":4294967296}`,
		"leading zero":    `{"a":01}`,
		"escaped slash":   `{"a":"\/"}`,
		"needless escape": `{"a":"\u0041"}`,
		"upper escape":    `{"a":"\u000A"}`,
		"trailing":        `{"a":1}{}`,
		"not utf8":        "{\"a\":\"\xff\"}",
		"truncated":       `{"a":`,
		"bad key":         `{1:2}`,
		"bad array":       `[1,`,
		"empty":           ``,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted %s", name, s)
		}
	}
	for _, s := range []string{`{"a":4294967295}`, `[true,false,null,"x"]`, `"s"`, `0`} {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestEncodeRefuses(t *testing.T) {
	for name, v := range map[string]Value{
		"bad string":    Str("\xff"),
		"bad key":       Obj(map[string]Value{"\xff": Num(1)}),
		"nil value":     Obj(map[string]Value{"a": nil}),
		"nil element":   Arr(Num(1), nil),
		"nested":        Arr(Obj(map[string]Value{"a": Str("\xfe")})),
		"nested object": Obj(map[string]Value{"a": Arr(Str("\xfe"))}),
		"nil":           nil,
	} {
		if _, err := Encode(v); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	if _, err := Parse([]byte(`"` + strings.Repeat("x", 3) + `"`)); err != nil {
		t.Fatal(err)
	}
}
