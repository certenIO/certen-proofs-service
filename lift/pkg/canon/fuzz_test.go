package canon

import (
	"bytes"
	"testing"
)

// Q4: Parse never panics, and whatever it accepts re-encodes to exactly the same bytes (canonical form is unique).
func FuzzParse(f *testing.F) {
	for _, s := range []string{`{}`, `[]`, `{"a":"0x00","b":[1,2],"c":null,"d":true}`, `"x"`, `0`, `4294967295`, `{"b":1,"a":2}`, `{"a":1,"a":2}`, ` {}`, `1.0`, `-1`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Parse(data)
		if err != nil {
			return
		}
		out, err := Encode(v)
		if err != nil {
			t.Fatalf("accepted %q but cannot encode: %v", data, err)
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("accepted %q, re-encodes as %q", data, out)
		}
	})
}
