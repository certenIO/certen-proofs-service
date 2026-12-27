package worker

import (
	"strings"
	"testing"
)

// encoding/json takes U+017F for an s and U+212A for a k: a name written with one is the same name, and does not stand beside it.
func TestANameInOtherLettersIsTheSameName(t *testing.T) {
	t.Parallel()
	long, kelvin := string(rune(0x17F)), string(rune(0x212A))
	for _, line := range []string{`{"effects":"a","effect` + long + `":"b"}`, `{"more":{"key":1,"` + kelvin + `ey":2}}`, `{"more":[{"S":1,"` + long + `":2}]}`, `{"effects":"a","EFFECTS":"b"}`} {
		var a verdict
		if err := a.read([]byte(line)); err == nil || !strings.Contains(err.Error(), "stands twice") {
			t.Errorf("%s: %v", line, err)
		}
	}
	var a verdict
	if err := a.read([]byte(`{"more":{"s":1,"t":2,"` + string(rune(0xDF)) + `":3,"ss":4}}`)); err != nil {
		t.Error(err)
	}
}
