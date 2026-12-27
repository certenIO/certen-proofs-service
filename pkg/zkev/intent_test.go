package zkev

import (
	"bytes"
	"strings"
	"testing"
)

func uv(n uint64) []byte {
	var out []byte
	for ; n >= 0x80; n >>= 7 {
		out = append(out, byte(n)|0x80)
	}
	return append(out, byte(n))
}

func lv(parts ...[]byte) []byte {
	b := bytes.Join(parts, nil)
	return append(uv(uint64(len(b))), b...)
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestIntentForms: the one encoding of the Accumulate transaction (ZKEV1.md A.2).
func TestIntentForms(t *testing.T) {
	initiator := join([]byte{2}, bytes.Repeat([]byte{7}, 32))
	head := join([]byte{1}, lv([]byte("acc://a.acme/k")), initiator)
	entry := join([]byte{1, 3, 2}, lv([]byte("one")), []byte{2}, lv())
	body := join([]byte{1, 5, 2}, lv(entry))
	tx := func(head, body []byte) []byte { return join([]byte{1}, lv(head), []byte{2}, lv(body)) }
	memo := join([]byte{3}, lv([]byte("memo")))
	for name, b := range map[string][]byte{
		"plain":       tx(head, body),
		"with-state":  tx(head, append(append([]byte{}, body...), 4, 1)),
		"memo":        tx(join(head, memo), body),
		"field-7":     tx(join(head, []byte{7}, lv([]byte("a")), []byte{7}, lv([]byte("b"))), body),
		"field-8":     tx(join(head, []byte{8}, lv([]byte("a"))), body),
		"one-item":    tx(head, join([]byte{1, 5, 2}, lv([]byte{1, 3, 2, 0}))),
		"head-of-63":  tx(join(head, []byte{3}, lv(make([]byte, 63-len(head)-2))), body),
		"no-first-id": tx(join([]byte{1}, lv([]byte("acc://a.acme/k"))), body),
	} {
		in, err := parseIntent(b)
		if err != nil || in.principal != "acc://a.acme/k" || len(in.items) == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"empty":            {},
		"end":              append(tx(head, body), 0),
		"cut":              tx(head, body)[:40],
		"body-first":       join([]byte{2}, lv(body), []byte{1}, lv(head)),
		"other-field":      join([]byte{1}, lv(head), []byte{3}, lv(body)),
		"head-of-64":       tx(join(head, []byte{3}, lv(make([]byte, 64-len(head)-2))), body),
		"no-principal":     tx(initiator, body),
		"field-0":          tx(join([]byte{0}, lv([]byte("a")), head), body),
		"field-9":          tx(join(head, []byte{9}, lv([]byte("a"))), body),
		"falling":          tx(join(head, []byte{4}, lv([]byte("a")), memo), body),
		"twice":            tx(join(head, memo, memo), body),
		"empty-memo":       tx(join(head, []byte{3, 0}), body),
		"zero-initiator":   tx(join([]byte{1}, lv([]byte("acc://a.acme/k")), []byte{2}, make([]byte, 32)), body),
		"short-initiator":  tx(join([]byte{1}, lv([]byte("acc://a.acme/k")), []byte{2}, make([]byte, 31)), body),
		"principal-utf8":   tx(join([]byte{1}, lv([]byte("acc://\xc3\xa9.acme/k")), initiator), body),
		"head-value-cut":   tx(join(head, []byte{3, 5, 1}), body),
		"head-ends-in-tag": tx(join(head, []byte{3}), body),
		"other-type":       tx(head, join([]byte{1, 6, 2}, lv(entry))),
		"body-end":         tx(head, append(append([]byte{}, body...), 0)),
		"state-0":          tx(head, append(append([]byte{}, body...), 4, 0)),
		"state-twice":      tx(head, append(append([]byte{}, body...), 4, 1, 4, 1)),
		"field-3":          tx(head, append(append([]byte{}, body...), 3, 1)),
		"no-entry":         tx(head, []byte{1, 5}),
		"entry-type":       tx(head, join([]byte{1, 5, 2}, lv([]byte{1, 2, 2, 0}))),
		"entry-field":      tx(head, join([]byte{1, 5, 2}, lv([]byte{1, 3, 3, 0}))),
		"no-item":          tx(head, join([]byte{1, 5, 2}, lv([]byte{1, 3}))),
		"item-cut":         tx(head, join([]byte{1, 5, 2}, lv([]byte{1, 3, 2, 5, 1}))),
		"long-number":      join([]byte{0x81, 0}, lv(head), []byte{2}, lv(body)),
		"above-64-bits":    join(bytes.Repeat([]byte{0xff}, 9), []byte{2}, lv(head)),
		"eleven-bytes":     join(bytes.Repeat([]byte{0x80}, 10), []byte{1}),
		"no-end-of-number": bytes.Repeat([]byte{0xff}, 9),
		"long-value":       join([]byte{1}, uv(1<<24), make([]byte, 1<<24)),
	} {
		if _, err := parseIntent(b); nameOf(err) != "intent_encoding" {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := &varReader{b: append(bytes.Repeat([]byte{0xff}, 9), 1)}
	if n := r.uv(); n != 1<<64-1 || r.bad {
		t.Error("the largest number is not read")
	}
}

// TestIndexForms: item 0 (ZKEV1.md A.3).
func TestIndexForms(t *testing.T) {
	leg := func(chain, kind uint64) []word {
		kernel := address{19: byte(chain)}
		return []word{wordOf(chain), wordOfAddress(kernel), wordOf(kind), {1}, {2}, wordOf(10), wordOf(10 + 604800), {}}
	}
	index := func(legs ...[]word) []word {
		out := []word{indexMagic, wordOf(1), wordOf(uint64(len(legs)))}
		for _, l := range legs {
			out = append(out, l...)
		}
		return out
	}
	flat := func(w []word) (b []byte) {
		for _, x := range w {
			b = append(b, x[:]...)
		}
		return b
	}
	var many [][]word
	for i := uint64(1); i < 18; i++ {
		many = append(many, leg(i, 1))
	}
	for name, w := range map[string][]word{"one": index(leg(1, 1)), "control": index(leg(1, 2)), "two": index(leg(1, 1), leg(2, 1)), "16": index(many[:16]...)} {
		if _, wrong := parseIndex(flat(w)); wrong != "" {
			t.Errorf("%s: %s", name, wrong)
		}
	}
	change := func(at int, v word) []byte {
		w := index(leg(1, 1), leg(2, 1))
		w[at] = v
		return flat(w)
	}
	late, high := wordOf(1), word{23: 1}
	late[0] = 1
	for name, b := range map[string][]byte{"empty": {}, "no-leg": flat(index()), "17": flat(index(many...)), "cut": flat(index(leg(1, 1)))[:351],
		"end": append(flat(index(leg(1, 1))), 0), "magic": change(0, word{1}), "version": change(1, wordOf(2)), "count": change(2, wordOf(1)),
		"chain-0": change(3, word{}), "kernel-wide": change(4, late), "kernel-0": change(4, word{}), "kind-0": change(5, word{}),
		"kind-3": change(5, wordOf(3)), "kind-wide": change(5, late), "from-wide": change(8, high), "to-wide": change(9, high),
		"window-falls": change(8, wordOf(604811)), "window-long": change(8, wordOf(9)), "control-of-two": change(5, wordOf(2)),
		"from-wide-near-0": func() []byte {
			w := index(leg(1, 1))
			w[8], w[9] = high, wordOf(5)
			return flat(w)
		}(),
		"to-wide-from-0": func() []byte {
			w := index(leg(1, 1))
			w[8], w[9] = word{}, high
			return flat(w)
		}(),
		"kernel-twice": flat(index(leg(1, 1), leg(1, 1)))} {
		if legs, wrong := parseIndex(b); wrong == "" {
			t.Errorf("%s: %v", name, legs)
		}
	}
	same := leg(1, 1)
	same[0] = wordOf(2)
	if _, wrong := parseIndex(flat(index(leg(1, 1), same))); wrong != "" {
		t.Error("one kernel on two chains is wrong")
	}
}

// TestURLs: the grammar of the kernel (ZKEV1.md A.4).
func TestURLs(t *testing.T) {
	for _, u := range []string{"acc://a.acme/k", "acc://a/b", "acc://a-b.c-d.acme/a/b/c", "acc://a/-._~$&+=:@z", "acc://a/..b", "acc://0/9",
		"acc://a/" + strings.Repeat("b", 247)} {
		if !kernelURL(u) {
			t.Errorf("%s is refused", u)
		}
	}
	for _, u := range []string{"", "acc://", "acc://a/", "acc://a", "acc:///ab", "Acc://a/b", "acc://A/b", "acc://a/B", "acc://a..b/c", "acc://.a/bc",
		"acc://a./bc", "acc://a/b/", "acc://a//b", "acc://a/.", "acc://a/..", "acc://a/b/...", "acc://a/b?c", "acc://a/b#c", "acc://a/b%20", "acc://a_b/c",
		"acc://a/b c", "acc://a/b!", "acc://a/b,c", "acc://a@b/c", "http://a/b", "acc://a/\xc3\xa9", "acc://a/" + strings.Repeat("b", 248)} {
		if kernelURL(u) {
			t.Errorf("%s is taken", u)
		}
	}
}
