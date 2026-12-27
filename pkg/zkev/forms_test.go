package zkev

import (
	"bytes"
	"strings"
	"testing"
)

// TestCanonical: the one form of JSON (ZKEV1.md 2.1).
func TestCanonical(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + "0" + strings.Repeat("]", n) }
	for _, s := range []string{`{}`, `[]`, `0`, `10`, `"a"`, `""`, `true`, `false`, `null`, `{"a":1,"b":[1,{}]}`, `"\"\\"`, `" ~"`, `{"":0}`,
		`{"A":0,"\\":0,"a":0}`, deep(maxDepth)} {
		if !canonical(s) {
			t.Errorf("%.40s is canonical", s)
		}
	}
	for _, s := range []string{``, ` {}`, `{} `, `{}{}`, "{}\n", `{"a": 1}`, `{"b":1,"a":1}`, `{"a":1,"a":1}`, `{"a":1,}`, `{"a"}`, `{"a":}`,
		`{a:1}`, `{"a":1`, `[1,]`, `[1`, `[,1]`, `[1 2]`, `01`, `-1`, `1.0`, `1e3`, `+1`, `"\u0061"`, `"\n"`, `"\/"`, "\"\t\"", "\"\x7f\"",
		"\"\u00e9\"", `"a`, `"a\"`, `'a'`, `tru`, `True`, `nul`, `falsey`, `NaN`, `]`, `}`, `{"a":1]`, `[1}`, deep(maxDepth + 1), `{"a\"":1,"a":1}`} {
		if canonical(s) {
			t.Errorf("%.40s is not canonical", s)
		}
	}
	if f, ok := fields(`{"a":{"b":1},"c":[2]}`); !ok || f["a"] != `{"b":1}` || f["c"] != `[2]` {
		t.Errorf("the fields are %v", f)
	}
	if unescape(`a\"b\\c`) != `a"b\c` {
		t.Error("the text is not freed of its escapes")
	}
}

// TestReaders: the forms of numbers, bytes and texts.
func TestReaders(t *testing.T) {
	good := func(name, s string, read func(*reader)) {
		t.Helper()
		if r := newReader(s); true {
			if read(r); !r.done() {
				t.Errorf("%s does not take %.80s", name, s)
			}
		}
	}
	wrong := func(name string, read func(*reader), list ...string) {
		t.Helper()
		for _, s := range list {
			r := newReader(s)
			if read(r); r.done() {
				t.Errorf("%s takes %.80s", name, s)
			}
		}
	}
	any := func(r *reader) { r.bytes(-1) }
	good("bytes", `"0x"`, any)
	good("bytes", `"0x09af"`, any)
	wrong("bytes", any, `""`, `"0"`, `"x"`, `"0x0"`, `"0xA0"`, `"0x0g"`, `"0x0/"`, `"0x0:"`, "\"0x0`\"", `"1x00"`, `"0X00"`, `0`, `null`, `"0x00`)
	wrong("two bytes", func(r *reader) { r.bytes(2) }, `"0x00"`, `"0x000000"`)
	number := func(r *reader) { r.uint64() }
	good("uint64", `"0"`, number)
	good("uint64", `"18446744073709551615"`, number)
	wrong("uint64", number, `""`, `"18446744073709551616"`, `"00"`, `"01"`, `"1a"`, `"/"`, `":"`, `"-1"`, `1`, `"000000000000000000001"`)
	chain := func(r *reader) { r.chainID() }
	good("chain id", `"115792089237316195423570985008687907853269984665640564039457584007913129639935"`, chain)
	wrong("chain id", chain, `"115792089237316195423570985008687907853269984665640564039457584007913129639936"`, `"`+strings.Repeat("1", 79)+`"`)
	small := func(r *reader) { r.integer(2, 5) }
	good("integer", `2`, small)
	good("integer", `5`, small)
	wrong("integer", small, `1`, `6`, `"2"`, `18446744073709551618`, `02`, ``)
	text := func(r *reader) { r.text() }
	good("text", `"`+strings.Repeat("a", maxText)+`"`, text)
	wrong("text", text, `"`+strings.Repeat("a", maxText+1)+`"`)
	boolean := func(r *reader) { r.boolean() }
	good("boolean", `true`, boolean)
	good("boolean", `false`, boolean)
	wrong("boolean", boolean, `null`, `0`, `"true"`)
}

// TestRLP: strict RLP (ZKEV1.md A.1).
func TestRLP(t *testing.T) {
	long := bytes.Repeat([]byte{7}, 56)
	lists := func(n int) []byte {
		b := []byte{0xc0}
		for i := 1; i < n; i++ {
			b = enc(rlpList{rlpRaw(b)})
		}
		return b
	}
	for _, b := range [][]byte{{0}, {0x7f}, {0x80}, {0x81, 0x80}, {0xc0}, {0xc1, 0x80}, append([]byte{0xb8, 56}, long...), append([]byte{0xf8, 56}, long...), lists(64)} {
		if _, err := rlpWhole(b); err != nil {
			t.Errorf("%.8x is RLP", b)
		}
	}
	for _, b := range [][]byte{{}, {0x81}, {0x81, 0x7f}, {0x80, 0}, {0xc0, 0}, {0xc1}, {0xc2, 0x81, 0x7f}, {0xc1, 0x81}, append([]byte{0xb8, 55}, long[:55]...),
		append([]byte{0xf8, 55}, long[:55]...), append([]byte{0xb9, 0, 56}, long...), {0xb8}, {0xb8, 56}, append([]byte{0xb8, 57}, long...),
		{0xbf, 255, 255, 255, 255, 255, 255, 255, 255}, {0xff, 255, 255, 255, 255, 255, 255, 255, 255}, lists(65)} {
		if _, err := rlpWhole(b); err == nil {
			t.Errorf("%.8x is no RLP", b)
		}
	}
	item := func(b []byte) rlpItem { it, _, _ := rlpNext(b); return it }
	if n, ok := rlpUint64(item(enc([]byte{1, 0}))); !ok || n != 256 {
		t.Error("256 is not read")
	}
	for name, b := range map[string][]byte{"zero byte": {0}, "leading zero": {0x82, 0, 1}, "nine bytes": enc(bytes.Repeat([]byte{1}, 9)), "list": {0xc0}} {
		if _, ok := rlpUint64(item(b)); ok {
			t.Errorf("%s is a number", name)
		}
	}
}

func opened(header, tx, receipt []byte, index, logIndex uint64) error {
	key := nibbles(rlpIndex(index))
	txs, receipts := &trieBuilder{}, &trieBuilder{}
	in := &inclusion{index: index, logIndex: logIndex}
	h := withRoots(hexOf(header)[2:], word{}, txs.root([]entry{{key, tx}}), receipts.root([]entry{{key, receipt}}))
	in.header = h[2:]
	in.nodes = &nodeSet{hexes: bareHex(sortedNodes(append(txs.nodes, receipts.nodes...)))}
	in.nodes.load()
	_, err := in.open()
	return err
}

func nameOf(err error) string {
	if f, ok := err.(*failure); ok {
		return f.name
	}
	return ""
}

func plainHeader() rlpList {
	h := make([]byte, 32)
	return rlpList{h, h, make([]byte, 20), h, h, h, make([]byte, 256), []byte{}, []byte{5}, []byte{9}, []byte{9}, []byte{7}, []byte{}, h, make([]byte, 8)}
}

func replaced(l rlpList, at int, v any) rlpList {
	out := append(rlpList{}, l...)
	out[at] = v
	return out
}

// TestHeaders: what is a block header (ZKEV1.md A.1).
func TestHeaders(t *testing.T) {
	good := plainHeader()
	more := func(n int) rlpList {
		out := append(rlpList{}, good...)
		for i := 0; i < n; i++ {
			out = append(out, []byte{1})
		}
		return out
	}
	for _, l := range []rlpList{good, more(17), replaced(good, 8, bytes.Repeat([]byte{255}, 8)), replaced(good, 9, make([]byte, 90))} {
		if _, err := parseHeader(hexOf(enc(l))[2:]); err != nil {
			t.Error(err)
		}
	}
	bad := map[string][]byte{"no-list": enc([]byte("abc")), "end": append(enc(good), 0), "14": enc(good[:14]), "33": enc(more(18)),
		"list-inside": enc(replaced(good, 9, rlpList{})), "extra-list": enc(append(append(rlpList{}, good...), rlpList{}))}
	for _, i := range []int{0, 3, 4, 5} {
		bad["short-"+dec(uint64(i))] = enc(replaced(good, i, make([]byte, 31)))
		bad["long-"+dec(uint64(i))] = enc(replaced(good, i, make([]byte, 33)))
	}
	for _, i := range []int{8, 11} {
		bad["wide-"+dec(uint64(i))] = enc(replaced(good, i, bytes.Repeat([]byte{1}, 9)))
		bad["zero-"+dec(uint64(i))] = enc(replaced(good, i, []byte{0, 1}))
	}
	bad["nonce-7"], bad["nonce-9"] = enc(replaced(good, 14, make([]byte, 7))), enc(replaced(good, 14, make([]byte, 9)))
	for name, b := range bad {
		if _, err := parseHeader(hexOf(b)[2:]); nameOf(err) != "header_rlp" {
			t.Errorf("%s: %v", name, err)
		}
	}
	b, _ := parseHeader(hexOf(enc(replaced(good, 14, []byte{0, 0, 1, 2, 9, 9, 9, 9})))[2:])
	if b.epoch != 258 || b.number != 5 || b.time != 7 {
		t.Errorf("the header is %v", b)
	}
}

func plainFields(n int) rlpList {
	out := rlpList{}
	for i := 0; i < n; i++ {
		out = append(out, []byte{2})
	}
	return out
}

func plainLog() rlpList { return rlpList{make([]byte, 20), rlpList{make([]byte, 32)}, []byte{}} }

func plainReceipt(logs ...any) rlpList {
	return rlpList{[]byte{1}, []byte{1}, make([]byte, 256), append(rlpList{}, logs...)}
}

// TestReceipts: transactions, receipts and logs (ZKEV1.md A.1).
func TestReceipts(t *testing.T) {
	header := enc(plainHeader())
	typed := func(kind byte, l rlpList) []byte { return append([]byte{kind}, enc(l)...) }
	two := typed(2, plainFields(12))
	good := typed(2, plainReceipt(plainLog(), plainLog()))
	for name, c := range map[string]struct {
		tx, receipt []byte
		log         uint64
	}{
		"type-2":         {two, good, 1},
		"type-1":         {typed(1, plainFields(11)), typed(1, plainReceipt(plainLog())), 0},
		"type-4":         {typed(4, plainFields(13)), typed(4, plainReceipt(plainLog())), 0},
		"legacy":         {enc(plainFields(9)), enc(plainReceipt(plainLog())), 0},
		"type-unknown":   {[]byte{0x7e, 1}, typed(0x7e, plainReceipt(plainLog())), 0},
		"receipt-longer": {two, typed(2, append(plainReceipt(plainLog()), []byte{1}, rlpList{})), 0},
	} {
		if err := opened(header, c.tx, c.receipt, 3, c.log); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	with := func(l rlpList) []byte { return typed(2, plainReceipt(l)) }
	for name, c := range map[string]struct {
		tx, receipt []byte
		log         uint64
	}{
		"no-such-log":       {two, good, 2},
		"no-logs":           {two, typed(2, plainReceipt()), 0},
		"other-type":        {two, typed(1, plainReceipt(plainLog())), 0},
		"legacy-receipt":    {two, enc(plainReceipt(plainLog())), 0},
		"tx-11-fields":      {typed(2, plainFields(11)), good, 0},
		"tx-13-fields":      {typed(2, plainFields(13)), good, 0},
		"tx-1-12-fields":    {typed(1, plainFields(12)), typed(1, plainReceipt(plainLog())), 0},
		"tx-4-12-fields":    {typed(4, plainFields(12)), typed(4, plainReceipt(plainLog())), 0},
		"tx-10-fields":      {enc(plainFields(10)), enc(plainReceipt(plainLog())), 0},
		"tx-to-list":        {typed(2, replaced(plainFields(12), 5, rlpList{})), good, 0},
		"tx-input-list":     {typed(2, replaced(plainFields(12), 7, rlpList{})), good, 0},
		"tx-chain-list":     {typed(2, replaced(plainFields(12), 0, rlpList{})), good, 0},
		"tx-chain-wide":     {typed(2, replaced(plainFields(12), 0, bytes.Repeat([]byte{1}, 33))), good, 0},
		"tx-chain-zero":     {typed(2, replaced(plainFields(12), 0, []byte{0, 1})), good, 0},
		"tx-v-wide":         {enc(replaced(plainFields(9), 6, bytes.Repeat([]byte{1}, 33))), enc(plainReceipt(plainLog())), 0},
		"tx-end":            {append(typed(2, plainFields(12)), 0), good, 0},
		"tx-no-list":        {append([]byte{2}, enc([]byte("abc"))...), good, 0},
		"status-0":          {two, typed(2, replaced(plainReceipt(plainLog()), 0, []byte{})), 0},
		"status-2":          {two, typed(2, replaced(plainReceipt(plainLog()), 0, []byte{2})), 0},
		"status-list":       {two, typed(2, replaced(plainReceipt(plainLog()), 0, rlpList{[]byte{1}})), 0},
		"receipt-3":         {two, typed(2, plainReceipt(plainLog())[:3]), 0},
		"receipt-no-list":   {two, append([]byte{2}, enc([]byte("abc"))...), 0},
		"receipt-end":       {two, append(typed(2, plainReceipt(plainLog())), 0), 0},
		"receipt-type-only": {two, []byte{2}, 0},
		"logs-no-list":      {two, typed(2, replaced(plainReceipt(), 3, []byte("abc"))), 0},
		"log-2":             {two, with(plainLog()[:2]), 0},
		"log-4":             {two, with(append(plainLog(), []byte{})), 0},
		"log-address-19":    {two, with(replaced(plainLog(), 0, make([]byte, 19))), 0},
		"log-address-list":  {two, with(replaced(plainLog(), 0, rlpList{make([]byte, 19)})), 0},
		"log-topics-bytes":  {two, with(replaced(plainLog(), 1, make([]byte, 33))), 0},
		"log-topic-31":      {two, with(replaced(plainLog(), 1, rlpList{make([]byte, 31)})), 0},
		"log-topic-list":    {two, with(replaced(plainLog(), 1, rlpList{rlpList{make([]byte, 31)}})), 0},
		"log-data-list":     {two, with(replaced(plainLog(), 2, rlpList{})), 0},
		"other-log-wrong":   {two, typed(2, plainReceipt(plainLog(), plainLog()[:2])), 0},
	} {
		if err := opened(header, c.tx, c.receipt, 3, c.log); nameOf(err) != "receipt" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The chain id: from v in a legacy transaction, or none.
	for v, want := range map[uint64]string{27: "", 28: "", 34: "", 35: "0", 36: "0", 37: "1", 84532*2 + 36: "84532"} {
		tx, _, err := parseTransaction(enc(replaced(plainFields(9), 6, trimmed(wordOf(v)))))
		got := ""
		if err == nil && tx.chain != nil {
			n, _ := low64(*tx.chain)
			got = dec(n)
		}
		if err != nil || got != want {
			t.Errorf("v %d: chain %q %v", v, got, err)
		}
	}
	top := word{0: 1}
	tx, _, _ := parseTransaction(enc(replaced(plainFields(9), 6, top[:])))
	want := word{}
	for i := 1; i < 32; i++ {
		want[i] = 0xff
	}
	want[0], want[1], want[31] = 0, 0x7f, 0xee
	if *tx.chain != want { // (2^248 - 35) / 2, rounded down
		t.Errorf("the chain is %x", *tx.chain)
	}
	if _, _, err := parseTransaction(nil); nameOf(err) != "receipt" {
		t.Error("no bytes are a transaction")
	}
}

// TestTrieForms: each form of a node that a walk can meet (ZKEV1.md A.1).
func TestTrieForms(t *testing.T) {
	h := bytes.Repeat([]byte{9}, 32)
	branch := func(at int, v any) rlpList {
		out := rlpList{}
		for i := 0; i < 17; i++ {
			out = append(out, []byte{})
		}
		out[at] = v
		return out
	}
	key := []byte{0x12, 0x34}
	small := rlpList{[]byte{0x32}, []byte{5}} // a leaf of the odd path 2
	for name, c := range map[string]struct {
		root any
		want walkResult
	}{
		"leaf":                {rlpList{[]byte{0x20, 0x12, 0x34}, []byte{5}}, walkFound},
		"leaf-elsewhere":      {rlpList{[]byte{0x20, 0x12, 0x35}, []byte{5}}, walkAbsent},
		"leaf-shorter":        {rlpList{[]byte{0x20, 0x12}, []byte{5}}, walkAbsent},
		"leaf-longer":         {rlpList{[]byte{0x20, 0x12, 0x34, 0x56}, []byte{5}}, walkAbsent},
		"leaf-empty-value":    {rlpList{[]byte{0x20, 0x12, 0x34}, []byte{}}, walkMalformed},
		"leaf-list-value":     {rlpList{[]byte{0x20, 0x12, 0x34}, rlpList{}}, walkMalformed},
		"leaf-second-nibble":  {rlpList{[]byte{0x21, 0x12, 0x34}, []byte{5}}, walkMalformed},
		"flag-4":              {rlpList{[]byte{0x40, 0x12, 0x34}, []byte{5}}, walkMalformed},
		"flag-5":              {rlpList{[]byte{0x51, 0x12, 0x34}, []byte{5}}, walkMalformed},
		"path-empty":          {rlpList{[]byte{}, []byte{5}}, walkMalformed},
		"path-list":           {rlpList{rlpList{}, []byte{5}}, walkMalformed},
		"extension-missing":   {rlpList{[]byte{0x00, 0x12}, h}, walkMissing},
		"extension-elsewhere": {rlpList{[]byte{0x00, 0x13}, h}, walkAbsent},
		"extension-no-nibble": {rlpList{[]byte{0x00}, h}, walkMalformed},
		"extension-one":       {rlpList{[]byte{0x11}, h}, walkMissing},
		"extension-nibble":    {rlpList{[]byte{0x01, 0x12}, h}, walkMalformed},
		"extension-empty":     {rlpList{[]byte{0x00, 0x12}, []byte{}}, walkMalformed},
		"extension-31":        {rlpList{[]byte{0x00, 0x12}, h[:31]}, walkMalformed},
		"branch-absent":       {branch(5, h), walkAbsent},
		"branch-missing":      {branch(1, h), walkMissing},
		"branch-31":           {branch(1, h[:31]), walkMalformed},
		"branch-other-31":     {branch(5, h[:31]), walkMalformed},
		"branch-list-value":   {replaced(branch(1, h), 16, rlpList{}), walkMalformed},
		"branch-embedded":     {branch(1, rlpList{[]byte{0x32, 0x34}, []byte{5}}), walkFound},
		"branch-large-inside": {branch(1, rlpList{[]byte{0x32, 0x34}, h}), walkMalformed},
		"branch-bad-inside":   {branch(1, rlpList{[]byte{0x32, 0x34}}), walkMalformed},
		"3-items":             {rlpList{[]byte{0x20}, []byte{5}, []byte{5}}, walkMalformed},
		"16-items":            {branch(1, h)[:16], walkMalformed},
		"18-items":            {append(branch(1, h), []byte{}), walkMalformed},
		"no-list":             {[]byte("abc"), walkMalformed},
	} {
		b := enc(c.root)
		at := keccak(b)
		set := &nodeSet{byHash: map[word]*trieNode{at: {bytes: b}}}
		if _, got := set.walk(at, key); got != c.want {
			t.Errorf("%s: got %d, want %d", name, got, c.want)
		}
	}
	// The value of a branch is the one of a key that ends there.
	b := enc(replaced(branch(1, small), 16, []byte{8}))
	at := keccak(b)
	set := &nodeSet{byHash: map[word]*trieNode{at: {bytes: b}}}
	if v, got := set.walk(at, nil); got != walkFound || string(v) != "\x08" {
		t.Error("the value of the branch is not found")
	}
	b = enc(branch(1, small))
	at = keccak(b)
	set = &nodeSet{byHash: map[word]*trieNode{at: {bytes: b}}}
	if _, got := set.walk(at, nil); got != walkAbsent {
		t.Error("a branch without a value has one")
	}
	if v, got := set.walk(at, []byte{0x12}); got != walkFound || string(v) != "\x05" {
		t.Error("the leaf inside the branch is not found")
	}
	if _, got := (&nodeSet{}).walk(emptyRoot, key); got != walkAbsent {
		t.Error("the empty trie has a key")
	}
	// A node below 32 bytes stands in its parent. By its hash it is wrong.
	leaf := enc(rlpList{[]byte{0x32, 0x34}, []byte{5}})
	leafAt := keccak(leaf)
	b = enc(branch(1, leafAt[:]))
	at = keccak(b)
	set = &nodeSet{byHash: map[word]*trieNode{at: {bytes: b}, leafAt: {bytes: leaf}}}
	if _, got := set.walk(at, key); got != walkMalformed {
		t.Error("a small node is found by its hash")
	}
}

// TestStateForms: accounts and slots (ZKEV1.md A.1).
func TestStateForms(t *testing.T) {
	a, h := address{1}, make([]byte, 32)
	empty := emptyRoot
	read := func(account []byte, more ...[]byte) error {
		key := keccak(a[:])
		b := &trieBuilder{}
		root := b.root([]entry{{nibbles(key[:]), account}})
		set := &nodeSet{hexes: bareHex(sortedNodes(append(b.nodes, more...)))}
		set.load()
		_, err := newStateProof(root, set).slot(a, wordOf(1))
		return err
	}
	good := rlpList{[]byte{}, []byte{1}, empty[:], h}
	if err := read(enc(good)); err != nil {
		t.Error(err)
	}
	for name, l := range map[string]any{"3": good[:3], "5": append(append(rlpList{}, good...), h), "nonce": replaced(good, 0, []byte{0, 1}),
		"nonce-list": replaced(good, 0, rlpList{}), "balance": replaced(good, 1, []byte{0}), "balance-wide": replaced(good, 1, bytes.Repeat([]byte{1}, 33)),
		"storage-31": replaced(good, 2, h[:31]), "code-33": replaced(good, 3, make([]byte, 33)), "storage-list": replaced(good, 2, rlpList{h[:31]}),
		"code-list": replaced(good, 3, rlpList{h[:31]}), "bytes": []byte("abc")} {
		if err := read(enc(l)); nameOf(err) != "state_form" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := read(append(enc(good), 0)); nameOf(err) != "state_form" {
		t.Error("an account with a byte after it")
	}
	for name, v := range map[string][]byte{"zero": {0x80}, "leading-zero": {0x82, 0, 1}, "33": enc(bytes.Repeat([]byte{1}, 33)), "list": {0xc1, 1}, "end": {1, 1},
		"none": {0x81}} {
		k := wordOf(1)
		key := keccak(k[:])
		b := &trieBuilder{}
		root := b.root([]entry{{nibbles(key[:]), v}})
		if err := read(enc(replaced(good, 2, root[:])), b.nodes...); nameOf(err) != "state_form" {
			t.Errorf("slot %s: %v", name, err)
		}
	}
}
