package zkev

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

// Each test here holds rules that no other test noticed when they were taken out (review of 2026-12-27, finding 4).

// TestBlocksNeeded: every block that the answer rests on, in the order of ZKEV1.md 8, with the later run of the same hash (1.1).
func TestBlocksNeeded(t *testing.T) {
	n := byte(0)
	block1 := func() *block { n++; return &block{number: uint64(n), hash: word{n}} }
	in := func() *inclusion { return &inclusion{} }
	ev := func() *included { return &included{block: block1()} }
	v := &verifier{controls: map[word]*controlFile{}, d: block1(), c: &core{created: in(), afterRun: in(), proof: in()}}
	s := &stateView{add: &addition{legRun: in(), afterRun: in(), ends: &epochEnds{before: []string{""}, after: []string{""}}}}
	s.w, s.before, s.after = block1(), []*block{block1()}, []*block{block1()}
	v.created = ev()
	v.c.epochs = []epochStep{{blockNumber: 6, blockHash: word{6}}}
	s.add.epochs = []epochStep{{blockNumber: 7, blockHash: word{7}}}
	n = 7
	s.legRun, v.afterRun, s.afterRun = ev(), ev(), ev()
	s.proofs, s.add.proofs = []*included{ev(), nil}, []laterProof{{event: in()}, {event: in()}}
	v.states = []*stateView{s}
	v.records = &recordFiles{files: []*recordFile{{add: &addition{}, block: block1()}}}
	v.proof = ev()
	var got []string
	for i, b := range v.needed() {
		if b.hash != (word{byte(i + 1)}) || b.number != uint64(i+1) {
			t.Errorf("place %d holds block %d", i, b.number)
		}
		got = append(got, b.role)
	}
	want := []string{"the deciding block", "the block of the state", "an end of the chain's epoch", "an end of the chain's epoch",
		"the kernel's creation", "a CONTROL", "a CONTROL", "a later run of the same hash", "the run of afterTx", "the run of afterTx",
		"the first proof", "the block of a records file", "the first proof"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the blocks are %q", got)
	}
	v.row = &deployment{version: 5}
	if all := v.needed(); all[len(all)-1].role != "the proof" {
		t.Error("the block of a proof of version 5 has another role")
	}
}

// laterProofs asks check 5 of 9.2 about rows of version 5. records gives the byte that says whether an anchor holds a record, firsts
// the word "first" of each element that is shown; the elements are for the rows in their order.
func laterProofs(t *testing.T, rows []*deployment, records map[address]byte, firsts ...uint64) error {
	t.Helper()
	tx := word{5}
	accounts := map[address]synthAccount{}
	for a, b := range records {
		accounts[a] = synthAccount{slots: map[word]word{recordSlot(tx, 3): {7: b, 31: 1}}}
	}
	root, all := synthState(accounts)
	set := &nodeSet{hexes: bareHex(all)}
	if err := set.open(); err != nil {
		t.Fatal(err)
	}
	s := &stateView{add: &addition{}, w: &block{}, proof: newStateProof(root, set)}
	for i, first := range firsts {
		row := rows[i]
		logs := []synthLog{{row.anchor, []word{topicIntentProven, tx, {}}, make([]byte, 160)},
			{row.anchor, []word{topicIntentLedgerHeader, tx}, append(make([]byte, 64), wordBytes(first)...)}}
		r := newReader(string(canonicalBytes(t, synthInclusion(hexOf(enc(plainHeader()))[2:], append([]byte{2}, enc(plainFields(12))...), logs, 0))))
		in := r.inclusion()
		if !r.done() {
			t.Fatal("the event made here has another shape")
		}
		b, err := parseHeader(in.header)
		if err != nil {
			t.Fatal(err)
		}
		s.add.proofs, s.heads.proofs = append(s.add.proofs, laterProof{row.adapter, in}), append(s.heads.proofs, b)
	}
	v := &verifier{a: &Answer{}, c: &core{txHash: tx}, chain: wordOf(2)}
	return v.checkRecords(s, rows)
}

// TestLaterProofs5: the first proofs after D for rows of version 5 (ZKEV1.md 9.2, 5).
func TestLaterProofs5(t *testing.T) {
	row := func(adapter, anchor byte) *deployment {
		return &deployment{version: 5, adapter: address{adapter}, anchor: address{anchor}}
	}
	one, twin, other := row(1, 9), row(2, 9), row(3, 8)
	for _, c := range []struct {
		name    string
		rows    []*deployment
		records map[address]byte
		firsts  []uint64
		want    string
	}{
		{"first", []*deployment{one}, map[address]byte{{9}: 1}, []uint64{1}, ""},
		{"not-the-first", []*deployment{one}, map[address]byte{{9}: 1}, []uint64{0}, "state_events"},
		{"no-element", []*deployment{one}, map[address]byte{{9}: 1}, nil, "proof_event_missing"},
		{"no-record", []*deployment{one}, map[address]byte{{9}: 0}, nil, ""},
		{"the-byte-is-2", []*deployment{one}, map[address]byte{{9}: 2}, nil, ""},
		{"one-anchor-one-element", []*deployment{one, twin}, map[address]byte{{9}: 1}, []uint64{1}, ""},
		{"one-anchor-two-elements", []*deployment{one, twin}, map[address]byte{{9}: 1}, []uint64{1, 1}, "state_events"},
		{"two-anchors-two-elements", []*deployment{one, other}, map[address]byte{{9}: 1, {8}: 1}, []uint64{1, 1}, ""},
		{"two-anchors-one-element", []*deployment{one, other}, map[address]byte{{9}: 1, {8}: 1}, []uint64{1}, "proof_event_missing"},
	} {
		if err := laterProofs(t, c.rows, c.records, c.firsts...); nameOf(err) != c.want || (err != nil) != (c.want != "") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestRecordFlags4: which bits the record of version 4 may have beside those of the statement (ZKEV1.md 9.2, 6).
func TestRecordFlags4(t *testing.T) {
	const base = "not-executed-window-cfdc0555"
	s := baseFile(t, base)
	event := at(s.core(), "authorization", "event").(object)
	r := newReader(string(canonicalBytes(t, event)))
	e, err := r.inclusion().open()
	if err != nil {
		t.Fatal(err)
	}
	row := s.list.releases[0].rows("84532")[0]
	ev := e.proofEvent(row, e.log.topics[1])
	if ev == nil {
		t.Fatal("the base has no proof of version 4")
	}
	try := func(had, flags uint64) error {
		words := ev.words
		words[12] = wordOf(had)
		packed := word{7: 1}
		copy(packed[8:12], words[11][28:])
		packed[15] = byte(flags)
		copy(packed[16:24], words[10][24:])
		copy(packed[24:32], words[3][24:])
		slots := map[word]word{}
		for i, w := range []word{words[7], words[9], {4}, packed} {
			slots[recordSlot(word{5}, uint64(i))] = w
		}
		root, all := synthState(map[address]synthAccount{row.anchor: {code: row.anchorCode, slots: slots}})
		set := &nodeSet{hexes: bareHex(all)}
		if err := set.open(); err != nil {
			t.Fatal(err)
		}
		v := &verifier{a: &Answer{}, c: &core{txHash: word{5}}, row: row, account: word{4}, stmt: &statement{words: words}}
		return v.checkAnchorRecord(&stateView{w: &block{}, proof: newStateProof(root, set)})
	}
	for _, had := range []uint64{0, 1, 12, 13, 28, 29} {
		for flags := uint64(0); flags < 64; flags++ {
			want := had&^flags == 0 && (flags^had)&^17 == 0
			if err := try(had, flags); (err == nil) != want || (err != nil && nameOf(err) != "anchor_record") {
				t.Errorf("statement %d, record %d: %v", had, flags, err)
			}
		}
	}
}

// TestRecordRulesOutside: flags that no proof of version 5 can have, and wide words (ZKEV1.md 6.1a). TestRecordRules has the others.
func TestRecordRulesOutside(t *testing.T) {
	rules := wordOf(131081)
	wide := func(n uint64) word { w := wordOf(n); w[0] = 1; return w }
	event := func(flags word, first bool) *proofEvent {
		e := &proofEvent{first: first}
		e.words[11], e.words[12] = rules, flags
		return e
	}
	if !recordAfter(rules, wordOf(13), event(wordOf(13), false)) || !recordLater(rules, 12, rules, 13) {
		t.Fatal("the same flags, and results that come later")
	}
	for bit := uint64(2); bit < 1<<63; bit <<= 1 {
		if bit == flagUnread {
			continue
		}
		if recordAfter(rules, wordOf(13), event(wordOf(13^bit), false)) || recordAfter(rules, wordOf(13^bit), event(wordOf(13), false)) {
			t.Errorf("event and proof differ in flag %d", bit)
		}
		if recordLater(rules, 13, rules, 13^bit) || recordLater(rules, 13^bit, rules, 13) {
			t.Errorf("the record and the later one differ in flag %d", bit)
		}
	}
	for _, first := range []bool{true, false} {
		for _, n := range []uint64{0, 13} {
			if recordAfter(rules, wide(n), event(wordOf(n), first)) || recordAfter(rules, wordOf(n), event(wide(n), first)) {
				t.Errorf("flags of more than 64 bits, first %v", first)
			}
			// Where both say the same they do not contradict each other. Word 12 itself is then judged: flags_unknown (6.1).
			if !recordAfter(rules, wide(n), event(wide(n), first)) {
				t.Errorf("the same flags of more than 64 bits, first %v", first)
			}
		}
	}
	if recordAfter(rules, wide(13), event(word{}, true)) || recordAfter(rules, word{}, event(wide(13), true)) {
		t.Error("wide flags count as none")
	}
}

// TestPoints: a point that is not on its curve, or not in the group, is no proof (ZKEV1.md 6.3), whatever the pairing says. The keys
// are made so that the pairing alone would take each of them.
func TestPoints(t *testing.T) {
	_, _, g1, g2 := bn254.Generators()
	free := &verifyingKey{beta: g2, gamma: g2, delta: g2}
	noC := *free
	noC.delta = bn254.G2Affine{}
	put := func(p []fp.Element) (out []byte) {
		for i := range p {
			b := p[i].Bytes()
			out = append(out, b[:]...)
		}
		return out
	}
	proof := func(a bn254.G1Affine, b bn254.G2Affine, c bn254.G1Affine) []byte {
		return put([]fp.Element{a.X, a.Y, b.X.A1, b.X.A0, b.Y.A1, b.Y.A0, c.X, c.Y})
	}
	none1, none2 := bn254.G1Affine{}, bn254.G2Affine{}
	off1 := g1
	off1.X.SetUint64(5)
	off2 := g2
	off2.X.A0.SetUint64(5)
	if off1.IsOnCurve() || off2.IsOnCurve() {
		t.Fatal("the points are on their curves")
	}
	// A point of the twist outside the group: y^2 = x^3 + b, with the b that the generator gives.
	var b, x3 bn254.E2
	b.Square(&g2.Y)
	x3.Square(&g2.X).Mul(&x3, &g2.X)
	b.Sub(&b, &x3)
	var outside bn254.G2Affine
	for n := uint64(1); ; n++ {
		outside.X.A0.SetUint64(n)
		outside.X.A1.SetOne()
		var y2 bn254.E2
		y2.Square(&outside.X).Mul(&y2, &outside.X).Add(&y2, &b)
		if y2.Legendre() == 1 {
			outside.Y.Sqrt(&y2)
			break
		}
	}
	if !outside.IsOnCurve() || outside.IsInSubGroup() {
		t.Fatal("the point is not one of the twist outside the group")
	}
	for _, c := range []struct {
		name  string
		key   *verifyingKey
		proof []byte
		want  bool
	}{
		{"A", free, proof(g1, none2, none1), true},
		{"A-off", free, proof(off1, none2, none1), false},
		{"B", free, proof(none1, g2, none1), true},
		{"B-off", free, proof(none1, off2, none1), false},
		{"B-outside", free, proof(none1, outside, none1), false},
		{"C", &noC, proof(none1, none2, g1), true},
		{"C-off", &noC, proof(none1, none2, off1), false},
		{"C-counts", free, proof(none1, none2, g1), false},
		{"short", free, proof(g1, none2, none1)[:255], false},
	} {
		if got := c.key.holds(c.proof, [5]word{}); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// TestSecondControlFile: two files for one CONTROL are wrong also when nobody gave a state (ZKEV1.md 9.3), whichever stands first.
func TestSecondControlFile(t *testing.T) {
	for n := 0; n <= 8; n++ {
		s := baseFile(t, didNotRun)
		controlFiles(func(t *testing.T, files []object) []object {
			if n == 0 {
				return files
			}
			again := object{}
			for k, v := range files[0]["event"].(object) {
				again[k] = v
			}
			// The same transaction in a block that differs in a field which nobody reads. Its hash decides the order of the files.
			again["header"] = withFields(headerText(again["header"]), map[int]any{12: []byte{byte(n)}})
			return append(files, object{"event": again, "format": files[0]["format"], "kind": "control"})
		})(t, s)
		var keep []any
		for _, a := range s.file["additions"].([]any) {
			if a.(object)["kind"] != "state" {
				keep = append(keep, a)
			}
		}
		s.file["additions"] = keep
		want := "control_receipt"
		if n == 0 {
			want = "state"
		}
		if a := s.verify(t, Options{}); a.ReasonName() != want {
			t.Errorf("file %d: %s %s (%s)", n, a.Verdict, a.ReasonName(), a.Detail)
		}
	}
}

// TestControlData: ControlApplied has two words of data, no byte more (ZKEV1.md 9.3).
func TestControlData(t *testing.T) {
	kernel, by, tx, salt := address{1}, address{2}, word{3}, word{4}
	epoch := keccak(make([]byte, 32), salt[:], tx[:])
	try := func(data []byte) error {
		v := &verifier{a: &Answer{}, c: &core{kernel: kernel}, controls: map[word]*controlFile{}}
		l := &logEntry{address: kernel, topics: []word{topicControlApplied, tx, wordOfAddress(by)}, data: data}
		v.controls[tx] = &controlFile{event: &included{block: &block{number: 7, hash: word{7}}, log: l}}
		set := verifierSet{{by, word{1}}}
		return v.checkControls([]epochStep{{blockNumber: 7, blockHash: word{7}, salt: salt, tx: tx, before: set, after: set}}, word{})
	}
	good := append(make([]byte, 32), epoch[:]...)
	if err := try(good); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{append(good[:64:64], 0), append(good[:64:64], make([]byte, 32)...), good[:63], good[:32], nil} {
		if err := try(data); nameOf(err) != "control_receipt" {
			t.Errorf("%d bytes: %v", len(data), err)
		}
	}
}

// TestKinds: where a list is asked for, a string with the same bytes is no list, and the other way round (ZKEV1.md A.1).
func TestKinds(t *testing.T) {
	inside := func(l rlpList) []byte { // the items of a list, without its head
		var out []byte
		for _, x := range l {
			out = append(out, enc(x)...)
		}
		return out
	}
	header := enc(plainHeader())
	two := append([]byte{2}, enc(plainFields(12))...)
	receipt := func(b []byte) []byte { return append([]byte{2}, b...) }
	topics := replaced(plainLog(), 1, inside(rlpList{make([]byte, 32)}))
	for name, c := range map[string][2][]byte{
		"topics-in-a-string":      {two, receipt(enc(plainReceipt(topics)))},
		"receipt-in-a-string":     {two, receipt(enc(inside(plainReceipt(plainLog()))))},
		"log-in-a-string":         {two, receipt(enc(plainReceipt(inside(plainLog()))))},
		"logs-in-a-string":        {two, receipt(enc(replaced(plainReceipt(), 3, inside(rlpList{plainLog()}))))},
		"transaction-in-a-string": {append([]byte{2}, enc(inside(plainFields(12)))...), receipt(enc(plainReceipt(plainLog())))},
	} {
		if err := opened(header, c[0], c[1], 3, 0); nameOf(err) != "receipt" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := parseHeader(hexOf(enc(inside(plainHeader())))[2:]); nameOf(err) != "header_rlp" {
		t.Errorf("a header in a string: %v", err)
	}

	key := []byte{0x12, 0x34}
	path := rlpList{[]byte{0x20}, []byte{0x12}, []byte{0x34}}
	branch := rlpList(append(emptyItems(16), rlpList{[]byte{5}}))
	beside := func(v any) rlpList { return replaced(rlpList(emptyItems(17)), 5, v) }
	for name, c := range map[string]struct {
		node []byte
		key  []byte
	}{
		"node-in-a-string":        {enc(inside(rlpList{[]byte{0x20, 0x12, 0x34}, []byte{5}})), key},
		"path-in-a-list":          {enc(rlpList{path, []byte{5}}), key},
		"leaf-value-in-a-list":    {enc(rlpList{[]byte{0x20, 0x12, 0x34}, rlpList{[]byte{5}}}), key},
		"branch-value-in-a-list":  {enc(branch), nil},
		"byte-after-the-node":     {append(enc(rlpList{[]byte{0x20, 0x12, 0x34}, []byte{5}}), 0), key},
		"wrong-item-beside":       {enc(beside(rlpRaw{0xc1, 0x81})), key},
		"wrong-number-beside":     {enc(beside(rlpRaw{0x81, 5})), key},
		"embedded-node-in-string": {enc(replaced(rlpList(emptyItems(17)), 1, inside(rlpList{[]byte{0x32, 0x34}, []byte{5}}))), key},
	} {
		at := keccak(c.node)
		if _, got := (&nodeSet{byHash: map[word]*trieNode{at: {bytes: c.node}}}).walk(at, c.key); got != walkMalformed {
			t.Errorf("%s: %d", name, got)
		}
	}

	a, account := address{1}, rlpList{[]byte{}, []byte{1}, emptyRoot[:], make([]byte, 32)}
	h := keccak(a[:])
	b := &trieBuilder{}
	root := b.root([]entry{{nibbles(h[:]), enc(inside(account))}})
	set := &nodeSet{hexes: bareHex(sortedNodes(b.nodes))}
	if err := set.open(); err != nil {
		t.Fatal(err)
	}
	if _, err := newStateProof(root, set).account(a); nameOf(err) != "state_form" {
		t.Errorf("an account in a string: %v", err)
	}
	if (&logEntry{data: bytes.Repeat([]byte{7}, 31)}).leafIs(word(append(bytes.Repeat([]byte{7}, 31), 0))) {
		t.Error("31 bytes are a leaf")
	}
}

// TestNoHeaderThere: a first slot of zero says that the light client has no header there. The two others are then not needed (ZKEV1.md 9.4).
func TestNoHeaderThere(t *testing.T) {
	client, height := address{1}, uint64(77)
	first := clientSlot(height, 0)
	at := keccak(first[:])
	storage := &trieBuilder{} // one other slot, so that the walk to the first one ends in a branch, and those to the others at a missing node
	far := at
	far[0] ^= 0x10
	root := storage.root([]entry{{nibbles(far[:]), []byte{1}}, {append([]byte{at[0]>>4 ^ 2}, nibbles(far[:])[1:]...), bytes.Repeat([]byte{1}, 1)}})
	b := &trieBuilder{}
	key := keccak(client[:])
	state := b.root([]entry{{nibbles(key[:]), enc(rlpList{[]byte{}, []byte{}, root[:], make([]byte, 32)})}})
	set := &nodeSet{hexes: bareHex(sortedNodes(append(b.nodes, storage.nodes[len(storage.nodes)-1])))}
	if err := set.open(); err != nil {
		t.Fatal(err)
	}
	p := newStateProof(state, set)
	if r, err := p.slot(client, first); err != nil || !r.known || !isZero(r.value) {
		t.Fatal("the first slot is not shown as zero")
	}
	hidden := 0
	for tries := uint64(0); tries < 200; tries++ { // heights whose first slot is shown, and one of the others not
		h0, _ := p.slot(client, clientSlot(tries, 0))
		h1, _ := p.slot(client, clientSlot(tries, 1))
		h2, _ := p.slot(client, clientSlot(tries, 2))
		if !h0.known || (h1.known && h2.known) {
			continue
		}
		hidden++
		if got, known, err := readHeader(p, client, tries); err != nil || !known || got != (header{height: tries}) {
			t.Fatalf("height %d: %v %v %v", tries, got, known, err)
		}
	}
	if hidden == 0 {
		t.Error("no height with a hidden slot")
	}
}

// TestLiteralLimits: the numbers of ZKEV1.md 2.1, 9.8 and A.2 themselves, not the names that the code gives them.
func TestLiteralLimits(t *testing.T) {
	if maxFile != 67108864 || maxNodes != 8192 || maxSlots != 1024 || maxText != 4096 || maxIndex != 2147483648 || maxDepth != 64 ||
		maxLists != 64 || maxSteps != 4096 || maxRecords != 64 || maxOps != 4 || maxAuthAccounts != 256 || maxAuthHops != 255 || maxAuthNodes != 65536 {
		t.Error("a limit is another number")
	}
	put := func(name string, value any, path ...any) func(*testing.T, *synthFile) {
		return func(_ *testing.T, s *synthFile) { at(s.core(), path...).(object)[name] = value }
	}
	runCases(t, []fileCase{
		{"leg-15", ranWrapped, put("legIndex", 15, "leg"), Refused, "leg_mismatch"},
		{"leg-16", ranWrapped, put("legIndex", 16, "leg"), Refused, "format"},
		{"kind-0", ranWrapped, put("kind", 0, "leg"), Refused, "format"},
		{"kind-3", ranWrapped, put("kind", 3, "leg"), Refused, "format"},
		{"index-2^31", ranWrapped, put("index", json.Number("2147483648"), "outcome", "event"), Refused, "receipt"},
		{"index-2^31+1", ranWrapped, put("index", json.Number("2147483649"), "outcome", "event"), Refused, "format"},
		{"log-2^31", ranWrapped, put("logIndex", json.Number("2147483648"), "outcome", "event"), Refused, "receipt"},
		{"log-2^31+1", ranWrapped, put("logIndex", json.Number("2147483649"), "outcome", "event"), Refused, "format"},
		{"text-4096", ranWrapped, put("principalUrl", strings.Repeat("a", 4096), "kernel"), Refused, "kernel_url"},
		{"text-4097", ranWrapped, put("principalUrl", strings.Repeat("a", 4097), "kernel"), Refused, "format"},
	})
	for n, want := range map[int]string{1024: "", 1025: "too_large"} {
		s, _, _ := slotsFile(t)
		var l []any
		for i := 0; i < n; i++ {
			l = append(l, slotKey(uint64(i)))
		}
		add := s.file["additions"].([]any)[0].(object)
		add["accounts"] = []any{object{"address": at(add, "accounts", 0, "address"), "slots": l}}
		if a := s.verify(t, Options{}); a.ReasonName() != want && (want != "" || a.ReasonName() == "too_large") {
			t.Errorf("%d slots: %s", n, a.ReasonName())
		}
	}
	for text, want := range map[string]bool{strings.Repeat("[", 64) + "0" + strings.Repeat("]", 64): true,
		strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65): false, `"a` + string(rune(92)): false, string(rune(92)): false} {
		if canonical(text) != want {
			t.Errorf("%.10s with %d bytes", text, len(text))
		}
	}
	for _, s := range []string{"-1", "+1", "1_0", " 1"} {
		r := newReader(`"` + s + `"`)
		if r.chainID(); r.done() {
			t.Errorf("the chain id %q is read", s)
		}
	}
	for last, want := range map[byte]bool{1: true, 2: false, 3: false, 0x7f: false} {
		r := &varReader{b: append(bytes.Repeat([]byte{0x80}, 9), last)}
		if n := r.uv(); r.bad == want || (want && n != 1<<63) {
			t.Errorf("a tenth byte %d: %d %v", last, n, r.bad)
		}
	}
}

// TestNamesOfFaults: faults that a later check would call by another name (ZKEV1.md 3, 6.3, 7.1).
func TestNamesOfFaults(t *testing.T) {
	for _, key := range []string{"additions", "core", "segments"} {
		s := baseFile(t, ranWrapped)
		s.file["other"] = s.file[key]
		delete(s.file, key)
		if a, err := Verify(canonicalBytes(t, s.file), Options{ReleaseList: s.list}); err != nil || a.ReasonName() != "format" {
			t.Errorf("without %s: %v %v", key, a, err)
		}
	}
	id := [32]byte{1}
	for _, p := range []ProofPair{{ProgramA: &id, ProgramB: &id, ProofB: []byte{}}, {ProgramA: &id, ProgramB: &id, ProofA: []byte{}}} {
		if err := VerifyPair(p, nil); nameOf(err) != "stack_missing" {
			t.Errorf("a missing proof of unknown programs: %v", err)
		}
	}
	// One item that is no index: not a leg that is somewhere else.
	raw := join([]byte{1}, lv([]byte{1}, lv([]byte("acc://a.acme/k"))), []byte{2}, lv([]byte{1, 5, 2}, lv([]byte{1, 3, 2}, lv([]byte("no index")))))
	in, err := parseIntent(raw)
	if err != nil {
		t.Fatal(err)
	}
	v := &verifier{a: &Answer{}, c: &core{transaction: hexOf(raw)[2:], txHash: in.hash}}
	if err := v.checkIntent(); nameOf(err) != "index_invalid" {
		t.Errorf("an item that is no index: %v", err)
	}
	// A time of more than 64 bits is no time, also after a header at second 0.
	row, steps := realSteps(t)
	from := row.checkpoint
	from.seconds, from.nanos = 0, 0
	x := *steps[0]
	pv := unhex(x.publicValues)
	setWord(pv, 6, word{})
	setWord(pv, 7, word{})
	setWord(pv, 11, word{0: 1})
	setWord(pv, 12, wordOf(5))
	x.publicValues = hexOf(pv)[2:]
	var missed []string
	if _, err := newWalk(row, &missed).direct(&x, from, false); nameOf(err) != "step_statement" {
		t.Errorf("a wide time: %v", err)
	}
}

// TestWhatIsTrusted: an earlier proof behind the record of version 5, and whose release list it is (ZKEV1.md 8).
func TestWhatIsTrusted(t *testing.T) {
	for _, c := range []struct {
		call   *proofCall
		behind bool
		want   bool
	}{{&proofCall{}, false, false}, {&proofCall{}, true, true}, {nil, false, true}} {
		v := &verifier{a: &Answer{Blocks: []BlockAnswer{}}, d: &block{}, list: &ReleaseList{}, row: &deployment{version: 4},
			c: &core{status: statusProven, outcome: outcomeExecuted}, stmt: &statement{call: c.call, behind: c.behind}}
		if v.fillTrust(nil); has(v.a.Trust, "proof_checked_by_contract") != c.want {
			t.Errorf("behind %v: %v", c.behind, v.a.Trust)
		}
	}
	for embedded, want := range map[bool]string{true: "the one built into this program", false: "the one that you gave"} {
		v := &verifier{embedded: embedded, c: &core{status: statusProven, outcome: outcomeExecuted},
			a: &Answer{Verdict: Verified, Trust: []string{"release_list"}}}
		if v.fillSummary(); !strings.Contains(strings.Join(v.a.Summary, "\n"), want) {
			t.Errorf("embedded %v: %q", embedded, v.a.Summary)
		}
	}
}

// TestFormBeforeAll: what is no file of this form is called so, whatever else is wrong with it (ZKEV1.md 8, step 1).
func TestFormBeforeAll(t *testing.T) {
	if canonical(`{:1}`) || canonical(`{"a":1,:1}`) {
		t.Error("a value without a key is JSON")
	}
	// The form of the file is judged before the size of a set.
	s := baseFile(t, ranWrapped)
	nodes := make([]any, maxNodes+1)
	for i := range nodes {
		nodes[i] = "0x"
	}
	at(s.core(), "outcome", "event").(object)["nodes"] = nodes
	if a := s.verify(t, Options{}); a.ReasonName() != "too_large" {
		t.Errorf("8193 nodes: %s", a.ReasonName())
	}
	many := newReader(string(canonicalBytes(t, nodes)))
	if set := many.nodes(); !many.done() || set.count != maxNodes+1 || len(set.hexes) != maxNodes {
		t.Errorf("%d nodes are counted and %d kept", set.count, len(set.hexes))
	}
	s.file["additions"] = object{}
	if a := s.verify(t, Options{}); a.ReasonName() != "format" {
		t.Errorf("additions that are no list: %s", a.ReasonName())
	}
	if _, err := ParseReleaseList(make([]byte, maxFile+1)); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a release list of more than 64 MiB: %v", err)
	}
}

// TestWindowTurned: the length of a window that ends before it begins is no small number (ZKEV1.md A.3).
func TestWindowTurned(t *testing.T) {
	index := func(from, to uint64) []byte {
		b := append(indexMagic[:0:0], indexMagic[:]...)
		for _, w := range []word{wordOf(1), wordOf(1), wordOf(5), {31: 7}, wordOf(1), {}, {}, wordOf(from), wordOf(to), {}} {
			b = append(b, w[:]...)
		}
		return b
	}
	if _, why := parseIndex(index(5, 604805)); why != "" {
		t.Fatal(why)
	}
	for _, w := range [][2]uint64{{5, 604806}, {6, 5}, {1<<64 - 1, 0}, {1<<64 - 604800, 0}} {
		if _, why := parseIndex(index(w[0], w[1])); why == "" {
			t.Errorf("a window from %d to %d", w[0], w[1])
		}
	}
}

// TestBackfillFromZero: a backfill path starts at a header of the updates. Height 0 is no such header (ZKEV1.md 6.4).
func TestBackfillFromZero(t *testing.T) {
	row, steps := realSteps(t)
	first := *steps[1]
	pv := unhex(first.publicValues)
	for i := 3; i < 8; i++ {
		setWord(pv, i, word{})
	}
	setWord(pv, 15, wordOf(1))
	first.publicValues, first.from = hexOf(pv)[2:], 0
	var missed []string
	w := newWalk(row, &missed)
	err := w.follow(&path{rest: steps[:1], to: steps[0].to}, []path{{rest: []*step{&first}, to: first.to}}, []namedHeader{{height: first.to}})
	if nameOf(err) != "step_chain_gap" {
		t.Error(err)
	}
}

// TestNotEveryCheck: an addition that this program does not judge leaves the outcome verified, and the detail says that it is open.
func TestNotEveryCheck(t *testing.T) {
	s := baseFile(t, ranWrapped)
	if a := s.verify(t, Options{}); a.Detail != "Every check passed." {
		t.Error(a.Detail)
	}
	s.file["additions"] = []any{authorityAddition(1, 0, 1)}
	want := "The outcome is shown. Still open: the file has an addition authority; this program does not judge it."
	if a := s.verify(t, Options{}); a.Verdict != Verified || a.Detail != want {
		t.Errorf("%s: %s", a.Verdict, a.Detail)
	}
}
