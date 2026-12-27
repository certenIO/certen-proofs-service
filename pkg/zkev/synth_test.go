package zkev

import (
	"encoding/json"
	"io/fs"
	"sort"
	"strings"
	"testing"
)

// Blocks, receipts and states made here, for what the vectors of the room do not have: version 5 of the statement, and
// storage slots. A case takes a base of the room and puts other blocks into it.

type rlpList []any // []byte, rlpRaw or rlpList

type rlpRaw []byte

func enc(v any) []byte {
	head := func(base byte, n int) []byte {
		if n <= 55 {
			return []byte{base + byte(n)}
		}
		size := rlpIndexBytes(uint64(n))
		return append([]byte{base + 55 + byte(len(size))}, size...)
	}
	switch x := v.(type) {
	case rlpRaw:
		return x
	case []byte:
		if len(x) == 1 && x[0] < 0x80 {
			return x
		}
		return append(head(0x80, len(x)), x...)
	case rlpList:
		var body []byte
		for _, i := range x {
			body = append(body, enc(i)...)
		}
		return append(head(0xc0, len(body)), body...)
	}
	panic("no RLP")
}

func rlpIndexBytes(n uint64) []byte {
	w := wordOf(n)
	return trimmed(w)
}

func trimmed(w word) []byte { return []byte(strings.TrimLeft(string(w[:]), "\x00")) }

func hexPrefix(nibbles []byte, leaf bool) []byte {
	flag := byte(0)
	if leaf {
		flag = 2
	}
	if len(nibbles)%2 == 1 {
		nibbles = append([]byte{flag + 1}, nibbles...)
	} else {
		nibbles = append([]byte{flag, 0}, nibbles...)
	}
	var out []byte
	for i := 0; i < len(nibbles); i += 2 {
		out = append(out, nibbles[i]<<4|nibbles[i+1])
	}
	return out
}

type trieBuilder struct{ nodes [][]byte }

type entry struct {
	key   []byte // nibbles
	value []byte
}

func nibbles(b []byte) []byte {
	var out []byte
	for _, x := range b {
		out = append(out, x>>4, x&15)
	}
	return out
}

func (t *trieBuilder) root(entries []entry) word {
	if len(entries) == 0 {
		return emptyRoot
	}
	n := t.node(entries)
	t.nodes = append(t.nodes, n)
	return keccak(n)
}

func (t *trieBuilder) ref(entries []entry) any {
	n := t.node(entries)
	if len(n) < 32 {
		return rlpRaw(n)
	}
	t.nodes = append(t.nodes, n)
	h := keccak(n)
	return h[:]
}

func (t *trieBuilder) node(entries []entry) []byte {
	if len(entries) == 1 {
		return enc(rlpList{hexPrefix(entries[0].key, true), entries[0].value})
	}
	same := 0
	for ; ; same++ {
		at := entries[0].key[same]
		differ := false
		for _, e := range entries {
			differ = differ || e.key[same] != at
		}
		if differ {
			break
		}
	}
	if same > 0 {
		var cut []entry
		for _, e := range entries {
			cut = append(cut, entry{e.key[same:], e.value})
		}
		return enc(rlpList{hexPrefix(entries[0].key[:same], false), t.ref(cut)})
	}
	var out rlpList
	for i := byte(0); i < 16; i++ {
		var side []entry
		for _, e := range entries {
			if e.key[0] == i {
				side = append(side, entry{e.key[1:], e.value})
			}
		}
		if len(side) == 0 {
			out = append(out, []byte{})
		} else {
			out = append(out, t.ref(side))
		}
	}
	return enc(append(out, []byte{}))
}

type synthAccount struct {
	code  word
	slots map[word]word
}

// synthState makes a state trie with these accounts, and gives every node of it.
func synthState(accounts map[address]synthAccount) (word, []string) {
	t := &trieBuilder{}
	var all []entry
	for a, acc := range accounts {
		var slots []entry
		for k, v := range acc.slots {
			if !isZero(v) {
				at := keccak(k[:])
				slots = append(slots, entry{nibbles(at[:]), enc(trimmed(v))})
			}
		}
		storage := t.root(slots)
		at := keccak(a[:])
		all = append(all, entry{nibbles(at[:]), enc(rlpList{[]byte{1}, []byte{}, storage[:], acc.code[:]})})
	}
	root := t.root(all)
	return root, sortedNodes(t.nodes)
}

func sortedNodes(nodes [][]byte) []string {
	byHash := map[string]string{}
	var order []string
	for _, n := range nodes {
		h := keccak(n)
		if _, there := byHash[string(h[:])]; !there {
			order = append(order, string(h[:]))
			byHash[string(h[:])] = hexOf(n)
		}
	}
	sort.Strings(order)
	out := []string{}
	for _, h := range order {
		out = append(out, byHash[h])
	}
	return out
}

// withRoots puts other roots into a header. An empty word leaves the old one.
func withRoots(header string, state, txs, receipts word) string {
	fields := map[int]any{}
	for i, w := range map[int]word{3: state, 4: txs, 5: receipts} {
		if !isZero(w) {
			fields[i] = w[:]
		}
	}
	return withFields(header, fields)
}

// withFields puts other fields into a header.
func withFields(header string, fields map[int]any) string {
	it, err := rlpWhole(unhex(header))
	if err != nil {
		panic(err)
	}
	f, _ := rlpFields(it, 15, 32)
	var out rlpList
	for i, x := range f {
		if v, there := fields[i]; there {
			out = append(out, v)
		} else {
			out = append(out, rlpRaw(x.raw))
		}
	}
	return hexOf(enc(out))
}

type synthLog struct {
	from   address
	topics []word
	data   []byte
}

// synthInclusion puts one transaction with these logs into a block made from a header.
func synthInclusion(header string, tx []byte, logs []synthLog, logIndex int) map[string]any {
	var list rlpList
	for _, l := range logs {
		var topics rlpList
		for _, t := range l.topics {
			topics = append(topics, t[:])
		}
		list = append(list, rlpList{l.from[:], topics, l.data})
	}
	receipt := append([]byte{tx[0]}, enc(rlpList{[]byte{1}, []byte{1}, make([]byte, 256), list})...)
	key := nibbles(rlpIndex(0))
	txs, receipts := &trieBuilder{}, &trieBuilder{}
	txRoot := txs.root([]entry{{key, tx}})
	receiptRoot := receipts.root([]entry{{key, receipt}})
	return map[string]any{"header": withRoots(header, word{}, txRoot, receiptRoot), "index": 0, "logIndex": logIndex,
		"nodes": sortedNodes(append(txs.nodes, receipts.nodes...))}
}

type object = map[string]any

func readRoom(t testing.TB, name string) any {
	t.Helper()
	folder, err := roomFolder()
	if err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile(folder, name)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			v = v.(object)[k]
		case int:
			v = v.([]any)[k]
		}
	}
	return v
}

func canonicalBytes(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func headerText(v any) string { return v.(string)[2:] }

// v5Case is what a test changes of a file whose proof is one of version 5.
type v5Case struct {
	base       string
	role       string
	rules      uint64
	flags      uint64
	first      uint64
	minHeight  uint64
	ledger     word // height of the ledger header; zero: the one of the base header
	extra      int  // data words more in the second log
	otherTopic bool
	otherTx    bool                               // the second log names another transaction
	direct     func(words []word, chains *[]word) // a direct call, whose words a test can change
	record     func(slots *[4]word)
	light      func(slots map[word]word, height uint64)
	twin       bool   // a row before the named one: the other adapter of the kernel, with the same anchor
	twinProof  bool   // and its first proof there, in the block after D, whose state is shown
	time       uint64 // of the base header, and the T of the core; 0: the one of the base
}

func newV5(base string) *v5Case {
	return &v5Case{base: base, role: rolePayments, rules: 131081, flags: 13, first: 1, minHeight: 1}
}

// The second verifier of the kernel in the bases of cfdc0555.
const (
	twinAdapter = "0x4d0dc67c91b1f2f997eb96f956a846d6af147259"
	twinCode    = "0x21bac8043f23fac3a0a81007e367ac7b177f7d953e32b40ad1dce624695c7634"
)

type synthFile struct {
	file   object // zkev-file/1
	list   *ReleaseList
	height uint64
}

// build makes the file and the release list of a case.
func (x *v5Case) build(t testing.TB) *synthFile {
	t.Helper()
	root := readRoom(t, "bases/"+x.base+".json").(object)
	if root["core"] == nil {
		root = object{"additions": []any{}, "core": root, "format": formatFile, "segments": []any{}}
	}
	c := root["core"].(object)
	releases := readRoom(t, "release-lists/test-only-two-releases.json").(object)
	rel := releases["releases"].([]any)[0].(object)
	authorization := c["authorization"].(object)

	var row object
	for _, d := range rel["deployments"].([]any) {
		if at(d, "chainId") == at(c, "leg", "chainId") && at(d, "adapter") == authorization["adapter"] {
			row = d.(object)
		}
	}
	old, inc := oldEvent(t, authorization["event"])
	height := lastEight(old.word(1))
	delete(row, "allowedExecutorVersions")
	delete(row, "requiredFlags")
	row["statementVersion"], row["role"], row["minHeaderHeight"] = 5, x.role, dec(x.minHeight)
	row["rules"] = []any{object{"level": 2, "version": 9}, object{"level": 0, "version": 10}}
	row["intentProgramA"], row["intentProgramB"] = "0x"+strings.Repeat("01", 32), "0x"+strings.Repeat("02", 32)
	row["batchProgramA"], row["batchProgramB"] = "0x"+strings.Repeat("ba", 32), "0x"+strings.Repeat("bb", 32)
	if x.time > 0 {
		c["leg"].(object)["time"] = dec(x.time)
	}
	point := row["checkpoint"].(object)
	point["height"], point["timeSeconds"] = dec(height), at(c, "leg", "time")
	rel["deployments"] = []any{row}
	if x.twin {
		other := object{}
		for k, v := range row {
			other[k] = v
		}
		other["adapter"], other["adapterCodeHash"] = twinAdapter, twinCode
		rel["deployments"] = []any{other, row}
	}
	releases["releases"] = []any{rel}
	list, err := ParseReleaseList(canonicalBytes(t, releases))
	if err != nil {
		t.Fatal(err)
	}
	c["release"] = object{"id": list.releases[0].id, "sha256": hexOf(list.releases[0].sha[:])}
	authorization["steps"] = object{"backfills": []any{}, "updates": object{"rest": []any{}, "segments": []any{}, "to": dec(height)}}

	anchor := unhexAddress(headerText(row["anchor"]))
	checkpoint := unhexWord(headerText(point["headerHash"]))
	ledger := x.ledger
	if isZero(ledger) {
		ledger = wordOf(height)
	}
	tx := inc
	if x.direct != nil {
		words := x.words(c, old, row, checkpoint, ledger)
		chain := words[5]
		chains := []word{chain}
		encoded := append(append(wordBytes(32), wordBytes(1)...), chain[:]...)
		words[5] = sha(encoded)
		x.direct(words, &chains)
		tx = directTransaction(t, anchor, chain, words, chains)
	}
	data := append([]byte{}, old.data...)
	rules, flags := wordOf(x.rules), wordOf(x.flags)
	copy(data[96:], flags[:])
	copy(data[128:], rules[:])
	first := wordOf(x.first)
	second := append(append(append([]byte{}, ledger[:]...), checkpoint[:]...), first[:]...)
	second = append(second, make([]byte, 32*x.extra)...)
	name := topicIntentLedgerHeader
	if x.otherTopic {
		name = topicIntentLedgerHeaders
	}
	of := old.topics[1]
	if x.otherTx {
		of[0] ^= 1
	}
	logs := []synthLog{{anchor, old.topics, data}, {anchor, []word{name, of}, second}}
	authorization["event"] = synthInclusion(headerText(at(authorization, "event", "header")), tx, logs, 0)

	if state, ok := lastOf(root["additions"]).(object); ok && state["kind"] == "state" {
		x.state(t, root, state, row, old, ledger)
		if x.twinProof {
			d := headerText(at(c, "outcome", "block"))
			b, err := parseHeader(d)
			if err != nil {
				t.Fatal(err)
			}
			event := synthInclusion(withFields(d, map[int]any{0: b.hash[:], 8: trimmed(wordOf(b.number + 1))})[2:], tx, logs, 0)
			state["block"] = event["header"]
			state["later"].(object)["proofs"] = []any{object{"adapter": twinAdapter, "event": event}}
		}
	}
	return &synthFile{file: root, list: list, height: height}
}

func lastOf(list any) any {
	l := list.([]any)
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

// oldEvent gives the log of the proof in the base, and its transaction.
func oldEvent(t testing.TB, event any) (*logEntry, []byte) {
	t.Helper()
	r := newReader(string(canonicalBytes(t, event)))
	in := r.inclusion()
	if !r.done() || !in.nodes.load() {
		t.Fatal("the event of the base has another shape")
	}
	e, err := in.open()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := in.nodes.walk(e.block.txRoot, rlpIndex(in.index))
	return e.log, raw
}

func (x *v5Case) words(c object, old *logEntry, row object, checkpoint, ledger word) []word {
	source := at(c, "kernel", "principalUrl").(string)
	if x.kind(c) == 2 {
		source = at(c, "kernel", "controlUrl").(string)
	}
	chain := wordOf(84532)
	return []word{statementIDs[5], wordOf(5), unhexWord(headerText(row["chainIdHash"])), old.word(1), checkpoint, chain,
		wordOfAddress(unhexAddress(headerText(row["anchor"]))), sha([]byte(source)), old.topics[1], old.word(0), old.word(2),
		wordOf(x.rules), wordOf(x.flags), {}, urlHash(source), checkpoint, ledger}
}

func (x *v5Case) kind(c object) int {
	if string(at(c, "leg", "kind").(json.Number)) == "2" {
		return 2
	}
	return 1
}

func directTransaction(t testing.TB, anchor address, chain word, words []word, chains []word) []byte {
	t.Helper()
	pairs := readRoom(t, "pair-vectors.json").([]any)
	var public, list []byte
	for _, w := range words {
		public = append(public, w[:]...)
	}
	list = wordBytes(uint64(len(chains)))
	for _, c := range chains {
		list = append(list, c[:]...)
	}
	parts := [][]byte{abiPad(public), list, abiPad(unhex(headerText(at(pairs, 0, "proofA")))), abiPad(unhex(headerText(at(pairs, 0, "proofB"))))}
	input := append([]byte{}, selectorProve5...)
	var body []byte
	for _, p := range parts {
		input = append(input, wordBytes(uint64(128+len(body)))...)
		body = append(body, p...)
	}
	input = append(input, body...)
	one := []byte{1}
	return append([]byte{2}, enc(rlpList{trimmed(chain), one, one, one, one, anchor[:], []byte{}, input, rlpList{}, one, one, one})...)
}

// state makes the state of a leg that did not run anew: the kernel as it was, an anchor and a light client of version 5.
func (x *v5Case) state(t testing.TB, root, state, row object, old *logEntry, ledger word) {
	t.Helper()
	c := root["core"].(object)
	r := newReader(string(canonicalBytes(t, state["nodes"])))
	nodes := r.nodes()
	if !r.done() || !nodes.load() {
		t.Fatal("the state of the base has another shape")
	}
	header, err := parseHeader(headerText(state["block"]))
	if err != nil {
		t.Fatal(err)
	}
	p := newStateProof(header.stateRoot, nodes)
	kernel := unhexAddress(headerText(at(c, "leg", "kernel")))
	acc, err := p.account(kernel)
	if err != nil || acc == nil {
		t.Fatal("the base does not show the kernel")
	}
	k := synthAccount{code: acc.code, slots: map[word]word{}}
	for i := uint64(1); i < 10; i++ {
		s, err := p.slot(kernel, wordOf(i))
		if err != nil || !s.known {
			t.Fatal("the base does not show a slot of the kernel")
		}
		k.slots[wordOf(i)] = s.value
	}
	tx := old.topics[1]
	packed := word{7: 1}
	put := func(from int, n uint64, size int) {
		w := wordOf(n)
		copy(packed[from:from+size], w[32-size:])
	}
	put(8, x.rules, 4)
	put(12, x.flags, 4)
	put(16, lastEight(old.word(2)), 8)
	put(24, lastEight(old.word(1)), 8)
	record := [4]word{old.topics[2], old.word(0), urlHash(at(c, "kernel", "principalUrl").(string)), packed}
	if x.record != nil {
		x.record(&record)
	}
	a := synthAccount{code: unhexWord(headerText(row["anchorCodeHash"])), slots: map[word]word{}}
	for i, w := range record {
		a.slots[recordSlot(tx, uint64(i))] = w
	}
	point := row["checkpoint"].(object)
	number := func(name string) uint64 {
		n, _ := low64(wordText("0x" + strings.Repeat("00", 32)))
		for _, d := range point[name].(string) {
			n = n*10 + uint64(d-'0')
		}
		return n
	}
	when := wordOf(number("timeSeconds"))
	nanos := wordOf(number("timeNanos"))
	copy(when[20:24], nanos[28:])
	a.slots[recordSlot(tx, 4)] = wordOf(number("timeSeconds"))
	h := number("height")
	l := synthAccount{code: unhexWord(headerText(row["lightClientCodeHash"])), slots: map[word]word{
		clientSlot(h, 0): unhexWord(headerText(point["headerHash"])),
		clientSlot(h, 1): unhexWord(headerText(point["nextValsHash"])),
		clientSlot(h, 2): when,
	}}
	if x.light != nil {
		x.light(l.slots, h)
	}
	stateRoot, list := synthState(map[address]synthAccount{kernel: k, unhexAddress(headerText(row["anchor"])): a,
		unhexAddress(headerText(row["lightClient"])): l})
	block := withRoots(headerText(state["block"]), stateRoot, word{}, word{})
	state["block"], state["nodes"] = block, list
	c["outcome"].(object)["block"] = block
}

// bytes gives the file, with the hash of its core in each addition that names one.
func (s *synthFile) bytes(t testing.TB) []byte {
	t.Helper()
	s.fixCores(t)
	return canonicalBytes(t, s.file)
}

// verify checks a file, and names every block that the answer rests on as trusted.
func (s *synthFile) verify(t testing.TB, o Options) *Answer {
	t.Helper()
	o.ReleaseList = s.list
	data := s.bytes(t)
	a, err := Verify(data, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range a.Blocks {
		o.TrustedBlocks = append(o.TrustedBlocks, TrustedBlock{ChainID: at(s.file, "core", "leg", "chainId").(string), Hash: b.Hash})
	}
	if a, err = Verify(data, o); err != nil {
		t.Fatal(err)
	}
	return a
}

func has(list []string, name string) bool {
	for _, x := range list {
		if x == name {
			return true
		}
	}
	return false
}

const (
	ranWrapped = "executed-wrapped-cfdc0555"
	ranControl = "executed-control-cff7de37"
	didNotRun  = "not-executed-window-cfdc0555"
)

// TestVersion5 is ZKEV1.md 5.1, 6.1a and 6.5a on whole files.
func TestVersion5(t *testing.T) {
	five := func(base string, change func(*v5Case)) *v5Case {
		x := newV5(base)
		if change != nil {
			change(x)
		}
		return x
	}
	direct := func(change func(w []word, chains *[]word)) func(*v5Case) {
		return func(x *v5Case) {
			x.direct = func(w []word, chains *[]word) {
				if change != nil {
					change(w, chains)
				}
			}
		}
	}
	hashChains := func(w []word, chains []word) {
		b := append(wordBytes(32), wordBytes(uint64(len(chains)))...)
		for _, c := range chains {
			b = append(b, c[:]...)
		}
		w[5] = sha(b)
	}
	cases := []struct {
		name, verdict, reason string
		x                     *v5Case
		oddRules              bool
	}{
		{"ran", Verified, "", five(ranWrapped, nil), false},
		{"ran-second-rules", Verified, "", five(ranWrapped, func(x *v5Case) { x.rules = 10 }), false},
		{"ran-later-proof", Verified, "", five(ranWrapped, func(x *v5Case) { x.first = 0 }), false},
		{"first-is-no-bool", Refused, "intent_proven_log", five(ranWrapped, func(x *v5Case) { x.first = 2 }), false},
		{"second-log-longer", Refused, "intent_proven_log", five(ranWrapped, func(x *v5Case) { x.extra = 1 }), false},
		{"second-log-of-another-transaction", Refused, "intent_proven_log", five(ranWrapped, func(x *v5Case) { x.otherTx = true }), false},
		{"second-log-of-version-4", Refused, "intent_proven_log", five(ranWrapped, func(x *v5Case) { x.otherTopic = true }), false},
		{"low-header", Refused, "header_height", five(ranWrapped, func(x *v5Case) { x.minHeight = 1 << 40 }), false},
		{"wide-ledger", Refused, "header_height", five(ranWrapped, func(x *v5Case) { x.ledger = word{23: 1, 31: 1} }), false},
		{"ledger-not-reached", Refused, "step_chain_gap", five(ranWrapped, func(x *v5Case) { x.ledger = wordOf(7) }), false},
		{"flag-not-defined", Refused, "flags_unknown", five(ranWrapped, func(x *v5Case) { x.flags = 13 | 16 }), false},
		{"nothing-executed", Refused, "flags_required", five(ranWrapped, func(x *v5Case) { x.flags = 9 }), false},
		{"no-results", Refused, "flags_required", five(ranWrapped, func(x *v5Case) { x.flags = 12 }), false},
		{"unread-fields", Refused, "unknown_fields", five(ranWrapped, func(x *v5Case) { x.flags = 45 }), false},
		{"rules-not-listed", Refused, "executor_version", five(ranWrapped, func(x *v5Case) { x.rules = 10 | 1<<16 }), false},
		{"rules-too-low", Refused, "executor_version", five(ranWrapped, func(x *v5Case) { x.rules = 9 | 1<<16 }), false},
		{"rules-not-named", Refused, "executor_version", five(ranWrapped, func(x *v5Case) { x.rules = 0 }), false},
		{"rules-too-wide", Refused, "executor_version", five(ranWrapped, func(x *v5Case) { x.rules = 1<<32 | 131081 }), false},
		{"payment-through-control", Refused, "adapter_role", five(ranWrapped, func(x *v5Case) { x.role = roleControl }), false},
		{"odd-payment-through-control", Refused, "adapter_role",
			five(ranWrapped, func(x *v5Case) { x.role, x.flags = roleControl, 12 }), false},
		{"control-through-payments", Verified, "", five(ranControl, nil), false},
		{"normal-control-through-control", Refused, "adapter_role", five(ranControl, func(x *v5Case) { x.role = roleControl }), false},
		{"control-without-results", Verified, "", five(ranControl, func(x *v5Case) { x.role, x.flags = roleControl, 12 }), true},
		{"control-with-unread-fields", Verified, "", five(ranControl, func(x *v5Case) { x.role, x.flags = roleControl, 45 }), true},
		{"control-under-new-rules", Verified, "", five(ranControl, func(x *v5Case) { x.role, x.rules = roleControl, 11 }), true},
		{"control-under-low-rules", Refused, "executor_version", five(ranControl, func(x *v5Case) { x.role, x.rules = roleControl, 9|1<<16 }), false},
		{"control-under-wide-rules", Refused, "executor_version", five(ranControl, func(x *v5Case) { x.role, x.rules = roleControl, 1<<32|131081 }), false},
		{"control-under-no-rules", Verified, "", five(ranControl, func(x *v5Case) { x.role, x.rules = roleControl, 0 }), true},

		// With a direct call nothing but the proofs is wrong in the first one: nobody can make a true one here.
		{"direct", Refused, "groth16_a", five(ranWrapped, direct(nil)), false},
		{"direct-two-chains", Refused, "groth16_a", five(ranWrapped, direct(func(w []word, c *[]word) {
			*c = append([]word{wordOf(5)}, *c...)
			hashChains(w, *c)
		})), false},
		{"direct-chains-fall", Refused, "statement_chain", five(ranWrapped, direct(func(w []word, c *[]word) {
			*c = append(*c, wordOf(5))
			hashChains(w, *c)
		})), false},
		{"direct-chain-twice", Refused, "statement_chain", five(ranWrapped, direct(func(w []word, c *[]word) {
			*c = append(*c, (*c)[0])
			hashChains(w, *c)
		})), false},
		{"direct-other-chain", Refused, "statement_chain", five(ranWrapped, direct(func(w []word, c *[]word) {
			*c = []word{wordOf(5)}
			hashChains(w, *c)
		})), false},
		{"direct-33-chains", Refused, "statement_chain", five(ranWrapped, direct(func(w []word, c *[]word) {
			for i := uint64(0); i < 32; i++ {
				*c = append(*c, wordOf(90000+i))
			}
			hashChains(w, *c)
		})), false},
		{"direct-chains-hash", Refused, "statement_chain", five(ranWrapped, direct(func(w []word, c *[]word) { w[5][0] ^= 1 })), false},
		{"direct-id-of-version-4", Refused, "statement_version", five(ranWrapped, direct(func(w []word, c *[]word) { w[0] = statementIDs[4] })), false},
		{"direct-id", Refused, "statement_id", five(ranWrapped, direct(func(w []word, c *[]word) { w[0][0] ^= 1 })), false},
		{"direct-version", Refused, "guest_version", five(ranWrapped, direct(func(w []word, c *[]word) { w[1] = wordOf(4) })), false},
		{"direct-partition", Refused, "chain_id_hash", five(ranWrapped, direct(func(w []word, c *[]word) { w[2][0] ^= 1 })), false},
		{"direct-height", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[3] = wordOf(1) })), false},
		{"direct-anchor", Refused, "statement_anchor", five(ranWrapped, direct(func(w []word, c *[]word) { w[6][31] ^= 1 })), false},
		{"direct-account", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[7][0] ^= 1 })), false},
		{"direct-transaction", Refused, "statement_tx", five(ranWrapped, direct(func(w []word, c *[]word) { w[8][0] ^= 1 })), false},
		{"direct-entry", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[9][0] ^= 1 })), false},
		{"direct-word-10", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[10][31] ^= 1 })), false},
		{"direct-rules", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[11] = wordOf(10) })), false},
		{"direct-flags", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[12] = wordOf(12) })), false},
		{"direct-word-13", Refused, "statement_range", five(ranWrapped, direct(func(w []word, c *[]word) { w[13][0] = 1 })), false},
		{"direct-word-14", Refused, "statement_account", five(ranWrapped, direct(func(w []word, c *[]word) { w[14][0] ^= 1 })), false},
		{"direct-ledger", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[15][0] ^= 1 })), false},
		{"direct-ledger-height", Refused, "intent_proven_log", five(ranWrapped, direct(func(w []word, c *[]word) { w[16][31] ^= 1 })), false},

		{"did-not-run", Verified, "", five(didNotRun, nil), false},
		{"did-not-run-later-proof", Refused, "intent_proven_log", five(didNotRun, func(x *v5Case) { x.first = 0 }), false},
		{"did-not-run-odd-record", Verified, "", five(didNotRun, func(x *v5Case) { x.flags = 32 }), true},
		{"did-not-run-low-header", Verified, "", five(didNotRun, func(x *v5Case) { x.minHeight = 1 << 40 }), false},
		{"did-not-run-results-later", Verified, "", five(didNotRun, func(x *v5Case) {
			x.flags = 12
			x.record = func(s *[4]word) { s[3][15] |= 1 }
		}), true},
		{"did-not-run-cleaned-later", Verified, "", five(didNotRun, func(x *v5Case) {
			x.flags = 45
			x.record = func(s *[4]word) { s[3][15] &^= 32; s[3][9] = 0; s[3][11] = 10 }
		}), true},
		{"did-not-run-other-rules", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][9] = 0; s[3][11] = 10 }
		}), false},
		{"did-not-run-no-record", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][7] = 0 }
		}), false},
		{"did-not-run-record-of-2", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][7] = 2 }
		}), false},
		{"did-not-run-entry", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[1][0] ^= 1 }
		}), false},
		{"did-not-run-height", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][31] ^= 1 }
		}), false},
		{"did-not-run-word-10", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][16] ^= 1 }
		}), false},
		{"did-not-run-account", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[0][0] ^= 1 }
		}), false},
		{"did-not-run-account-id", Refused, "anchor_record", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[2][0] ^= 1 }
		}), false},
		{"did-not-run-no-header", Refused, "header_anchored", five(didNotRun, func(x *v5Case) {
			x.light = func(s map[word]word, h uint64) { s[clientSlot(h, 0)] = word{} }
		}), false},
		{"did-not-run-other-header", Refused, "header_fork", five(didNotRun, func(x *v5Case) {
			x.light = func(s map[word]word, h uint64) { s[clientSlot(h, 0)] = word{1} }
		}), false},
		{"did-not-run-other-validators", Refused, "header_fork", five(didNotRun, func(x *v5Case) {
			x.light = func(s map[word]word, h uint64) { s[clientSlot(h, 1)] = word{1} }
		}), false},
		{"did-not-run-other-time", Refused, "header_fork", five(didNotRun, func(x *v5Case) {
			x.light = func(s map[word]word, h uint64) { s[clientSlot(h, 2)] = word{31: 1} }
		}), false},
		{"twin-row", Refused, "canonical_choice", five(didNotRun, func(x *v5Case) { x.twin = true }), false},
		{"twin-row-with-its-proof", Refused, "canonical_choice", five(didNotRun, func(x *v5Case) { x.twin, x.twinProof = true, true }), false},
		{"twin-row-with-a-later-proof", Refused, "canonical_choice", five(didNotRun, func(x *v5Case) {
			x.twin, x.twinProof, x.first = true, true, 0
		}), false},
		{"did-not-run-unused-bytes", Verified, "", five(didNotRun, func(x *v5Case) {
			x.record = func(s *[4]word) { s[3][0] = 9 }
		}), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := c.x.build(t).verify(t, Options{Require: []string{"proven"}})
			if a.Verdict != c.verdict || a.ReasonName() != c.reason {
				t.Fatalf("got %s %s, want %s %s (%s)", a.Verdict, a.ReasonName(), c.verdict, c.reason, a.Detail)
			}
			if a.Verdict != Verified {
				return
			}
			if !has(a.Trust, "proof_checked_by_contract") || has(a.Trust, "rules_not_examined") != c.oddRules {
				t.Errorf("trust is %v", a.Trust)
			}
			if last := a.Blocks[len(a.Blocks)-1]; last.Role != "the proof" {
				t.Errorf("the last block is %q", last.Role)
			}
		})
	}
}

// TestRecordRules compares the two rules about the record of version 5 with a model of the anchor as ZKEV1.md 6.1a has it.
func TestRecordRules(t *testing.T) {
	type rec struct {
		rules, flags uint64
	}
	var all []rec
	for _, rules := range []uint64{0, 131081, 10} {
		for _, flags := range []uint64{12, 13, 44, 45} {
			all = append(all, rec{rules, flags})
		}
	}
	// prove gives the record after a proof, and whether there is an event. ok is false when the call reverts.
	prove := func(r, p rec) (out rec, event, ok bool) {
		out = rec{r.rules, r.flags&p.flags&32 | (r.flags|p.flags)&1 | 12}
		if r.rules != p.rules {
			if r.flags&32 == p.flags&32 {
				return rec{}, false, false
			}
			if p.flags&32 == 0 {
				out.rules = p.rules
			}
		}
		return out, out != r, true
	}
	reach := map[rec]map[rec]bool{}
	for _, r := range all {
		reach[r] = map[rec]bool{r: true}
		for range all {
			for from := range reach[r] {
				for _, p := range all {
					if n, _, ok := prove(from, p); ok {
						reach[r][n] = true
					}
				}
			}
		}
	}
	for _, p := range all {
		for _, ev := range all {
			for _, first := range []bool{true, false} {
				want := first && p == ev
				for _, before := range all {
					if n, event, ok := prove(before, p); !first && ok && event && n == ev {
						want = true
					}
				}
				e := &proofEvent{first: first}
				e.words[11], e.words[12] = wordOf(ev.rules), wordOf(ev.flags)
				if got := recordAfter(wordOf(p.rules), wordOf(p.flags), e); got != want {
					t.Errorf("proof %v, event %v, first %v: got %v", p, ev, first, got)
				}
			}
			if got := recordLater(wordOf(p.rules), p.flags, wordOf(ev.rules), ev.flags); got != reach[p][ev] {
				t.Errorf("record %v, later %v: got %v", p, ev, got)
			}
		}
	}
}

// TestTwinRow: a row before the named one with the same anchor, when the record of the anchor is not shown.
func TestTwinRow(t *testing.T) {
	without := func(keep func(node string) bool, noState bool) *Answer {
		x := newV5(didNotRun)
		x.twin = true
		mark := word{0: 0xab, 7: 1}
		x.record = func(s *[4]word) { copy(s[3][:7], mark[:7]) }
		s := x.build(t)
		all := s.file["additions"].([]any)
		state := all[len(all)-1].(object)
		var nodes []string
		for _, n := range state["nodes"].([]string) {
			if keep(n) {
				nodes = append(nodes, n)
			}
		}
		if state["nodes"] = nodes; noState {
			s.file["additions"] = all[:len(all)-1]
		}
		return s.verify(t, Options{})
	}
	packed := "ab00000000000001"
	if a := without(func(n string) bool { return !strings.Contains(n, packed) }, false); a.Verdict != Unverifiable || a.ReasonName() != "state" {
		t.Errorf("without the record: %s", a.ReasonName())
	}
	if a := without(func(string) bool { return true }, true); a.Verdict != Unverifiable || a.ReasonName() != "state" {
		t.Errorf("without a state: %s", a.ReasonName())
	}
}
