package zkev

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"strings"
	"sync"
	"testing"
)

// Payments that were proven in a batch (ZKEV1.md 6.1b): the files that all verifiers share, and files made here.

// v5Files is testdata/v5.zip: the files of version 5 that the verifier in TypeScript and the outcome worker made.
var v5Files = sync.OnceValues(func() (fs.FS, error) { return unpack("testdata/v5.zip") })

type v5File struct {
	Name, Want   string
	List         int
	Trusted      []string
	Trust        []string
	Good         *bool
	ZeroSlot     bool
	EvidenceHash string
	File         any
}

type v5Set struct {
	Files []v5File
	Lists []any
	Texts []string
}

func readV5(t testing.TB, name string, into any) {
	t.Helper()
	folder, err := v5Files()
	if err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile(folder, name)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(into); err != nil {
		t.Fatal(err)
	}
}

// full puts the long texts back: "@7" stands for the seventh.
func (s *v5Set) full(t testing.TB, v any) any {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "@") {
			n, err := json.Number(x[1:]).Int64()
			if err != nil {
				t.Fatal(err)
			}
			return s.Texts[n]
		}
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = s.full(t, x[i])
		}
		return out
	case object:
		out := object{}
		for k, y := range x {
			out[k] = s.full(t, y)
		}
		return out
	}
	return v
}

func (s *v5Set) list(t testing.TB, n int) *ReleaseList {
	t.Helper()
	l, err := ParseReleaseList(canonicalBytes(t, s.full(t, s.Lists[n])))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func filled(b byte) word { return word(bytes.Repeat([]byte{b}, 32)) }

// standInProofs holds the proofs of a payment and of a batch for true when they are for the invented programs and as long as real
// ones, and good. A step has a real proof, which is checked.
func standInProofs(good bool) func(*proofPair) error {
	return func(p *proofPair) error {
		a, b := byte(0xa5), byte(0xb5)
		switch {
		case len(p.publicValues) == batchPublicValues && wordAt(p.publicValues, 0) == sha([]byte("ZKLC/P_batch/v1")):
			a, b = 0xba, 0xbb
		case len(p.publicValues) != 17*32 || wordAt(p.publicValues, 0) != sha([]byte("ZKLC/P_intent/v5")):
			return fail("not_expected", "a proof of something else")
		}
		if !good || p.programA != filled(a) || p.programB != filled(b) || len(p.proofA) != 356 || len(p.proofB) != 260 {
			return fail("proof_invalid", "the stand-in does not take it")
		}
		return nil
	}
}

func said(a *Answer) string { return strings.TrimSuffix(a.Verdict+" "+a.ReasonName(), " ") }

func (a *Answer) checked(id string) (n int) {
	for _, c := range a.Checks {
		if c.ID == id {
			n++
		}
	}
	return n
}

// TestSharedFiles5: each file has the verdict, the reason, the trust lines and the hash that the others recorded.
func TestSharedFiles5(t *testing.T) {
	for name, count := range map[string]int{"files.json": 206, "worker.json": 17} {
		set := &v5Set{}
		readV5(t, name, set)
		if len(set.Files) != count {
			t.Fatalf("%s has %d files, want %d", name, len(set.Files), count)
		}
		lists := make([]*ReleaseList, len(set.Lists))
		for i := range lists {
			lists[i] = set.list(t, i)
		}
		for _, f := range set.Files {
			t.Run(name+"/"+f.Name, func(t *testing.T) {
				t.Parallel()
				file := set.full(t, f.File).(object)
				data := canonicalBytes(t, file)
				core := file
				if c, there := file["core"].(object); there {
					core = c
				}
				chain := at(core, "leg", "chainId").(string)
				judge := func(good bool, zero bool) *Answer {
					o := Options{ReleaseList: lists[f.List], prove: standInProofs(good)}
					for _, h := range f.Trusted {
						o.TrustedBlocks = append(o.TrustedBlocks, TrustedBlock{chain, h})
					}
					if zero {
						kernel := unhexAddress(headerText(at(core, "leg", "kernel")))
						o.zeroSlot = func(a address, k word) bool { return a == kernel && k == wordOf(5) }
					}
					a, err := Verify(data, o)
					if err != nil {
						t.Fatal(err)
					}
					return a
				}
				if f.ZeroSlot { // the simulated chain keeps a slot with the value 0
					if a := judge(true, false); said(a) != "refused state_form" {
						t.Errorf("a slot that holds 0: %s", said(a))
					}
				}
				a := judge(f.Good == nil || *f.Good, f.ZeroSlot)
				if said(a) != f.Want {
					t.Fatalf("got %s (%s), want %s", said(a), a.Detail, f.Want)
				}
				if a.EvidenceHash == nil && f.Want != "refused format" || a.EvidenceHash != nil && *a.EvidenceHash != f.EvidenceHash {
					t.Errorf("evidenceHash is %v, want %s", a.EvidenceHash, f.EvidenceHash)
				}
				if a.Verdict != Verified {
					return
				}
				if strings.Join(a.Trust, " ") != strings.Join(f.Trust, " ") {
					t.Errorf("trust is %v, want %v", a.Trust, f.Trust)
				}
				// Every trusted block is needed, and no other one is.
				named := map[string]bool{}
				for _, h := range f.Trusted {
					named[h] = true
				}
				if len(a.Blocks) != len(named) {
					t.Errorf("the answer rests on %d blocks, want %d", len(a.Blocks), len(named))
				}
				want := Verified
				if a.checked("groth16") > 0 {
					want = "refused proof_invalid"
				}
				if b := judge(false, f.ZeroSlot); said(b) != want {
					t.Errorf("with proofs that do not hold: %s, want %s", said(b), want)
				}
			})
		}
	}
}

// TestSharedHashes5: the archive holds the files of the commit 7ff4580 of the verifier in TypeScript.
func TestSharedHashes5(t *testing.T) {
	folder, err := v5Files()
	if err != nil {
		t.Fatal(err)
	}
	var listed map[string]string
	readV5(t, "SHA256.json", &listed)
	for name, want := range map[string]string{
		"devnet-statements.json": "0xfdcde93dc93209d1a5ce8bdbe2ce467c4400a4bb2fbe6f196095d67104be96f2",
		"files.json":             "0x965a76c1b5d69beddc94bc3ce4546e5afe8127e74988edf32d67ee8ef6f33427",
		"worker.json":            "0x60740f690be2536f3047b1ab4e8ed21222a55388befd318e9ca565f0809b4ac1",
	} {
		b, err := fs.ReadFile(folder, name)
		if err != nil {
			t.Fatal(err)
		}
		if h := sha(b); hexOf(h[:]) != want || listed[name] != want {
			t.Errorf("%s has the hash %x, listed %s", name, h, listed[name])
		}
	}
}

// TestDevnetStatements5: the words of real witnesses of a devnet with KourouPatch2 say of their transactions what this verifier
// computes. Word 5 has the bare chain id there, which no anchor of version 5 takes.
func TestDevnetStatements5(t *testing.T) {
	var set struct {
		Statements map[string]struct{ Words, Transaction string }
	}
	readV5(t, "devnet-statements.json", &set)
	if len(set.Statements) != 4 {
		t.Fatalf("%d statements", len(set.Statements))
	}
	for name, s := range set.Statements {
		pv := unhex(s.Words[2:])
		if len(pv) != 17*32 {
			t.Fatalf("%s: %d bytes", name, len(pv))
		}
		in, err := parseIntent(unhex(s.Transaction[2:]))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		v := &verifier{c: &core{outcome: outcomeExecuted, kind: 1, principalURL: in.principal, txHash: in.hash}, in: in,
			row: &deployment{version: 5, minHeight: 1, rules: []rulePair{{9, 2}}}, stmt: &statement{}, account: urlHash(in.principal), chain: wordOf(31337)}
		for i := 0; i < 17; i++ {
			v.stmt.words[i] = wordAt(pv, i)
		}
		w := &v.stmt.words
		v.row.chainIDHash, v.row.anchor = w[2], lowAddress(w[6])
		if err := v.fixedWords(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		want := ""
		if strings.HasPrefix(name, "two-in-one-block") { // these two are not under the authority of the account alone
			want = "flags_required"
		}
		if err := v.freeWords(); (err == nil) != (want == "") || (err != nil && nameOf(err) != want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
		v.stmt.call = &proofCall{chains: []word{wordOf(31337)}}
		if w[13] != (word{}) || w[14] != v.account || w[5] != wordOf(31337) || nameOf(v.targetWords()) != "statement_chain" {
			t.Errorf("%s: words 5, 13 and 14", name)
		}
	}
}

// abiCall encodes a call: a word is static, bytes and a list of words are dynamic.
func abiCall(selector []byte, arguments ...any) []byte {
	head, tail := append([]byte{}, selector...), []byte{}
	for _, a := range arguments {
		if w, static := a.(word); static {
			head = append(head, w[:]...)
			continue
		}
		head = append(head, wordBytes(uint64(32*len(arguments)+len(tail)))...)
		switch x := a.(type) {
		case []byte:
			tail = append(tail, abiPad(x)...)
		case []word:
			tail = append(tail, wordBytes(uint64(len(x)))...)
			for _, w := range x {
				tail = append(tail, w[:]...)
			}
		}
	}
	return append(head, tail...)
}

func callOf(chain word, to address, input []byte) []byte {
	one := []byte{1}
	return append([]byte{2}, enc(rlpList{trimmed(chain), one, one, one, one, to[:], []byte{}, input, rlpList{}, one, one, one})...)
}

func joined(words []word) (out []byte) {
	for _, w := range words {
		out = append(out, w[:]...)
	}
	return out
}

// inclusionAt is synthInclusion for a block with several transactions.
func inclusionAt(header string, txs [][]byte, logs [][]synthLog, index, logIndex int) object {
	a, b := &trieBuilder{}, &trieBuilder{}
	var x, y []entry
	for i := range txs {
		one := synthInclusion(header, txs[i], logs[i], 0)
		key := nibbles(rlpIndex(uint64(i)))
		set := &nodeSet{hexes: bareHex(one["nodes"].([]string))}
		if err := set.open(); err != nil {
			panic(err)
		}
		block, err := parseHeader(headerText(one["header"]))
		if err != nil {
			panic(err)
		}
		receipt, _ := set.walk(block.receiptRoot, rlpIndex(0))
		x, y = append(x, entry{key, txs[i]}), append(y, entry{key, receipt})
	}
	made := withRoots(header, word{}, a.root(x), b.root(y))
	return object{"index": index, "logIndex": logIndex, "header": made, "nodes": proofNodes(append(a.nodes, b.nodes...), made, uint64(index))}
}

// proofNodes keeps the nodes that the walks to one transaction and its receipt use.
func proofNodes(all [][]byte, header string, index uint64) []string {
	set := &nodeSet{hexes: bareHex(sortedNodes(all))}
	if err := set.open(); err != nil {
		panic(err)
	}
	b, err := parseHeader(headerText(header))
	if err != nil {
		panic(err)
	}
	set.walk(b.txRoot, rlpIndex(index))
	set.walk(b.receiptRoot, rlpIndex(index))
	var used [][]byte
	for _, n := range set.fresh {
		used = append(used, n.bytes)
	}
	return sortedNodes(used)
}

// madeBatch is what a test changes of a payment that was proven in a batch. It starts as the file of the same kind that the
// verifiers share, taken apart, and make puts it together again: the root, the hashes, the calls, the logs, the blocks, the state.
type madeBatch struct {
	s        *synthFile
	section  [sectionWords]word
	leaf     [leafWords]word
	path     []word
	right    word
	rootKept bool // word 11 stays, whatever the leaf and the path give
	chains   []word
	listKept bool // word 12 stays, whatever the chains give
	before   int  // sections before this one in the call
	after    int
	index    word
	first    uint64
	event    *[2]uint64 // rules and flags of IntentProven where they are others than the leaf's
	legTime  *uint64

	calledLeaf    func(l *[leafWords]word)      // the leaf in the call alone, before the root is computed
	calledSection func(b []byte) []byte         // the section in the call of recordLeaf alone
	leafBytes     func(b []byte) []byte         // the same as bytes, after the root is computed
	rest          []byte                        // bytes after the sections of the call
	public        func(w []word) []word         // the public values
	proofs        func(a, b *[]byte)            // the two proofs
	leafInput     func(b []byte) []byte         // the input of recordLeaf
	batchInput    func(b []byte) []byte         // the input of proveBatch
	leafTo        *address                      // whom the transaction calls
	batchTo       *address                      // the same for the other call
	batchChain    *word                         // for which chain its transaction is signed
	logs          func(l []synthLog) []synthLog // of the payment
	batchLogs     func(l []synthLog) []synthLog
	place         string // "": the section in a block before; "one-transaction", "one-transaction-after", "one-block", "one-block-after", "swapped"
	record        func(slots *[5]word)
	client        func(slots *[3]word)
	hidden        func(value string) bool // which nodes of the state are taken away
	core          func(authorization object)

	good bool
}

const (
	sharedRan    = "batch: a payment"
	sharedNotRun = "batch: a payment that did not run"
)

func openBatch(t testing.TB, name string) *madeBatch {
	t.Helper()
	set := &v5Set{}
	readV5(t, "files.json", set)
	for _, f := range set.Files {
		if f.Name != name {
			continue
		}
		file := set.full(t, f.File).(object)
		if file["core"] == nil {
			file = object{"additions": []any{}, "core": file, "format": formatFile, "segments": []any{}}
		}
		m := &madeBatch{s: &synthFile{file: file, list: set.list(t, f.List)}, first: 1, good: true}
		a := m.authorization()
		event, tx := oldTransaction(t, a["event"])
		leaf := parseLeafCall(tx.input)
		_, tx = oldTransaction(t, a["batch"])
		batch := parseBatchCall(tx.input)
		if leaf == nil || batch == nil || event == nil {
			t.Fatal("the shared file has other calls")
		}
		for i := range m.section {
			m.section[i] = wordAt(leaf.section, i)
		}
		for i := range m.leaf {
			m.leaf[i] = wordAt(leaf.leaf, i)
		}
		m.path, m.right, m.chains = leaf.path, wordOf(leaf.right), batch.chains
		return m
	}
	t.Fatalf("no shared file %q", name)
	return nil
}

func oldTransaction(t testing.TB, event any) (*included, *transaction) {
	t.Helper()
	r := newReader(string(canonicalBytes(t, event)))
	in := r.inclusion()
	if !r.done() {
		t.Fatal("the event has another shape")
	}
	e, err := in.open()
	if err != nil {
		t.Fatal(err)
	}
	return e, e.tx
}

func (m *madeBatch) authorization() object { return m.s.core()["authorization"].(object) }

func (m *madeBatch) anchor() address {
	return unhexAddress(headerText(m.authorization()["anchor"]))
}

func hashOfChains(chains []word) word {
	return sha(wordBytes(32), wordBytes(uint64(len(chains))), joined(chains))
}

// otherAddress is a contract that is not the anchor.
var otherAddress = address{0x77}

func (m *madeBatch) make(t testing.TB) *synthFile {
	t.Helper()
	a, anchor := m.authorization(), m.anchor()
	if !m.listKept {
		m.section[12] = hashOfChains(m.chains)
	}
	called := m.leaf
	if m.calledLeaf != nil {
		m.calledLeaf(&called)
	}
	if !m.rootKept {
		m.section[11] = (&leafCall{leaf: joined(called[:]), path: m.path, right: lastEight(m.right)}).root()
	}
	section := joined(m.section[:])
	hash := sha(section)

	inLeaf := section
	if m.calledSection != nil {
		inLeaf = m.calledSection(append([]byte{}, section...))
	}
	ownLeaf := joined(called[:])
	if m.leafBytes != nil {
		ownLeaf = m.leafBytes(ownLeaf)
	}
	leafInput := abiCall(selectorRecordLeaf, inLeaf, ownLeaf, m.path, m.right)
	var sections []byte
	for i := 0; i < m.before+m.after; i++ {
		if i == m.before {
			sections = append(sections, section...)
		}
		sections = append(sections, bytes.Repeat([]byte{byte(i + 1)}, len(section))...)
	}
	if m.after == 0 {
		sections = append(sections, section...)
	}
	sections = append(sections, m.rest...)
	public := []word{sha([]byte("ZKLC/P_batch/v1")), wordOf(1), sha(sections)}
	if m.public != nil {
		public = m.public(public)
	}
	proofA, proofB := bytes.Repeat([]byte{0xa2}, 356), bytes.Repeat([]byte{0xb2}, 260)
	if m.proofs != nil {
		m.proofs(&proofA, &proofB)
	}
	if isZero(m.index) {
		m.index = wordOf(uint64(m.before))
	}
	batchInput := abiCall(selectorProveBatch, joined(public), m.chains, sections, m.index, proofA, proofB)
	if m.leafInput != nil {
		leafInput = m.leafInput(leafInput)
	}
	if m.batchInput != nil {
		batchInput = m.batchInput(batchInput)
	}
	to := func(x *address) address {
		if x != nil {
			return *x
		}
		return anchor
	}
	chain := m.s.chain(t)
	signed := chain
	if m.batchChain != nil {
		signed = *m.batchChain
	}
	leafTx, batchTx := callOf(chain, to(m.leafTo), leafInput), callOf(signed, to(m.batchTo), batchInput)

	l := &m.leaf
	rules, flags := l[8], l[9]
	if m.event != nil {
		rules, flags = wordOf(m.event[0]), wordOf(m.event[1])
	}
	logs := []synthLog{
		{anchor, []word{topicIntentProven, l[0], l[1]}, joined([]word{l[2], l[4], l[7], flags, rules})},
		{anchor, []word{topicIntentLedgerHeader, l[0]}, joined([]word{m.section[8], m.section[9], wordOf(m.first)})},
		{anchor, []word{topicIntentInBatch, l[0], hash}, joined([]word{l[5], l[6]})},
	}
	batchLogs := []synthLog{{anchor, []word{topicBatchSectionAccepted, hash}, append(joined([]word{wordOf(32), wordOf(416)}), section...)}}
	if m.logs != nil {
		logs = m.logs(logs)
	}
	if m.batchLogs != nil {
		batchLogs = m.batchLogs(batchLogs)
	}
	here, there := headerText(at(a, "event", "header")), headerText(at(a, "batch", "header"))
	switch m.place {
	case "one-transaction", "one-transaction-after":
		all, own, of := append(batchLogs[:len(batchLogs):len(batchLogs)], logs...), len(batchLogs), 0
		if m.place != "one-transaction" {
			all, own, of = append(logs[:len(logs):len(logs)], batchLogs...), 0, len(logs)
		}
		tx := callOf(chain, otherAddress, leafInput)
		a["event"], a["batch"] = synthInclusion(here, tx, all, own), synthInclusion(here, tx, all, of)
	case "one-block":
		txs, both := [][]byte{batchTx, leafTx}, [][]synthLog{batchLogs, logs}
		a["batch"], a["event"] = inclusionAt(here, txs, both, 0, 0), inclusionAt(here, txs, both, 1, 0)
	case "one-block-after":
		txs, both := [][]byte{leafTx, batchTx}, [][]synthLog{logs, batchLogs}
		a["event"], a["batch"] = inclusionAt(here, txs, both, 0, 0), inclusionAt(here, txs, both, 1, 0)
	case "swapped":
		a["event"], a["batch"] = synthInclusion(there, leafTx, logs, 0), synthInclusion(here, batchTx, batchLogs, 0)
	default:
		a["event"], a["batch"] = synthInclusion(here, leafTx, logs, 0), synthInclusion(there, batchTx, batchLogs, 0)
	}
	when := lastEight(l[6])
	if m.legTime != nil {
		when = *m.legTime
	}
	m.s.core()["leg"].(object)["time"] = dec(when)
	if state, ok := lastOf(m.s.file["additions"]).(object); ok && state["kind"] == "state" {
		m.state(t, state, rules, flags)
	}
	if m.core != nil {
		m.core(a)
	}
	return m.s
}

func (s *synthFile) chain(t testing.TB) word {
	t.Helper()
	n, err := json.Number(at(s.core(), "leg", "chainId").(string)).Int64()
	if err != nil {
		t.Fatal(err)
	}
	return wordOf(uint64(n))
}

// state makes the state of the deciding block anew, with the record of the payment and the header T that the batch starts from.
func (m *madeBatch) state(t testing.TB, state object, rules, flags word) {
	t.Helper()
	r := newReader(string(canonicalBytes(t, state["nodes"])))
	nodes := r.nodes()
	if !r.done() || !nodes.load() {
		t.Fatal("the state has another shape")
	}
	header, err := parseHeader(headerText(state["block"]))
	if err != nil {
		t.Fatal(err)
	}
	p := newStateProof(header.stateRoot, nodes)
	c := m.s.core()
	take := func(a address, keys ...word) synthAccount {
		acc, err := p.account(a)
		if err != nil || acc == nil {
			t.Fatal("the state does not show an account")
		}
		out := synthAccount{code: acc.code, slots: map[word]word{}}
		for _, k := range keys {
			s, err := p.slot(a, k)
			if err != nil || !s.known {
				t.Fatal("the state does not show a slot")
			}
			out.slots[k] = s.value
		}
		return out
	}
	var own []word
	for i := uint64(1); i < 10; i++ {
		own = append(own, wordOf(i))
	}
	kernel, client := unhexAddress(headerText(at(c, "leg", "kernel"))), unhexAddress(headerText(m.authorization()["lightClient"]))
	height := lastEight(m.section[2])
	l := &m.leaf
	packed := word{7: 1}
	copy(packed[8:12], rules[28:])
	copy(packed[12:16], flags[28:])
	copy(packed[16:24], l[7][24:])
	copy(packed[24:32], l[4][24:])
	record := [5]word{l[1], l[2], l[3], packed, l[6]}
	if m.record != nil {
		m.record(&record)
	}
	anchor := take(m.anchor())
	for i, w := range record {
		anchor.slots[recordSlot(l[0], uint64(i))] = w
	}
	light := take(client)
	when := word{}
	copy(when[20:24], m.section[6][28:])
	copy(when[24:], m.section[5][24:])
	held := [3]word{m.section[3], m.section[4], when}
	if m.client != nil {
		m.client(&held)
	}
	for i, w := range held {
		light.slots[clientSlot(height, uint64(i))] = w
	}
	root, all := synthState(map[address]synthAccount{kernel: take(kernel, own...), m.anchor(): anchor, client: light})
	made := []string{}
	for _, n := range all {
		if m.hidden == nil || !m.hidden(n) {
			made = append(made, n)
		}
	}
	if state["block"] != at(c, "outcome", "block") {
		t.Fatal("the state is of another block than the deciding one")
	}
	block := withRoots(headerText(state["block"]), root, word{}, word{})
	state["block"], state["nodes"] = block, made
	c["outcome"].(object)["block"] = block
}
