package zkev

import "bytes"

// A payment that was proven in a batch (ZKEV1.md 6.1b): the anchor took a section of the batch with one proof, and then a
// leaf of that section as the record of the payment.

const (
	sectionWords      = 13
	leafWords         = 10
	batchPublicValues = 96
	maxSections       = 8
	maxLeafSteps      = 6
	maxPayments       = 64
	flagMoreNames     = 64 // bit 6: the transaction names more authorities than the account has
)

var idBatch = sha([]byte("ZKLC/P_batch/v1"))

func batchSection(why string) error { return fail("batch_section", why) }

func batchLeaf(why string) error { return fail("batch_leaf", why) }

// inBatch is the event IntentInBatch.
type inBatch struct {
	section    word // the hash of the section
	headerHash word
	headerTime word
}

// inBatch reads the log directly after the event of the ledger header. nil: the payment was not proven in a batch.
func (e *included) inBatch(anchor address, tx word) *inBatch {
	l := e.logAt(e.logIndex + 2)
	if !l.is(anchor, topicIntentInBatch, 2, 2) || len(l.data) != 2*32 || l.topics[1] != tx {
		return nil
	}
	return &inBatch{section: l.topics[2], headerHash: l.word(0), headerTime: l.word(1)}
}

// batchPart is what the file shows of the batch of a payment.
type batchPart struct {
	section []byte
	leaf    []byte // nil: recordLeaf is wrapped
	proven  bool   // proveBatch is direct, and its proofs hold
}

func wordAt(b []byte, i int) word { return word(b[32*i : 32*i+32]) }

func (b *batchPart) word(i int) word { return wordAt(b.section, i) }

// start is the header T from which the proof of the batch leads to all others.
func (b *batchPart) start() header {
	h := header{hash: b.word(3), nextVals: b.word(4)}
	h.height, h.seconds, h.nanos = lastEight(b.word(2)), lastEight(b.word(5)), lastEight(b.word(6))
	return h
}

// acceptedSection gives the section in a BatchSectionAccepted of the anchor, or nil when the log is something else.
func (l *logEntry) acceptedSection(anchor address) []byte {
	const size = 32 * sectionWords
	if !l.is(anchor, topicBatchSectionAccepted, 1, 2+sectionWords) || len(l.data) != 64+size ||
		l.word(0) != wordOf(32) || l.word(1) != wordOf(size) || sha(l.data[64:]) != l.topics[1] {
		return nil
	}
	return l.data[64:]
}

// checkBatch judges the section and the leaf, and puts the words of the statement together.
func (v *verifier) checkBatch() error {
	of := v.stmt.event.batch
	e, err := v.c.batch.open()
	if err != nil {
		return err
	}
	b := &batchPart{section: e.log.acceptedSection(v.row.anchor)}
	if b.section == nil {
		return batchSection("the event of the batch is not a section that this anchor took")
	}
	if e.log.topics[1] != of.section {
		return batchSection("the payment was recorded from another section")
	}
	if err := e.sameChain(v.chain); err != nil {
		return err
	}
	if !e.before(v.proof) {
		return batchSection("the section does not come before the payment")
	}
	v.batch, v.stmt.batch = e, b
	if err := v.sectionWords(b); err != nil {
		return err
	}
	if err := v.checkLeaf(b); err != nil {
		return err
	}
	return v.checkBatchProof(b)
}

func (v *verifier) sectionWords(b *batchPart) error {
	if b.word(0) != v.row.chainIDHash {
		return fail("chain_id_hash", "the section is for another partition")
	}
	if b.word(1) != wordOfAddress(v.row.anchor) {
		return fail("statement_anchor", "the section is for another anchor")
	}
	for _, i := range []int{2, 5, 8, 10} {
		if wide(b.word(i)) {
			return batchSection("word " + dec(uint64(i)) + " of the section is too wide")
		}
	}
	if nanos, ok := low64(b.word(6)); !ok || nanos >= 1e9 {
		return batchSection("word 6 of the section is a whole second or more")
	}
	if n := lastEight(b.word(10)); n < 1 || n > maxPayments {
		return batchSection("a section has 1 to 64 payments")
	}
	if b.word(8) != v.stmt.event.words[16] || b.word(9) != v.stmt.event.words[15] {
		return batchSection("the section has another ledger header than the event")
	}
	return nil
}

// toAnchor gives the input of a transaction that calls the anchor itself, or nil.
func (v *verifier) toAnchor(tx *transaction) []byte {
	if !tx.known || !bytes.Equal(tx.to, v.row.anchor[:]) {
		return nil
	}
	return tx.input
}

// checkLeaf judges the call of recordLeaf when it is direct.
func (v *verifier) checkLeaf(b *batchPart) error {
	call := parseLeafCall(v.toAnchor(v.proof.tx))
	if call == nil {
		return nil // the words stay those of the events
	}
	s := v.stmt
	if !bytes.Equal(call.section, b.section) {
		return batchLeaf("the call names another section than the event")
	}
	if call.root() != b.word(11) {
		return batchLeaf("the path does not lead from the payment to the root of the section")
	}
	leaf := func(i int) word { return wordAt(call.leaf, i) }
	for _, p := range [][2]int{{0, 8}, {1, 7}, {2, 9}, {4, 3}, {7, 10}} {
		if leaf(p[0]) != s.event.words[p[1]] {
			return batchLeaf("the event and the payment in the call differ in its word " + dec(uint64(p[0])))
		}
	}
	if !recordAfter(leaf(8), leaf(9), s.event) {
		return batchLeaf("the flags or rules of the event cannot come from this payment")
	}
	if leaf(5) != s.event.batch.headerHash || leaf(6) != s.event.batch.headerTime {
		return batchLeaf("the event has another header than the payment in the call")
	}
	b.leaf = call.leaf
	s.words[11], s.words[12], s.words[14] = leaf(8), leaf(9), leaf(3)
	s.behind = s.words[11] != s.event.words[11] || s.words[12] != s.event.words[12]
	return nil
}

// checkBatchProof judges the call of proveBatch when it is direct.
func (v *verifier) checkBatchProof(b *batchPart) error {
	call := parseBatchCall(v.toAnchor(v.batch.tx))
	if call == nil {
		return nil
	}
	if wordAt(call.publicValues, 0) != idBatch {
		return fail("statement_id", "word 0 is not the id of a statement about a batch")
	}
	if wordAt(call.publicValues, 1) != wordOf(1) {
		return fail("guest_version", "word 1 of the batch is another version")
	}
	if wordAt(call.publicValues, 2) != sha(call.sections) {
		return batchSection("the proof is for other sections")
	}
	if !bytes.Equal(call.section(), b.section) {
		return batchSection("the call names another section than the event")
	}
	if !v.chainsHold(call.chains, b.word(12)) {
		return fail("statement_chain", "the chains of the call are not 1 to 32 rising ones with this one, or word 12 of the section is not their hash")
	}
	if err := v.prove(&proofPair{publicValues: call.publicValues, programA: v.row.batchA, programB: v.row.batchB,
		proofA: call.proofA, proofB: call.proofB}); err != nil {
		return err
	}
	b.proven = true
	v.ok("groth16", "both proofs of the batch hold")
	return nil
}

// leafCall holds the arguments of recordLeaf.
type leafCall struct {
	section, leaf []byte
	path          []word
	right         uint64 // bit i: the other hash of step i stands on the right
}

// parseLeafCall gives the arguments of a direct recordLeaf, or nil.
func parseLeafCall(input []byte) *leafCall {
	if len(input) < 4 || !bytes.Equal(input[:4], selectorRecordLeaf) {
		return nil
	}
	t := newTuple(input[4:], 4)
	c := &leafCall{section: t.bytes(), leaf: t.bytes()}
	path := t.words(1)
	right, ok := low64(t.word())
	if !t.end() || !ok || len(c.section) != 32*sectionWords || len(c.leaf) != 32*leafWords || len(path) > 32*maxLeafSteps ||
		right>>(len(path)/32) != 0 {
		return nil
	}
	c.right = right
	for ; len(path) > 0; path = path[32:] {
		c.path = append(c.path, word(path[:32]))
	}
	return c
}

func (c *leafCall) root() word {
	at := sha([]byte{0}, c.leaf)
	for i, other := range c.path {
		if c.right>>i&1 == 1 {
			at = sha([]byte{1}, at[:], other[:])
		} else {
			at = sha([]byte{1}, other[:], at[:])
		}
	}
	return at
}

// batchCall holds the arguments of proveBatch.
type batchCall struct {
	publicValues   []byte
	chains         []word
	sections       []byte
	index          uint64
	proofA, proofB []byte
}

// parseBatchCall gives the arguments of a direct proveBatch, or nil.
func parseBatchCall(input []byte) *batchCall {
	if len(input) < 4 || !bytes.Equal(input[:4], selectorProveBatch) {
		return nil
	}
	const size = 32 * sectionWords
	t := newTuple(input[4:], 6)
	c := &batchCall{publicValues: t.bytes()}
	for b := t.words(1); len(b) > 0; b = b[32:] {
		c.chains = append(c.chains, word(b[:32]))
	}
	c.sections = t.bytes()
	index, ok := low64(t.word())
	c.proofA, c.proofB = t.bytes(), t.bytes()
	if !t.end() || !ok || len(c.publicValues) != batchPublicValues || len(c.sections)%size != 0 ||
		len(c.sections) > maxSections*size || index >= uint64(len(c.sections)/size) || len(c.proofA) != lengthProofA ||
		len(c.proofB) != lengthProofB {
		return nil
	}
	c.index = index
	return c
}

func (c *batchCall) section() []byte {
	const size = 32 * sectionWords
	return c.sections[c.index*size : (c.index+1)*size]
}
