package zkev

import (
	"bytes"
	"encoding/binary"
)

// Blocks, transactions, receipts and logs of the target chain (ZKEV1.md A.1, A.5).

type block struct {
	hash, parent, stateRoot, txRoot, receiptRoot word
	number, time                                 uint64
	epoch                                        uint64 // the first 4 bytes of the nonce: Adiri's epoch
}

func parseHeader(hexed string) (*block, error) {
	raw := unhex(hexed)
	bad := fail("header_rlp", "these bytes are not a block header")
	it, err := rlpWhole(raw)
	if err != nil {
		return nil, bad
	}
	f, ok := rlpFields(it, 15, 32)
	if !ok {
		return nil, bad
	}
	for _, x := range f {
		if x.list {
			return nil, bad
		}
	}
	b := &block{hash: keccak(raw)}
	for _, w := range []struct {
		to *word
		at int
	}{{&b.parent, 0}, {&b.stateRoot, 3}, {&b.txRoot, 4}, {&b.receiptRoot, 5}} {
		if len(f[w.at].body) != 32 {
			return nil, bad
		}
		copy(w.to[:], f[w.at].body)
	}
	number, okNumber := rlpUint64(f[8])
	time, okTime := rlpUint64(f[11])
	if !okNumber || !okTime || len(f[14].body) != 8 {
		return nil, bad
	}
	b.number, b.time = number, time
	b.epoch = uint64(binary.BigEndian.Uint32(f[14].body))
	return b, nil
}

type transaction struct {
	hash  word
	known bool // the type is one whose fields are known
	chain *word
	to    []byte
	input []byte
}

type logEntry struct {
	address address
	topics  []word
	data    []byte
}

func (l *logEntry) word(i int) word {
	var w word
	copy(w[:], l.data[32*i:])
	return w
}

// leafIs compares the first word of the data.
func (l *logEntry) leafIs(leaf word) bool { return len(l.data) >= 32 && l.word(0) == leaf }

// included is an event of the file whose transaction and receipt are proven to be in the block of its header.
type included struct {
	block    *block
	index    uint64
	logIndex uint64
	tx       *transaction
	log      *logEntry
	logs     []byte // all logs of the receipt, one after the other
}

func badReceipt(why string) error { return fail("receipt", why) }

// legacy is the kind of a transaction or receipt without a type byte.
const legacy = -1

func parseTransaction(raw []byte) (*transaction, int, error) {
	bad := badReceipt("the transaction is in no known form")
	if len(raw) == 0 {
		return nil, 0, bad
	}
	tx := &transaction{hash: keccak(raw)}
	kind, body, count := legacy, raw, 9
	chainAt, toAt, inputAt := -1, 3, 5
	if raw[0] < 0xc0 {
		kind, body = int(raw[0]), raw[1:]
		switch kind {
		case 1:
			count, chainAt, toAt, inputAt = 11, 0, 4, 6
		case 2:
			count, chainAt, toAt, inputAt = 12, 0, 5, 7
		case 4:
			count, chainAt, toAt, inputAt = 13, 0, 5, 7
		default:
			return tx, kind, nil
		}
	}
	it, err := rlpWhole(body)
	f, ok := rlpFields(it, count, count)
	if err != nil || !ok {
		return nil, 0, bad
	}
	if f[toAt].list || f[inputAt].list {
		return nil, 0, bad
	}
	tx.known, tx.to, tx.input = true, f[toAt].body, f[inputAt].body
	if chainAt >= 0 {
		chain, ok := rlpNumber(f[chainAt], 32)
		if !ok {
			return nil, 0, bad
		}
		tx.chain = &chain
		return tx, kind, nil
	}
	v, ok := rlpNumber(f[6], 32)
	if !ok {
		return nil, 0, bad
	}
	if n, small := low64(v); !small || n >= 35 {
		chain := halve(minus(v, 35))
		tx.chain = &chain
	}
	return tx, kind, nil
}

func minus(w word, n uint64) word {
	borrow := n
	for i := 31; i >= 0 && borrow > 0; i-- {
		d := int64(w[i]) - int64(borrow&0xff)
		borrow >>= 8
		if d < 0 {
			d += 256
			borrow++
		}
		w[i] = byte(d)
	}
	return w
}

func halve(w word) word {
	var carry byte
	for i := range w {
		w[i], carry = w[i]>>1|carry<<7, w[i]&1
	}
	return w
}

func parseLog(it rlpItem) (*logEntry, bool) {
	f, ok := rlpFields(it, 3, 3)
	if !ok || f[0].list || len(f[0].body) != 20 || !f[1].list || f[2].list {
		return nil, false
	}
	l := &logEntry{data: f[2].body}
	copy(l.address[:], f[0].body)
	for b := f[1].body; len(b) > 0; {
		t, rest, err := rlpNext(b)
		if err != nil || t.list || len(t.body) != 32 {
			return nil, false
		}
		if len(l.topics) < 8 { // more than any event has: enough to tell that it is another
			var w word
			copy(w[:], t.body)
			l.topics = append(l.topics, w)
		}
		b = rest
	}
	return l, true
}

// open proves the transaction and the receipt of an inclusion, and takes the log at its place.
func (in *inclusion) open() (*included, error) {
	b, err := parseHeader(in.header)
	if err != nil {
		return nil, err
	}
	return in.openIn(b)
}

func (in *inclusion) openIn(b *block) (*included, error) {
	if err := in.nodes.open(); err != nil {
		return nil, err
	}
	key := rlpIndex(in.index)
	rawTx, res := in.nodes.walk(b.txRoot, key)
	if res != walkFound {
		return nil, badReceipt("the transaction is not proven to be in the block")
	}
	rawReceipt, res := in.nodes.walk(b.receiptRoot, key)
	if res != walkFound {
		return nil, badReceipt("the receipt is not proven to be in the block")
	}
	tx, kind, err := parseTransaction(rawTx)
	if err != nil {
		return nil, err
	}
	out := &included{block: b, index: in.index, logIndex: in.logIndex, tx: tx}
	if len(rawReceipt) == 0 {
		return nil, badReceipt("the receipt is empty")
	}
	receiptKind := legacy
	if rawReceipt[0] < 0xc0 {
		receiptKind, rawReceipt = int(rawReceipt[0]), rawReceipt[1:]
	}
	if receiptKind != kind {
		return nil, badReceipt("the receipt has another type than the transaction")
	}
	it, err := rlpWhole(rawReceipt)
	if err != nil || !it.list {
		return nil, badReceipt("the receipt is not a list")
	}
	status, logs, ok := receiptParts(it)
	if !ok {
		return nil, badReceipt("the receipt has less than four fields, or no list of logs")
	}
	if status.list || !bytes.Equal(status.body, []byte{1}) {
		return nil, badReceipt("the transaction failed")
	}
	out.logs = logs.body
	n := uint64(0)
	for rest := logs.body; len(rest) > 0; n++ {
		item, after, err := rlpNext(rest)
		if err != nil {
			return nil, badReceipt("a log is not RLP")
		}
		l, ok := parseLog(item)
		if !ok {
			return nil, badReceipt("a log has another form")
		}
		if n == in.logIndex {
			out.log = l
		}
		rest = after
	}
	if in.nodes.unused() {
		return nil, fail("node_unused", "a node of a transaction or receipt proof is not needed")
	}
	if out.log == nil {
		return nil, badReceipt("the receipt has no log at this place")
	}
	return out, nil
}

// receiptParts gives fields 0 and 3 of a receipt, which may have any number of fields from four.
func receiptParts(it rlpItem) (status, logs rlpItem, ok bool) {
	b := it.body
	for i := 0; i < 4; i++ {
		f, rest, err := rlpNext(b)
		if err != nil {
			return status, logs, false
		}
		if i == 0 {
			status = f
		}
		logs, b = f, rest
	}
	return status, logs, logs.list
}

// eachLog goes over the logs of the receipt. Their form is checked already.
func (e *included) eachLog(see func(i uint64, l *logEntry)) {
	n := uint64(0)
	for rest := e.logs; len(rest) > 0; n++ {
		item, after, err := rlpNext(rest)
		if err != nil {
			return
		}
		if l, ok := parseLog(item); ok {
			see(n, l)
		}
		rest = after
	}
}

// logAt gives the log at a place, or nil.
func (e *included) logAt(at uint64) *logEntry {
	var out *logEntry
	e.eachLog(func(i uint64, l *logEntry) {
		if i == at {
			out = l
		}
	})
	return out
}

// sameChain is the rule for the transaction of every event (ZKEV1.md 7.3).
func (e *included) sameChain(chain word) error {
	if e.tx.chain != nil && *e.tx.chain != chain {
		return fail("transaction_chain", "transaction "+hexOf(e.tx.hash[:])+" was signed for another chain")
	}
	return nil
}

func topic(signature string) word { return keccak([]byte(signature)) }

var (
	topicExecuted            = topic("Executed(bytes32,bytes32,address)")
	topicControlApplied      = topic("ControlApplied(bytes32,bytes32,address,bytes32)")
	topicKernelCreated       = topic("KernelCreated(string,string,bytes32,bytes32)")
	topicVerifierAdded       = topic("VerifierAdded(address,bytes32)")
	topicVerifierRemoved     = topic("VerifierRemoved(address)")
	topicIntentProven        = topic("IntentProven(bytes32,bytes32,bytes32,uint64,uint64,uint32,uint32)")
	topicIntentLedgerHeaders = topic("IntentLedgerHeaders(bytes32,uint64,bytes32,uint64,bytes32)")
	topicIntentLedgerHeader  = topic("IntentLedgerHeader(bytes32,uint64,bytes32,bool)")

	topicBatchSectionAccepted = topic("BatchSectionAccepted(bytes32,bytes)")
	topicIntentInBatch        = topic("IntentInBatch(bytes32,bytes32,bytes32,uint64)")
)

// is says whether the log is this event of this account, with so many topics after the first and at least so many words.
func (l *logEntry) is(from address, event word, topics, words int) bool {
	return l != nil && l.address == from && len(l.topics) == topics+1 && l.topics[0] == event && len(l.data) >= 32*words
}

func addressIn(w word) (a address, ok bool) {
	copy(a[:], w[12:])
	return a, wordOfAddress(a) == w
}
