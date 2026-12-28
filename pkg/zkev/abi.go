package zkev

import "bytes"

// Calls (ZKEV1.md 6.2, 7.3, A.5). A call is direct only when its input is the canonical ABI encoding of its own arguments.
// So the reader below takes that one layout and nothing else: each offset must be where the tail before it ended.

func selector(signature string) []byte {
	w := topic(signature)
	return w[:4]
}

var (
	selectorProve4 = selector("proveIntent(bytes,bytes,bytes)")
	selectorProve5 = selector("proveIntent(bytes,uint256[],bytes,bytes)")
	// The two calls of a batch (batch.go).
	selectorProveBatch = selector("proveBatch(bytes,uint256[],bytes,uint256,bytes,bytes)")
	selectorRecordLeaf = selector("recordLeaf(bytes,bytes,bytes32[],uint256)")

	selectorExecute = selector("execute((uint32,bytes32,bytes32,uint64,uint64,bytes32),(address,uint256,bytes,uint256,bool)[],address,bytes)")
	selectorControl = selector("control((uint32,bytes32,bytes32,uint64,uint64,bytes32),(uint8,address,bytes32)[],bytes32,address,bytes)")
)

// tuple reads a sequence of arguments: heads first, then the tails in order without a gap.
type tuple struct {
	b    []byte // from the start of the tuple
	head int    // where the next head is
	tail int    // where the next tail must begin
	bad  bool
}

func newTuple(b []byte, heads int) *tuple { return &tuple{b: b, tail: 32 * heads} }

func (t *tuple) at(i int) (w word) {
	if t.bad || i < 0 || i+32 > len(t.b) {
		t.bad = true
		return w
	}
	copy(w[:], t.b[i:])
	return w
}

func (t *tuple) word() word {
	w := t.at(t.head)
	t.head += 32
	return w
}

// number reads a number of so many bits.
func (t *tuple) number(bits int) word {
	w := t.word()
	for _, b := range w[:32-bits/8] {
		if b != 0 {
			t.bad = true
		}
	}
	return w
}

func (t *tuple) address() address {
	a, _ := addressIn(t.number(160))
	return a
}

func (t *tuple) boolean() bool {
	w := t.number(8)
	if w[31] > 1 {
		t.bad = true
	}
	return w[31] == 1
}

// dynamic reads the offset of a dynamic argument, which must be where the tails stand, and gives the length word there.
func (t *tuple) dynamic() int {
	offset, ok := low64(t.word())
	if !ok || t.bad || offset != uint64(t.tail) {
		t.bad = true
		return 0
	}
	n, ok := low64(t.at(t.tail))
	if !ok || n > uint64(len(t.b)) {
		t.bad = true
		return 0
	}
	t.tail += 32
	return int(n)
}

func (t *tuple) bytes() []byte {
	n := t.dynamic()
	padded := (n + 31) / 32 * 32
	if t.bad || t.tail+padded > len(t.b) {
		t.bad = true
		return nil
	}
	out := t.b[t.tail : t.tail+n]
	for _, b := range t.b[t.tail+n : t.tail+padded] {
		if b != 0 {
			t.bad = true
		}
	}
	t.tail += padded
	return out
}

// words reads an array of static elements of so many words each.
func (t *tuple) words(each int) []byte {
	n := t.dynamic()
	if t.bad || n > (len(t.b)-t.tail)/(32*each) {
		t.bad = true
		return nil
	}
	out := t.b[t.tail : t.tail+32*each*n]
	t.tail += len(out)
	return out
}

func (t *tuple) end() bool { return !t.bad && t.tail == len(t.b) }

type proofCall struct {
	publicValues   []byte
	chains         []word
	proofA, proofB []byte
}

// parseProofCall gives the arguments of proveIntent, or nil when the input is not their canonical encoding.
func parseProofCall(input []byte, version uint64) *proofCall {
	want, heads := selectorProve4, 3
	if version == 5 {
		want, heads = selectorProve5, 4
	}
	if len(input) < 4 || !bytes.Equal(input[:4], want) {
		return nil
	}
	t := newTuple(input[4:], heads)
	c := &proofCall{publicValues: t.bytes()}
	if version == 5 {
		for b := t.words(1); len(b) > 0; b = b[32:] {
			c.chains = append(c.chains, word(b[:32]))
		}
	}
	c.proofA, c.proofB = t.bytes(), t.bytes()
	if !t.end() {
		return nil
	}
	return c
}

// calls reads (address,uint256,bytes,uint256,bool)[] as the next argument.
func (t *tuple) calls() {
	n := t.dynamic()
	if t.bad || n > (len(t.b)-t.tail)/32 {
		t.bad = true
		return
	}
	items := newTuple(t.b[t.tail:], n)
	for i := 0; i < n && !items.bad; i++ {
		offset, ok := low64(items.word())
		if !ok || offset != uint64(items.tail) || items.tail > len(items.b) {
			t.bad = true
			return
		}
		call := newTuple(items.b[items.tail:], 5)
		call.address()
		call.word()
		call.bytes()
		call.word()
		call.boolean()
		if call.bad {
			t.bad = true
			return
		}
		items.tail += call.tail
	}
	if items.bad {
		t.bad = true
	}
	t.tail += items.tail
}

// fields reads (uint32,bytes32,bytes32,uint64,uint64,bytes32), which is static.
func (t *tuple) fields() {
	t.number(32)
	t.word()
	t.word()
	t.number(64)
	t.number(64)
	t.word()
}

// directKernelCall says whether the input is the canonical call of the kernel for this kind of leg.
func directKernelCall(input []byte, kind uint64) bool {
	want, heads := selectorExecute, 9
	if kind == 2 {
		want, heads = selectorControl, 10
	}
	if len(input) < 4 || !bytes.Equal(input[:4], want) {
		return false
	}
	t := newTuple(input[4:], heads)
	t.fields()
	if kind == 2 {
		for b := t.words(3); len(b) > 0; b = b[96:] {
			op := newTuple(b[:96], 3)
			op.number(8)
			op.address()
			if op.bad {
				return false
			}
		}
		t.word()
	} else {
		t.calls()
	}
	t.address()
	t.bytes()
	return t.end()
}

func abiPad(b []byte) []byte {
	out := append(append([]byte{}, wordBytes(uint64(len(b)))...), b...)
	for len(out)%32 != 0 {
		out = append(out, 0)
	}
	return out
}

func wordBytes(n uint64) []byte { w := wordOf(n); return w[:] }

// kernelArguments is the ABI encoding of (string,string,address[],bytes32[]).
func kernelArguments(principal, control string, verifiers []address, codes []word) []byte {
	list := wordBytes(uint64(len(verifiers)))
	for _, v := range verifiers {
		w := wordOfAddress(v)
		list = append(list, w[:]...)
	}
	hashes := wordBytes(uint64(len(codes)))
	for _, c := range codes {
		hashes = append(hashes, c[:]...)
	}
	tails := [][]byte{abiPad([]byte(principal)), abiPad([]byte(control)), list, hashes}
	var heads, body []byte
	for _, t := range tails {
		heads = append(heads, wordBytes(uint64(128+len(body)))...)
		body = append(body, t...)
	}
	return append(heads, body...)
}

func create2(deployer address, salt word, code []byte) address {
	inner := keccak(code)
	h := keccak([]byte{0xff}, deployer[:], salt[:], inner[:])
	a, _ := addressIn(h)
	return a
}
