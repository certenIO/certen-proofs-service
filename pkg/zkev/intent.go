package zkev

import "strings"

// The Accumulate transaction, its index and the leaf (ZKEV1.md 7.1, A.2 to A.4).

type indexLeg struct {
	chain       word
	kernel      address
	kind        uint64
	payloadHash word
	epoch       word
	notBefore   uint64
	notAfter    uint64
	afterTx     word
}

type intent struct {
	principal string
	approvers [][]byte // field 7 of the header, each entry as it stands
	hash      word
	entryHash word
	items     [][]byte
	legs      []indexLeg
}

type varReader struct {
	b   []byte
	bad bool
}

func (r *varReader) uv() uint64 {
	var n uint64
	for i := 0; i < len(r.b) && i < 10; i++ {
		x := r.b[i]
		if i == 9 && x > 1 { // above 2^64, or an eleventh byte
			break
		}
		n |= uint64(x&0x7f) << (7 * i)
		if x < 0x80 {
			if x == 0 && i > 0 { // longer than needed
				break
			}
			r.b = r.b[i+1:]
			return n
		}
	}
	r.bad = true
	return 0
}

func (r *varReader) take(n uint64) []byte {
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *varReader) lv() []byte {
	n := r.uv()
	if n >= 1<<24 {
		r.bad = true
	}
	return r.take(n)
}

func (r *varReader) field(n uint64) {
	if r.uv() != n {
		r.bad = true
	}
}

func parseTransactionHeader(b []byte) (principal string, approvers [][]byte, ok bool) {
	if len(b) == 64 {
		return "", nil, false
	}
	r := &varReader{b: b}
	last := uint64(0)
	for len(r.b) > 0 && !r.bad {
		n := r.uv()
		if r.bad || n < 1 || n > 8 || n < last || (n == last && n != 7) {
			return "", nil, false
		}
		last = n
		if n == 2 {
			w := r.take(32)
			if r.bad || isZero(word(w)) {
				return "", nil, false
			}
			continue
		}
		v := r.lv()
		if r.bad || len(v) == 0 {
			return "", nil, false
		}
		if n == 7 {
			approvers = append(approvers, v)
		}
		if n == 1 {
			principal = string(v)
			for _, x := range v {
				if x >= 0x80 {
					return "", nil, false
				}
			}
		}
	}
	return principal, approvers, !r.bad && principal != ""
}

func parseIntent(raw []byte) (*intent, error) {
	bad := fail("intent_encoding", "the Accumulate transaction does not decode strictly")
	r := &varReader{b: raw}
	r.field(1)
	head := r.lv()
	r.field(2)
	body := r.lv()
	if r.bad || len(r.b) != 0 {
		return nil, bad
	}
	in := &intent{}
	var ok bool
	if in.principal, in.approvers, ok = parseTransactionHeader(head); !ok {
		return nil, bad
	}
	r = &varReader{b: body}
	r.field(1)
	r.field(5)
	r.field(2)
	entry := r.lv()
	rest := []byte{1, 5}
	if !r.bad && len(r.b) > 0 {
		r.field(4)
		r.field(1)
		rest = append(rest, 4, 1)
	}
	if r.bad || len(r.b) != 0 {
		return nil, bad
	}
	r = &varReader{b: entry}
	r.field(1)
	r.field(3)
	for !r.bad && len(r.b) > 0 {
		r.field(2)
		in.items = append(in.items, r.lv())
	}
	if r.bad || len(in.items) == 0 {
		return nil, bad
	}
	in.entryHash = entryHash(in.items)
	headHash, restHash := sha(head), sha(rest)
	bodyHash := sha(restHash[:], in.entryHash[:])
	in.hash = sha(headHash[:], bodyHash[:])
	return in, nil
}

// entryHash folds the hashes of the items as a binary counter of perfect subtrees.
func entryHash(items [][]byte) word {
	var pending []*word // by height
	for _, it := range items {
		h := sha(it)
		for i := 0; ; i++ {
			if i == len(pending) {
				pending = append(pending, nil)
			}
			if pending[i] == nil {
				kept := h
				pending[i] = &kept
				break
			}
			h = sha(pending[i][:], h[:])
			pending[i] = nil
		}
	}
	var root *word
	for _, p := range pending {
		switch {
		case p == nil:
		case root == nil:
			kept := *p
			root = &kept
		default:
			h := sha(p[:], root[:])
			root = &h
		}
	}
	return sha(root[:])
}

var indexMagic = func() (w word) { copy(w[:], "CERTEN-KERNEL-INDEX"); return }()

// parseIndex reads item 0. It gives the legs, or what is wrong.
func parseIndex(b []byte) ([]indexLeg, string) {
	if len(b) < 96 || (len(b)-96)%256 != 0 {
		return nil, "it has another length"
	}
	at := func(i int) word { return word(b[32*i : 32*i+32]) }
	n := (len(b) - 96) / 256
	if at(0) != indexMagic || at(1) != wordOf(1) || at(2) != wordOf(uint64(n)) || n < 1 || n > 16 {
		return nil, "its first three words are others"
	}
	var legs []indexLeg
	for i := 0; i < n; i++ {
		w := func(j int) word { return at(3 + 8*i + j) }
		l := indexLeg{chain: w(0), payloadHash: w(3), epoch: w(4), afterTx: w(7)}
		var okKernel, okKind, okFrom, okTo bool
		l.kernel, okKernel = addressIn(w(1))
		l.kind, okKind = low64(w(2))
		l.notBefore, okFrom = low64(w(5))
		l.notAfter, okTo = low64(w(6))
		switch {
		case isZero(l.chain):
			return nil, "a chain id is zero"
		case !okKernel || l.kernel == address{}:
			return nil, "a kernel is no address"
		case !okKind || l.kind < 1 || l.kind > 2:
			return nil, "a kind is neither 1 nor 2"
		case !okFrom || !okTo || l.notBefore > l.notAfter || l.notAfter-l.notBefore > 604800:
			return nil, "a window is not in order, or longer than 7 days"
		case l.kind == 2 && n != 1:
			return nil, "a CONTROL is not the only leg"
		}
		for _, o := range legs {
			if o.chain == l.chain && o.kernel == l.kernel {
				return nil, "two legs have one kernel on one chain"
			}
		}
		legs = append(legs, l)
	}
	return legs, ""
}

const scheme = "acc://"

// urlHash is the SHA-256 of an account URL without acc://. It is the account id of the leaf.
func urlHash(url string) word { return sha([]byte(strings.TrimPrefix(url, scheme))) }

var leafDomain = keccak([]byte("certen:kernel:v1"))

func (l *indexLeg) leaf(accountID, tx word) word {
	var b []byte
	for _, w := range []word{leafDomain, wordOf(1), l.chain, wordOfAddress(l.kernel), accountID, wordOf(l.kind),
		l.payloadHash, tx, l.epoch, wordOf(l.notBefore), wordOf(l.notAfter), l.afterTx} {
		b = append(b, w[:]...)
	}
	return keccak(b)
}

// kernelURL is the grammar of A.4.
func kernelURL(u string) bool {
	if len(u) < 9 || len(u) > 255 || !strings.HasPrefix(u, scheme) {
		return false
	}
	parts := strings.Split(u[len(scheme):], "/")
	if len(parts) < 2 {
		return false
	}
	for _, label := range strings.Split(parts[0], ".") {
		if label == "" || !onlyOf(label, "-") {
			return false
		}
	}
	for _, s := range parts[1:] {
		if s == "" || strings.Trim(s, ".") == "" || !onlyOf(s, "-._~$&+=:@") {
			return false
		}
	}
	return true
}

func onlyOf(s, more string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte(more, c) < 0 {
			return false
		}
	}
	return true
}

func (r *accReceipt) leads(from word) bool {
	h := from
	for _, e := range r.entries {
		if e.right {
			h = sha(h[:], e.hash[:])
		} else {
			h = sha(e.hash[:], h[:])
		}
	}
	return h == r.anchor
}
