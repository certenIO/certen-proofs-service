package zkev

// Merkle-Patricia tries (ZKEV1.md 2.2, A.1).

var emptyRoot = keccak([]byte{0x80})

type trieNode struct {
	bytes  []byte
	used   bool
	parsed bool
	items  []rlpItem // 2 or 17; nil when the node has another form
}

type nodeSet struct {
	count  int
	hexes  []string
	byHash map[word]*trieNode
	wrong  bool               // the nodes do not rise
	missed bool               // a walk needed a node that is not here
	fresh  []*trieNode        // the used ones, in the order of their first use
	read   map[*byte]*account // the accounts that were read, by the place of their first byte
}

// open reads the nodes, once.
func (s *nodeSet) open() error {
	if s.byHash == nil && !s.load() {
		s.wrong = true
	}
	if s.wrong {
		return fail("format", "the nodes of a set do not rise by their hash")
	}
	return nil
}

// load reads the nodes, and says whether they rise strictly by their hash.
func (s *nodeSet) load() bool {
	s.byHash = make(map[word]*trieNode, len(s.hexes))
	var last word
	for i, h := range s.hexes {
		b := unhex(h)
		at := keccak(b)
		if i > 0 && !less(last, at) {
			return false
		}
		last = at
		s.byHash[at] = &trieNode{bytes: b}
	}
	s.hexes = nil
	return true
}

func (s *nodeSet) unused() bool {
	for _, n := range s.byHash {
		if !n.used {
			return true
		}
	}
	return false
}

type walkResult int

const (
	walkFound walkResult = iota
	walkAbsent
	walkMissing
	walkMalformed
)

func parseNode(b []byte) []rlpItem {
	it, err := rlpWhole(b)
	if err != nil {
		return nil
	}
	return nodeItems(it)
}

func nodeItems(it rlpItem) []rlpItem {
	items, ok := rlpFields(it, 2, 17)
	if !ok || (len(items) != 2 && len(items) != 17) {
		return nil
	}
	return items
}

func nibbleAt(b []byte, i int) byte {
	if i%2 == 0 {
		return b[i/2] >> 4
	}
	return b[i/2] & 15
}

// walk goes from the root to the key. A node on the way counts as used.
func (s *nodeSet) walk(root word, key []byte) ([]byte, walkResult) {
	if root == emptyRoot {
		return nil, walkAbsent
	}
	at, total := 0, 2*len(key)
	next := rlpItem{body: root[:]}
	for {
		var items []rlpItem
		if next.list {
			// The node around it was read to its end, so only the heads of its own items are read again.
			if items = nodeItems(next); items == nil {
				return nil, walkMalformed
			}
		} else {
			var h word
			copy(h[:], next.body)
			n := s.byHash[h]
			if n == nil {
				s.missed = true
				return nil, walkMissing
			}
			if !n.used {
				n.used, s.fresh = true, append(s.fresh, n)
			}
			if !n.parsed {
				n.parsed, n.items = true, parseNode(n.bytes)
			}
			if items = n.items; items == nil {
				return nil, walkMalformed
			}
		}
		if len(items) == 17 {
			if at == total {
				if items[16].list {
					return nil, walkMalformed
				}
				if len(items[16].body) == 0 {
					return nil, walkAbsent
				}
				return items[16].body, walkFound
			}
			next = items[nibbleAt(key, at)]
			at++
			if done, res := noChild(next); done {
				return nil, res
			}
			continue
		}
		p := items[0].body
		if items[0].list || len(p) == 0 || p[0]>>4 > 3 || (p[0]>>4&1 == 0 && p[0]&15 != 0) {
			return nil, walkMalformed
		}
		flag := p[0] >> 4
		from := 2 - int(flag&1)
		long := 2*len(p) - from
		same := long <= total-at
		for i := 0; same && i < long; i++ {
			same = nibbleAt(p, from+i) == nibbleAt(key, at+i)
		}
		if flag >= 2 {
			if !same || at+long != total {
				return nil, walkAbsent
			}
			if items[1].list || len(items[1].body) == 0 {
				return nil, walkMalformed
			}
			return items[1].body, walkFound
		}
		if long == 0 {
			return nil, walkMalformed
		}
		if !same {
			return nil, walkAbsent
		}
		at += long
		next = items[1]
		if done, res := noChild(next); done {
			return nil, res
		}
	}
}

// noChild: a walk ends at an empty child. One that is neither a node nor the hash of one has no form.
func noChild(c rlpItem) (done bool, res walkResult) {
	switch {
	case c.list || len(c.body) == 32:
		return false, walkFound
	case len(c.body) == 0:
		return true, walkAbsent
	}
	return true, walkMalformed
}

// account is what the state holds of an account.
type account struct {
	exists  bool
	storage word
	code    word
}

// slotRead is the result of one reading in a state.
type slotRead struct {
	value word
	known bool
}

// stateProof reads accounts and slots under one state root.
type stateProof struct {
	root     word
	nodes    *nodeSet
	accounts map[address]*account
	walks    int
}

func newStateProof(root word, nodes *nodeSet) *stateProof {
	return &stateProof{root: root, nodes: nodes, accounts: map[address]*account{}}
}

func stateForm(what string) error { return fail("state_form", what) }

// try runs f. When f says that a node was missing, the nodes that it used do not count as used (ZKEV1.md 9.4).
func (p *stateProof) try(f func() (whole bool, err error)) (bool, error) {
	before := len(p.nodes.fresh)
	whole, err := f()
	if err == nil && !whole {
		for _, n := range p.nodes.fresh[before:] {
			n.used = false
		}
		p.nodes.fresh, p.accounts = p.nodes.fresh[:before], map[address]*account{}
	}
	return whole, err
}

// account gives nil when a node is missing on the way.
func (p *stateProof) account(a address) (*account, error) {
	if known := p.accounts[a]; known != nil {
		return known, nil
	}
	p.walks++
	key := keccak(a[:])
	value, res := p.nodes.walk(p.root, key[:])
	out := &account{}
	switch res {
	case walkMissing:
		return nil, nil
	case walkMalformed:
		return nil, stateForm("a node on the way to account " + hexOf(a[:]) + " has no form of a trie")
	case walkFound:
		if known := p.nodes.read[&value[0]]; known != nil { // another address, or a walk that was taken back
			out = known
			break
		}
		it, err := rlpWhole(value)
		f, ok := rlpFields(it, 4, 4)
		if err != nil || !ok {
			return nil, stateForm("account " + hexOf(a[:]) + " is not a list of four")
		}
		if f[2].list || f[3].list || len(f[2].body) != 32 || len(f[3].body) != 32 {
			return nil, stateForm("account " + hexOf(a[:]) + " has a field of another form")
		}
		out.exists = true
		copy(out.storage[:], f[2].body)
		copy(out.code[:], f[3].body)
		if p.nodes.read == nil {
			p.nodes.read = map[*byte]*account{}
		}
		p.nodes.read[&value[0]] = out
	}
	p.accounts[a] = out
	return out, nil
}

// slot reads one slot on its own. known is false when a node is missing.
func (p *stateProof) slot(a address, key word) (slotRead, error) {
	acc, err := p.account(a)
	if err != nil || acc == nil {
		return slotRead{}, err
	}
	if !acc.exists {
		return slotRead{known: true}, nil
	}
	p.walks++
	hashed := keccak(key[:])
	value, res := p.nodes.walk(acc.storage, hashed[:])
	switch res {
	case walkMissing:
		return slotRead{}, nil
	case walkMalformed:
		return slotRead{}, stateForm("a node on the way to a slot of " + hexOf(a[:]) + " has no form of a trie")
	case walkAbsent:
		return slotRead{known: true}, nil
	}
	it, err := rlpWhole(value)
	w, ok := rlpNumber(it, 32)
	if err != nil || !ok || len(it.body) == 0 {
		return slotRead{}, stateForm("a slot of " + hexOf(a[:]) + " holds no word")
	}
	return slotRead{value: w, known: true}, nil
}
