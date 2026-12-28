package authority

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// Source answers a query of Accumulate's API, version 3: a node, or what was kept of one.
type Source func(ctx context.Context, scope string, query map[string]any) (json.RawMessage, error)

// ErrState: no node shows an account under the state root that is asked for.
var ErrState = errors.New("the state of the account under this root is not served")

// Build makes the addition from what a source shows, under the state of one proven header. It believes the source nothing: Check has the last
// word on what comes out.
func Build(ctx context.Context, s Source, f Facts, h Commit, steps []rules.Step) (*evidence.Authority, error) {
	network, _, _ := cutLast(f.ChainID, ".")
	b := &builder{s: s, h: h, c: &checker{f: f, network: network}, by: map[string]*draft{}}
	if err := b.principal(ctx); err != nil {
		return nil, err
	}
	a := &evidence.Authority{Core: f.Core, Header: h.header(), Roots: []evidence.AuthorityRoot{}}
	if a.Header.Steps = steps; steps == nil {
		a.Header.Steps = []rules.Step{}
	}
	slices.SortFunc(b.drafts, func(x, y *draft) int { return strings.Compare(x.url, y.url) })
	for _, d := range b.drafts {
		x, err := d.finish(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.url, err)
		}
		a.Accounts = append(a.Accounts, x)
	}
	return a, nil
}

type builder struct {
	s      Source
	h      Commit
	c      *checker // counts the votes as the check will
	by     map[string]*draft
	drafts []*draft
}

// draft is an account that goes into the file, as of the block of the header.
type draft struct {
	account
	b    *builder
	name string // the URL as its state writes it
	raw  []byte
	e1   [32]byte
	e23  [32]byte
	path []evidence.AuthorityHop
	all  []*series
}

// series is a chain with what was read of it.
type series struct {
	d     *draft
	name  string
	count uint64
	known map[uint64]*known
	want  map[uint64]*item // the entries that stand by themselves in the file
}

// known is an entry, and the state of the chain after it.
type known struct {
	hash     [32]byte
	slots    []*[32]byte
	value    json.RawMessage
	expanded bool
}

type receipt struct {
	Anchor  string
	Entries []struct {
		Right bool
		Hash  string
	}
}

func bytes32(s string) (h [32]byte, err error) {
	b, err := hex.DecodeString(s)
	if err == nil && len(b) != 32 {
		err = errors.New("no hash")
	}
	copy(h[:], b)
	return h, err
}

// account reads an account as of the header's block: by its present state if nothing changed on the partition since, else by the past one,
// which a node keeps for a while.
func (b *builder) account(ctx context.Context, url string) (*draft, error) {
	if d := b.by[lower(url)]; d != nil {
		return d, nil
	}
	block := b.h.Height - 1
	var last error
	for _, with := range []any{true, map[string]any{"forHeight": block}} {
		raw, err := b.s(ctx, url, map[string]any{"queryType": "default", "includeReceipt": with})
		if err != nil {
			last = errors.Join(last, err)
			continue
		}
		var in struct {
			Account json.RawMessage
			Receipt receipt
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		root, err := bytes32(in.Receipt.Anchor)
		if err != nil || root != b.h.AppHash || len(in.Receipt.Entries) < 2 {
			continue
		}
		d := &draft{b: b, account: account{url: lower(url), chains: map[string]*opened{}}}
		if d.state, err = fromJSON("account", in.Account); err != nil {
			return nil, err
		}
		if d.raw, err = encodeUnion("account", d.state); err != nil {
			return nil, err
		}
		d.kind, d.name = d.state.num("type"), d.state.text("url")
		hashes := [][32]byte{}
		for _, e := range in.Receipt.Entries {
			h, err := bytes32(e.Hash)
			if err != nil {
				return nil, err
			}
			hashes = append(hashes, h)
			if len(hashes) > 2 {
				d.path = append(d.path, evidence.AuthorityHop{Hash: evidence.Hex(h[:]), Right: e.Right})
			}
		}
		d.e1, d.e23 = hashes[0], hashes[1]
		if err := d.chainsAt(ctx, block); err != nil {
			return nil, fmt.Errorf("%s: %w", url, err)
		}
		b.by[d.url] = d
		b.drafts = append(b.drafts, d)
		return d, nil
	}
	return nil, errors.Join(fmt.Errorf("%w: %s at block %d", ErrState, url, block), last)
}

// chainsAt finds how long each chain was at the end of a block, by its index chain.
func (d *draft) chainsAt(ctx context.Context, block uint64) error {
	raw, err := d.b.s(ctx, d.name, map[string]any{"queryType": "chain"})
	if err != nil {
		return err
	}
	var in struct {
		Records []struct {
			Name  string
			Count uint64
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	counts := map[string]uint64{}
	for _, r := range in.Records {
		counts[r.Name] = r.Count
	}
	names := fourChains
	if _, ok := counts["scratch"]; ok {
		names = sixChains
	}
	if len(counts) != len(names) {
		return fmt.Errorf("chains that are not known here: %v", counts)
	}
	for i := 0; i < len(names); i += 2 {
		index := &series{d: d, name: names[i+1], count: counts[names[i+1]], known: map[uint64]*known{}, want: map[uint64]*item{}}
		base := &series{d: d, name: names[i], known: map[uint64]*known{}, want: map[uint64]*item{}}
		n, err := index.search(ctx, func(_, at uint64) bool { return at > block })
		if err != nil {
			return err
		}
		if index.count = n; n > 0 {
			e, err := index.index(ctx, n-1)
			if err != nil {
				return err
			}
			base.count = e.source + 1
			if _, err := index.index(ctx, 0); err != nil {
				return err
			}
		}
		d.all = append(d.all, base, index)
	}
	return nil
}

func (d *draft) series(name string) *series {
	for _, s := range d.all {
		if s.name == name {
			return s
		}
	}
	return nil
}

// some is how many entries one request asks for.
const some = 50

// read makes sure that entries from..to-1 are known.
func (s *series) read(ctx context.Context, from, to uint64, expand bool) error {
	for from < to {
		if k := s.known[from]; k != nil && (k.expanded || !expand) {
			from++
			continue
		}
		n := min(to-from, some)
		raw, err := s.d.b.s(ctx, s.d.name, map[string]any{"queryType": "chain", "name": s.name, "range": map[string]any{"start": from, "count": n, "expand": expand}})
		if err != nil {
			return err
		}
		var in struct {
			Records []struct {
				Index uint64
				Entry string
				State []*string
				Value struct{ Message, Signatures json.RawMessage }
			}
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		if len(in.Records) == 0 {
			return fmt.Errorf("no entry %d on %s", from, s.name)
		}
		for i, r := range in.Records {
			if r.Index != from+uint64(i) || uint64(i) >= n {
				return fmt.Errorf("other entries than asked for on %s", s.name)
			}
			k := &known{expanded: expand}
			if k.hash, err = bytes32(r.Entry); err != nil {
				return err
			}
			for _, x := range r.State {
				if x == nil || *x == "" {
					k.slots = append(k.slots, nil)
					continue
				}
				h, err := bytes32(*x)
				if err != nil {
					return err
				}
				k.slots = append(k.slots, &h)
			}
			if expand {
				if k.value, err = json.Marshal(r.Value); err != nil {
					return err
				}
			}
			s.known[r.Index] = k
		}
		from += uint64(len(in.Records))
	}
	return nil
}

// index reads an entry of an index chain and puts it into the file.
func (s *series) index(ctx context.Context, at uint64) (*item, error) {
	if x := s.want[at]; x != nil {
		return x, nil
	}
	x, err := s.peek(ctx, at)
	if err == nil {
		s.want[at] = x
	}
	return x, err
}

func (s *series) peek(ctx context.Context, at uint64) (*item, error) {
	if s.count <= 4*some { // of a short chain everything comes at once
		if err := s.read(ctx, 0, s.count, false); err != nil {
			return nil, err
		}
	} else if err := s.read(ctx, at, at+1, false); err != nil {
		return nil, err
	}
	x := &item{at: at, hash: s.known[at].hash}
	var ok bool
	if x.source, x.block, ok = indexed(x.hash, false); !ok {
		return nil, fmt.Errorf("entry %d of %s is none of an index", at, s.name)
	}
	return x, nil
}

// search gives the first entry of an index chain for which after is true, or its length.
func (s *series) search(ctx context.Context, after func(source, block uint64) bool) (uint64, error) {
	low, high := uint64(0), s.count
	for low < high {
		mid := low + (high-low)/2
		x, err := s.peek(ctx, mid)
		if err != nil {
			return 0, err
		}
		if after(x.source, x.block) {
			high = mid
		} else {
			low = mid + 1
		}
	}
	return low, nil
}

// showBlock puts into the file what shows the block of entry i of a chain.
func (d *draft) showBlock(ctx context.Context, chain string, i uint64) error {
	s := d.series(chain + "-index")
	k, err := s.search(ctx, func(source, _ uint64) bool { return source >= i })
	if err != nil {
		return err
	}
	if k == s.count {
		return fmt.Errorf("entry %d of %s has no block", i, chain)
	}
	for _, at := range []uint64{max(k, 1) - 1, k} {
		if _, err := s.index(ctx, at); err != nil {
			return err
		}
	}
	return nil
}

// open reads entries with their contents and puts them into the file. What a node does not show, or shows otherwise than its hash says, stays a hash.
func (s *series) open(ctx context.Context, from, to uint64) error {
	if err := s.read(ctx, from, to, true); err != nil {
		return err
	}
	for at := from; at < to; at++ {
		if s.want[at] == nil {
			x := s.contents(at)
			s.want[at] = &x
		}
	}
	return nil
}

func (s *series) contents(at uint64) item {
	k := s.known[at]
	closed := item{at: at, hash: k.hash}
	x := closed
	var v struct{ Message, Signatures json.RawMessage }
	if json.Unmarshal(k.value, &v) != nil || len(v.Message) == 0 {
		return closed
	}
	if s.name == "signature" {
		raw, err := messageBytes(v.Message)
		if err != nil || x.openMessage(raw) != nil || x.hash != k.hash {
			return closed
		}
		return x
	}
	var m struct {
		Transaction struct{ Header, Body json.RawMessage }
	}
	if json.Unmarshal(v.Message, &m) != nil {
		return closed
	}
	t, err := transactionNode(m.Transaction.Header, m.Transaction.Body)
	if err != nil || x.openTransaction(t) != nil || x.hash != k.hash {
		return closed
	}
	if x.body.num("type") == updateKey {
		if t.signature = began(v.Signatures, x.header.hash("initiator")); t.signature != nil && x.openTransaction(t) != nil {
			return closed
		}
	}
	return x
}

// began finds the signature that began a transaction among those that a node shows for it.
func began(raw json.RawMessage, initiator [32]byte) []byte {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var found []byte
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			if v["type"] == "signature" && v["signature"] != nil && found == nil {
				one, _ := json.Marshal(v)
				if b, err := messageBytes(one); err == nil {
					if x, err := decodeUnion("signature", b); err == nil {
						if h, ok := beginning(x); metadata(x) == initiator || ok && h == initiator {
							found = b
							return
						}
					}
				}
			}
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	return found
}

// at finds an entry of a chain by its hash.
func (s *series) at(ctx context.Context, hash [32]byte) (uint64, error) {
	raw, err := s.d.b.s(ctx, s.d.name, map[string]any{"queryType": "chain", "name": s.name, "entry": hexed(hash[:])})
	if err != nil {
		return 0, err
	}
	var in struct{ Index uint64 }
	if err := json.Unmarshal(raw, &in); err != nil {
		return 0, err
	}
	if in.Index >= s.count {
		return 0, fmt.Errorf("%x came to %s after the block", hash[:4], s.name)
	}
	return in.Index, nil
}

// view gives what was read of an account to the checker's own code.
func (d *draft) view() {
	for _, s := range d.all {
		o := &opened{name: s.name, count: s.count}
		for _, x := range s.want {
			o.entries = append(o.entries, *x)
		}
		slices.SortFunc(o.entries, func(a, b item) int { return int(int64(a.at) - int64(b.at)) })
		d.chains[s.name] = o
	}
}

// principal reads the account that wrote the transaction, and from it every authority that voted.
func (b *builder) principal(ctx context.Context) error {
	d, err := b.account(ctx, b.c.f.Account)
	if err != nil {
		return err
	}
	block := b.c.f.Height - 1
	index := d.series("signature-index")
	k, err := index.search(ctx, func(_, at uint64) bool { return at >= block })
	if err != nil {
		return err
	}
	if k == index.count {
		return fmt.Errorf("%s has no signature in block %d", d.url, block)
	}
	last, err := index.index(ctx, k)
	if err != nil {
		return err
	}
	main := d.series("main")
	if err := main.read(ctx, b.c.f.Index, b.c.f.Index+1, false); err != nil {
		return err
	}
	main.want[b.c.f.Index] = &item{at: b.c.f.Index, hash: main.known[b.c.f.Index].hash}
	signatures := d.series("signature")
	first, found := last.source+1, false
	for !found {
		if first == 0 {
			return fmt.Errorf("%s shows no payment that began the transaction", d.url)
		}
		from := first - min(first, 10)
		if err := signatures.read(ctx, from, first, true); err != nil {
			return err
		}
		for first > from && !found {
			first--
			x := signatures.contents(first)
			signatures.want[first] = &x
			tx, _ := txOf(x.value.text("txID"))
			found = x.message && x.value.num("type") == creditPayment && x.value["initiator"] == true && tx == b.c.f.Tx
		}
	}
	for at := first; at <= last.source; at++ {
		v := signatures.want[at].value
		if tx, _ := txOf(v.text("txID")); v.num("type") != authorityVote || tx != b.c.f.Tx || v.num("vote") != 0 || len(v.list("delegator")) > 0 {
			continue
		}
		if err := b.page(ctx, v, nil, 0); err != nil {
			return err
		}
	}
	return nil
}

// reach is how many entries of a page's chain are read back from the vote that decided, at most.
const reach = 5000

// page reads the page that decided, from its beginning, and the votes that made the decision.
func (b *builder) page(ctx context.Context, vote one, way []string, depth int) error {
	if depth > deepest {
		return errors.New("too many delegations")
	}
	d, err := b.account(ctx, vote.text("origin"))
	if err != nil {
		return err
	}
	states := []*page{{version: 1, accept: 1}}
	if d.kind == keyPage {
		main, index := d.series("main"), d.series("main-index")
		if err := main.open(ctx, 0, main.count); err != nil {
			return err
		}
		for at := range index.count {
			if _, err := index.index(ctx, at); err != nil {
				return err
			}
		}
		d.view()
		if states, err = d.history(); err != nil {
			var f *Finding
			if !errors.As(err, &f) || f.Refused {
				return err
			}
			states = nil // the file says so
		}
	}
	signatures := d.series("signature")
	cause, _ := txOf(vote.text("cause"))
	last, err := signatures.at(ctx, cause)
	if err != nil {
		return err
	}
	// The votes that count begin at the last place from which the decision falls on the one that decided.
	var set []ballot
	for first := last + 1; ; {
		if first == 0 || last+1-first >= reach {
			return refuse("threshold", "%s: no run of votes decides at %x", d.url, cause[:4])
		}
		first--
		if k := signatures.known[first]; k == nil || !k.expanded {
			if err := signatures.read(ctx, first-min(first, 10), first+1, true); err != nil {
				return err
			}
		}
		x := signatures.contents(first)
		signatures.want[first] = &x
		if !x.isOpen() {
			return nil // the bytes are gone: the check names it
		}
		if _, is, err := b.c.ballot(&d.account, x, way); err != nil || states == nil {
			return nil // likewise
		} else if !is {
			if first == last {
				return refuse("cause", "%s: %x is no vote for the transaction", d.url, cause[:4])
			}
			continue
		}
		if err := d.showBlock(ctx, "signature", first); err != nil {
			return err
		}
		d.view()
		run := entries{}
		for _, e := range d.chains["signature"].entries {
			if e.at >= first && e.at <= last {
				run = append(run, e)
			}
		}
		if set, _, err = b.c.tally(&d.account, states, run, way); err == nil {
			break
		}
		var f *Finding
		if !errors.As(err, &f) {
			return err
		}
	}
	for _, v := range set {
		if v.by != nil && v.vote == 0 {
			if err := b.page(ctx, v.by, v.by.texts("delegator"), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// finish writes the account: what is wanted stands by itself, and the rest is closed into subtrees.
func (d *draft) finish(ctx context.Context) (a evidence.AuthorityAccount, err error) {
	anchors := [][32]byte{}
	for _, s := range d.all {
		nodes, anchor, err := s.finish(ctx)
		if err != nil {
			return a, fmt.Errorf("%s: %w", s.name, err)
		}
		a.Chains = append(a.Chains, evidence.AuthorityChain{Name: s.name, Nodes: nodes})
		anchors = append(anchors, anchor)
	}
	var e3 [32]byte
	if pair(list(anchors), e3) != d.e23 {
		return a, errPending
	}
	a.State, a.E1, a.E3, a.Path = evidence.Hex(d.raw), evidence.Hex(d.e1[:]), evidence.Hex(e3[:]), d.path
	if a.Path == nil {
		a.Path = []evidence.AuthorityHop{}
	}
	return a, nil
}

var errPending = errors.New("the chains do not make the state: something is pending on the account, or a node shows it wrongly")

func (s *series) finish(ctx context.Context) ([]evidence.AuthorityNode, [32]byte, error) {
	nodes := []evidence.AuthorityNode{}
	var c chain
	for c.count < s.count {
		if x := s.want[c.count]; x != nil {
			switch {
			case x.value != nil:
				nodes = append(nodes, evidence.AuthorityNode{Data: evidence.Hex(x.data)})
			case x.body != nil:
				n := evidence.AuthorityNode{Header: evidence.Hex(x.tx.header), Body: evidence.Hex(x.tx.body)}
				if len(x.tx.signature) > 0 {
					n.Signature = evidence.Hex(x.tx.signature)
				}
				nodes = append(nodes, n)
			default:
				nodes = append(nodes, evidence.AuthorityNode{Hash: evidence.Hex(x.hash[:])})
			}
			c.add(x.hash, 0)
			continue
		}
		next := s.count
		for at := range s.want {
			if at > c.count {
				next = min(next, at)
			}
		}
		height := min(bits.TrailingZeros64(c.count|1<<62), bits.Len64(next-c.count)-1)
		h, err := s.subtree(ctx, c.count, height)
		if err != nil {
			return nil, h, err
		}
		nodes = append(nodes, evidence.AuthorityNode{Hash: evidence.Hex(h[:]), Height: height})
		c.add(h, height)
	}
	return nodes, c.anchor(), nil
}

// subtree computes the hash over 2^height entries, from the state of the chain before the last of them.
func (s *series) subtree(ctx context.Context, from uint64, height int) (h [32]byte, err error) {
	last := from + 1<<height - 1
	first := last
	if height > 0 {
		first--
	}
	if err := s.read(ctx, first, last+1, false); err != nil {
		return h, err
	}
	h = s.known[last].hash
	for k := range height {
		slots := s.known[first].slots
		if k >= len(slots) || slots[k] == nil {
			return h, errors.New("a node shows no state of the chain at entry " + strconv.FormatUint(first, 10))
		}
		h = pair(*slots[k], h)
	}
	return h, nil
}
