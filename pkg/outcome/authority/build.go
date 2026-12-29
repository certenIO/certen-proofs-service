package authority

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"gitlab.com/accumulatenetwork/accumulate/protocol"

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
	return BuildKept(ctx, s, nil, f, h, steps)
}

// Kept is what was saved of accounts while it was new, for nodes that serve only their present state. It is believed as little as a node.
type Kept interface {
	// Roots are the state roots under which an account (its URL in lower case) was saved, the newest first.
	Roots(ctx context.Context, account string) [][32]byte
	// State is the answer of a node for the account whose receipt goes through this root; nil: there is none.
	State(ctx context.Context, account string, root [32]byte) json.RawMessage
}

// BuildKept is Build that takes a kept state, where there is one, before it asks the source for the state of a past block.
func BuildKept(ctx context.Context, s Source, kept Kept, f Facts, h Commit, steps []rules.Step) (*evidence.Authority, error) {
	network, _, _ := cutLast(f.ChainID, ".")
	_, partition, _ := cutLast(f.ChainID, ".")
	own := &place{id: partitionURL(partition), hash: h.AppHash, block: h.Height - 1}
	b := &builder{s: s, kept: kept, c: &checker{f: f, network: network}, by: map[string]*draft{}, own: own, places: map[string][]*place{own.id: {own}}}
	if err := b.principal(ctx); err != nil {
		return nil, err
	}
	a := &evidence.Authority{Core: f.Core, Header: h.header(), Roots: []evidence.AuthorityRoot{}}
	if a.Header.Steps = steps; steps == nil {
		a.Header.Steps = []rules.Step{}
	}
	slices.SortFunc(b.drafts, func(x, y *draft) int { return cmp.Or(cmp.Compare(x.root, y.root), strings.Compare(x.url, y.url)) })
	for _, d := range b.drafts {
		x, err := d.finish(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.url, err)
		}
		a.Accounts = append(a.Accounts, x)
	}
	for _, r := range b.roots {
		a.Roots = append(a.Roots, evidence.AuthorityRoot{Account: slices.Index(b.drafts, r.from), Chain: r.chain, Hash: evidence.Hex(r.hash[:])})
	}
	return a, nil
}

type builder struct {
	s      Source
	kept   Kept
	c      *checker // counts the votes as the check will
	by     map[string]*draft
	drafts []*draft
	own    *place                     // of the paying account: its state is the header's
	places map[string][]*place        // by the identity of the partition
	roots  []*place                   // the further ones, root 1 first
	asked  map[string]json.RawMessage // the pending transactions that were read, by id
}

// draft is an account that goes into the file, as of the block of the header.
type draft struct {
	account
	b         *builder
	partition string // whose root it stands under
	block     uint64 // of that partition, whose state it is
	name      string // the URL as its state writes it
	raw       []byte
	e1        [32]byte
	e23       [32]byte
	path      []evidence.AuthorityHop
	all       []*series
	at        *place       // whose root it stands under
	listing   *pendingList // what the answer said that is pending; nil: it did not
	states    []*page      // of a page whose history was read
}

// series is a chain with what was read of it.
type series struct {
	d     *draft
	name  string
	count uint64
	now   uint64 // its present length
	open_ bool   // it has no index chain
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
	Partition string
	Entries   []struct {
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

// answer is what a node gives of an account with a receipt.
type answer struct {
	Account json.RawMessage
	Receipt receipt
	Pending *pendingList
}

// account reads an account under the state root of its partition. Its present receipt names the partition.
func (b *builder) account(ctx context.Context, url string) (*draft, error) {
	if d := b.by[lower(url)]; d != nil {
		return d, nil
	}
	now, err := b.ask(ctx, url, true)
	if err == nil && now.Receipt.Partition != "" {
		if id := partitionURL(now.Receipt.Partition); id != b.own.id {
			return b.elsewhere(ctx, id, url, now)
		}
	}
	return b.under(ctx, url, b.own, now, err)
}

func (b *builder) ask(ctx context.Context, url string, receipt any) (x answer, err error) {
	raw, err := b.s(ctx, url, map[string]any{"queryType": "default", "includeReceipt": receipt})
	if err == nil {
		err = json.Unmarshal(raw, &x)
	}
	return x, err
}

// under reads an account as of the block of a root: by its present state if nothing changed on the partition since, else by what was kept when it was
// new, else by the past one, which a node keeps only where it is set to. A past receipt goes through the past root on to the present one, so it is cut at the past one.
func (b *builder) under(ctx context.Context, url string, at *place, now answer, nowErr error) (*draft, error) {
	if d := b.by[lower(url)]; d != nil {
		return d, nil
	}
	last := nowErr
	for _, from := range []string{"now", "kept", "past"} {
		x := now
		if from == "kept" {
			if x = (answer{}); b.kept == nil || json.Unmarshal(b.kept.State(ctx, lower(url), at.hash), &x) != nil {
				continue
			}
		} else if from == "past" {
			var err error
			if x, err = b.ask(ctx, url, map[string]any{"forHeight": at.block}); err != nil {
				last = errors.Join(last, err)
				continue
			}
		} else if nowErr != nil {
			continue
		}
		if len(x.Account) == 0 || string(x.Account) == "null" || len(x.Receipt.Entries) < 2 {
			continue // without the state of that block
		}
		d := &draft{b: b, partition: at.id, block: at.block, at: at, listing: x.Pending, account: account{url: lower(url), root: at.index, chains: map[string]*opened{}}}
		ok, err := false, d.decode(x.Account)
		if err == nil {
			ok, err = d.reaches(x.Receipt, at.hash)
		}
		if from == "kept" && (!ok || d.url != lower(d.name)) {
			continue // the kept one is of no use, and a node may do better
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if err := d.chainsAt(ctx, at.block); err != nil {
			return nil, fmt.Errorf("%s: %w", url, err)
		}
		b.by[d.url] = d
		b.drafts = append(b.drafts, d)
		return d, nil
	}
	err := fmt.Errorf("%w: %s on %s at block %d", ErrState, url, at.id, at.block)
	if at != b.own {
		err = fmt.Errorf("%w; this is another partition than the payment's, and where no node keeps past state, its accounts would have to be read while their roots are current, "+
			"under a later header of %s that the light client has proven", err, b.own.id)
	}
	return nil, errors.Join(err, last)
}

// decode reads the state of an account and encodes it again.
func (d *draft) decode(raw json.RawMessage) (err error) {
	var t struct{ Type string }
	if err := json.Unmarshal(raw, &t); err != nil {
		return err
	}
	if t.Type == "anchorLedger" {
		if raw, err = withLater(raw); err != nil {
			return err
		}
		x, err := protocol.UnmarshalAccountJSON(raw)
		if err != nil {
			return err
		}
		if d.raw, err = x.MarshalBinary(); err != nil {
			return err
		}
		d.name, d.kind, d.index, d.partitions, err = systemAccount(d.raw)
		return err
	}
	if d.state, err = fromJSON("account", raw); err != nil {
		return err
	}
	if d.raw, err = encodeUnion("account", d.state); err != nil {
		return err
	}
	d.kind, d.name = d.state.num("type"), d.state.text("url")
	return nil
}

// reaches finds how much of a receipt leads from the account to the root, and keeps that.
func (d *draft) reaches(r receipt, root [32]byte) (bool, error) {
	var hashes [][32]byte
	for _, e := range r.Entries {
		h, err := bytes32(e.Hash)
		if err != nil {
			return false, err
		}
		hashes = append(hashes, h)
	}
	d.e1, d.e23 = hashes[0], hashes[1]
	v, key := pair(pair(sha256.Sum256(d.raw), d.e1), d.e23), accountKey(d.url)
	d.path = nil
	first := 2
	if len(hashes) > 2 && hashes[2] == key {
		first = 3 // the tree of KourouPatch2 has the account's key in its leaf, and the receipt names it as a step; underRoot puts it in by itself
	}
	for i := first; ; i++ {
		if underRoot(v, key, d.path, root) {
			return true, nil
		}
		if i == len(hashes) || len(d.path) == mostHops {
			return false, nil
		}
		d.path = append(d.path, evidence.AuthorityHop{Hash: evidence.Hex(hashes[i][:]), Right: r.Entries[i].Right})
	}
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
	var names []string
	for _, l := range chainLists(&d.account) {
		if len(l) == len(counts) && !slices.ContainsFunc(l, func(n string) bool { _, ok := counts[n]; return !ok }) {
			names = l
		}
	}
	if names == nil {
		return fmt.Errorf("chains that are not known here: %v", counts)
	}
	for _, name := range names {
		if strings.HasSuffix(name, "-index") {
			continue
		}
		base := &series{d: d, name: name, now: counts[name], known: map[uint64]*known{}, want: map[uint64]*item{}}
		if !slices.Contains(names, name+"-index") {
			// Its length at the block is not to be had: finish finds it by the account's hash, from the present one down.
			base.count, base.open_ = counts[name], true
			d.all = append(d.all, base)
			continue
		}
		index := &series{d: d, name: name + "-index", count: counts[name+"-index"], known: map[uint64]*known{}, want: map[uint64]*item{}}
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
	now, err := b.ask(ctx, b.c.f.Account, true)
	d, err := b.under(ctx, b.c.f.Account, b.own, now, err)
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
		if v.num("type") != authorityVote || !b.c.isTx(v.text("txID")) || v.num("vote") != 0 || len(v.list("delegator")) > 0 {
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
		if main.count == 0 {
			return fmt.Errorf("%s had no entry by block %d", d.url, d.block)
		}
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
		d.states = states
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
	var e3 [32]byte
	for try := 0; ; try++ {
		anchors := [][32]byte{}
		a.Chains = nil
		for _, s := range d.all {
			nodes, anchor, err := s.finish(ctx)
			if err != nil {
				return a, fmt.Errorf("%s: %w", s.name, err)
			}
			a.Chains = append(a.Chains, evidence.AuthorityChain{Name: s.name, Nodes: nodes})
			anchors = append(anchors, anchor)
		}
		if pair(list(anchors), e3) == d.e23 {
			break
		}
		// a chain without an index may have grown since the block (a ledger's main chain and an anchors account's major blocks)
		i := slices.IndexFunc(d.all, func(s *series) bool { return s.open_ && s.count > 1 })
		if i < 0 {
			if e3, err = d.pending(ctx, func(e3 [32]byte) bool { return pair(list(anchors), e3) == d.e23 }); err != nil {
				return a, err
			}
			break
		}
		if try == grown {
			return a, errPending
		}
		d.all[i].count--
	}
	a.Root, a.State, a.E1, a.E3, a.Path = d.root, evidence.Hex(d.raw), evidence.Hex(d.e1[:]), evidence.Hex(e3[:]), d.path
	if a.Path == nil {
		a.Path = []evidence.AuthorityHop{}
	}
	return a, nil
}

// grown is how far back the length of a chain without an index is looked for: a major block comes twice a day.
const grown = 4

var errPending = errors.New("the chains and what is pending do not make the state: a node shows one of them wrongly, or something changed between two questions")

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
