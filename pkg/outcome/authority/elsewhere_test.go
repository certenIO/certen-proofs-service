package authority

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// A network of several partitions, made of what Kermit answered: the paying account stays on its partition, its pages are said to be on
// another one, and the anchors accounts that lead from one to the other are made here. A node with history gives the receipt of a past
// state as Accumulate does: through the past root on to the present one. A node without refuses.

type hop = evidence.AuthorityHop

func sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func sumOf(b []byte) [32]byte { return sha256.Sum256(b) }

// climb folds a value up a path, in one of the two ways of the state tree.
func climb(v, key [32]byte, path []hop, tagged bool) [32]byte {
	tag := []byte{}
	if tagged {
		v = sha256.Sum256(append(append([]byte{0xfe}, key[:]...), v[:]...))
		tag = []byte{0xff}
	}
	for _, h := range path {
		l, r := v, hashOf(h.Hash)
		if !h.Right {
			l, r = r, v
		}
		v = sha256.Sum256(append(append(append([]byte{}, tag...), l[:]...), r[:]...))
	}
	return v
}

func hopTo(h [32]byte, right bool) hop { return hop{Hash: evidence.Hex(h[:]), Right: right} }

type madeChain struct {
	entries []string // hex, without 0x
	values  []any    // of a main chain: what a node shows of the entry
}

func hexOf(h [32]byte) string { return hexed(h[:]) }

func (c *madeChain) add(h [32]byte, value any) {
	c.entries, c.values = append(c.entries, hexOf(h)), append(c.values, value)
}

func indexEntry(source, block uint64) (e [32]byte) {
	b := []byte{}
	if source > 0 {
		b = binary.AppendUvarint(append(b, 1), source)
	}
	b = binary.AppendUvarint(append(b, 3), block)
	copy(e[:], append(b, 0x20))
	return e
}

func (c *madeChain) record(i int, expand bool) map[string]any {
	var s chain
	for _, e := range c.entries[:i+1] {
		h, _ := bytes32(e)
		s.add(h, 0)
	}
	state := []any{}
	for _, x := range s.slots {
		if x == nil {
			state = append(state, nil)
		} else {
			state = append(state, hexOf(*x))
		}
	}
	r := map[string]any{"index": i, "entry": c.entries[i], "state": state}
	if expand && c.values[i] != nil {
		r["value"] = c.values[i]
	}
	return r
}

func (c *madeChain) anchor() [32]byte {
	var s chain
	for _, e := range c.entries {
		h, _ := bytes32(e)
		s.add(h, 0)
	}
	return s.anchor()
}

type madeAnchors struct {
	url        string
	names      []string
	chains     map[string]*madeChain
	present    map[string]uint64 // chains that came on after the block that is read
	state      []byte
	json       json.RawMessage
	e1, e23, v [32]byte
}

// newAnchors makes an anchors account of a partition. others are the partitions that the directory's one holds chains for.
func newAnchors(t *testing.T, url string, others ...string) *madeAnchors {
	t.Helper()
	a := &madeAnchors{url: url, chains: map[string]*madeChain{}}
	l := &protocol.AnchorLedger{}
	if err := json.Unmarshal([]byte(`{"type":"anchorLedger","url":"`+url+`"}`), l); err != nil {
		t.Fatal(err)
	}
	parts := []string{"directory"}
	for _, o := range others {
		parts = append(parts, o)
		l.Sequence = append(l.Sequence, &protocol.PartitionSyntheticLedger{Url: protocol.PartitionUrl(o)})
	}
	slices.Sort(parts)
	for _, p := range parts {
		for _, e := range []string{"-bpt", "-bpt-index", "-root", "-root-index"} {
			a.names = append(a.names, "anchor("+p+")"+e)
		}
	}
	a.names = append(a.names, "anchor-sequence", "anchor-sequence-index", "main", "main-index", "major-block", "signature", "signature-index")
	var err error
	if a.state, err = l.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	if a.json, err = l.MarshalJSON(); err != nil {
		t.Fatal(err)
	}
	for _, n := range a.names {
		a.chains[n] = &madeChain{}
	}
	for _, n := range a.names {
		if base, ok := strings.CutSuffix(n, "-index"); ok {
			a.chains[base].add(sum(url+base), nil)
			a.chains[n].add(indexEntry(0, 5), nil)
		}
	}
	for i := range 3 {
		a.chains["major-block"].add(sum("major"+strconv.Itoa(i)), nil)
	}
	return a
}

// anchored puts a state root of a partition on the chains, as an anchor that came in block here of this account's partition.
func (a *madeAnchors) anchored(part, source string, root [32]byte, there, here uint64) {
	c := a.chains["anchor("+part+")-bpt"]
	c.add(root, nil)
	a.indexed("anchor("+part+")-bpt-index", uint64(len(c.entries)-1), here)
	kind := "blockValidatorAnchor"
	if part == "directory" {
		kind = "directoryAnchor"
	}
	m := a.chains["main"]
	m.add(sum(a.url+"main"+strconv.Itoa(len(m.entries))), map[string]any{"message": map[string]any{"type": "transaction", "transaction": map[string]any{
		"body": map[string]any{"type": kind, "source": source, "minorBlockIndex": there, "stateTreeAnchor": hexOf(root)}}}})
	a.indexed("main-index", uint64(len(m.entries)-1), here)
}

// indexed keeps an index chain with one entry for each block, as the executor writes it.
func (a *madeAnchors) indexed(name string, source, block uint64) {
	x := a.chains[name]
	e := indexEntry(source, block)
	if n := len(x.entries); n > 0 {
		last, _ := bytes32(x.entries[n-1])
		if _, was, ok := indexed(last, false); ok && was == block {
			x.entries, x.values = x.entries[:n-1], x.values[:n-1]
		}
	}
	x.add(e, nil)
}

// close fixes the account's value in the state tree.
func (a *madeAnchors) close() {
	list := [][32]byte{}
	for _, n := range a.names {
		list = append(list, a.chains[n].anchor())
	}
	a.e1 = sum(a.url + "e1")
	a.e23 = pair(listOf(list), [32]byte{})
	a.v = pair(pair(sha256.Sum256(a.state), a.e1), a.e23)
}

func listOf(l [][32]byte) [32]byte { return list(l) }

type served struct {
	partition string // as a receipt names it
	block     uint64 // at which the wanted root stands
	path      []hop  // from the value's two parts to that root
}

type network struct {
	t       *testing.T
	k       *kermit
	history bool
	made    map[string]*madeAnchors
	at      map[string]served // by URL, lower case
}

// later is what happened to the state tree after the block: the present root is over the past one.
var later = hopTo(sum("later"), true)

func (n *network) source(ctx context.Context, scope string, q map[string]any) (json.RawMessage, error) {
	url := lower(scope)
	s, here := n.at[url]
	if q["queryType"] == "default" {
		if !here {
			return nil, errors.New("not found")
		}
		if o, asked := q["includeReceipt"].(map[string]any); asked {
			if !n.history {
				return nil, errors.New("no BPT history retained for block")
			}
			if o["forHeight"].(uint64) != s.block {
				return nil, errors.New("the root of another block")
			}
		}
		var account json.RawMessage
		var entries []hop
		_, past := q["includeReceipt"].(map[string]any)
		if a := n.made[url]; a != nil {
			account, entries = a.json, []hop{hopTo(a.e1, true), hopTo(a.e23, true)}
		} else {
			var in struct {
				Account json.RawMessage
				Receipt receipt
			}
			if err := json.Unmarshal(n.k.accounts[url], &in); err != nil {
				return nil, err
			}
			account = in.Account
			for _, e := range in.Receipt.Entries[:2] {
				h, err := bytes32(e.Hash)
				if err != nil {
					return nil, err
				}
				entries = append(entries, hopTo(h, e.Right))
			}
		}
		if past {
			entries = append(append(entries, s.path...), later)
		} else {
			entries = append(entries, hopTo(sum("now"), true)) // the present tree is another one
		}
		list := []map[string]any{}
		for _, e := range entries {
			list = append(list, map[string]any{"hash": strings.TrimPrefix(e.Hash, "0x"), "right": e.Right})
		}
		return json.Marshal(map[string]any{"account": account, "receipt": map[string]any{
			"anchor": hexOf(sum("the present root")), "partition": s.partition, "entries": list}})
	}
	a := n.made[url]
	if a == nil {
		return n.k.source(ctx, scope, q)
	}
	name, _ := q["name"].(string)
	if name == "" {
		records := []map[string]any{}
		for _, x := range a.names {
			records = append(records, map[string]any{"name": x, "count": len(a.chains[x].entries)})
		}
		return json.Marshal(map[string]any{"records": records})
	}
	c := a.chains[name]
	if e, ok := q["entry"].(string); ok {
		if i := slices.Index(c.entries, e); i >= 0 {
			return json.Marshal(c.record(i, false))
		}
		return nil, errors.New("not found")
	}
	r := q["range"].(map[string]any)
	out := []any{}
	for i := r["start"].(uint64); i < r["start"].(uint64)+r["count"].(uint64) && i < uint64(len(c.entries)); i++ {
		out = append(out, c.record(int(i), r["expand"].(bool)))
	}
	return json.Marshal(map[string]any{"records": out})
}

// moved makes the network for a leg of Kermit: the paying account on partition paying, everything else on partition pages. It gives the
// facts and the header that the light client would have.
// quiet is how many anchors of another partition come after the one that brought the page's root: the approver's partition is idle.
var quiet int

// fresher: after each root that an account stands under, another one of the same partition came, under which nobody has read anything.
var fresher bool

func idle(a *madeAnchors) {
	for _, n := range a.names {
		if part, ok := strings.CutSuffix(strings.TrimPrefix(n, "anchor("), ")-bpt"); ok && fresher && len(a.chains[n].entries) > 1 {
			last, _ := bytes32(a.chains[n+"-index"].entries[len(a.chains[n+"-index"].entries)-1])
			_, block, _ := indexed(last, false)
			a.anchored(part, partitionURL(part), sum("fresher "+part), 9000, block+1)
		}
	}
	for i := range quiet {
		a.anchored("bvn3", "acc://bvn-BVN3.acme", sum("noise"+strconv.Itoa(i)), uint64(100+i), uint64(6991+i))
	}
}

func moved(t *testing.T, x leg, paying, pages string, delegates ...string) (*network, Facts, Commit) {
	t.Helper()
	k := newKermit(t)
	c := commitAt(t, x.commit)
	f := x.facts(t, k, c)
	f.ChainID = "DevNet." + paying
	n := &network{t: t, k: k, history: true, made: map[string]*madeAnchors{}, at: map[string]served{}}
	block := x.commit - 1                  // of the header that the accounts are recorded under
	dnBlock, pageBlock := block-2, block+1 // heights of the other partitions, after all that Kermit recorded

	// the recorded paths lead to the recorded root, in one of the two ways
	recordedPath := func(url string) (path []hop, value [32]byte) {
		var in struct {
			Account json.RawMessage
			Receipt receipt
		}
		if err := json.Unmarshal(k.accounts[url], &in); err != nil {
			t.Fatal(url, err)
		}
		state, err := fromJSON("account", in.Account)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := encodeUnion("account", state)
		if err != nil {
			t.Fatal(err)
		}
		hashes := [][32]byte{}
		for i, e := range in.Receipt.Entries {
			h, err := bytes32(e.Hash)
			if err != nil {
				t.Fatal(err)
			}
			hashes = append(hashes, h)
			if i > 1 {
				path = append(path, hopTo(h, e.Right))
			}
		}
		return path, pair(pair(sha256.Sum256(raw), hashes[0]), hashes[1])
	}
	path, value := recordedPath(x.account)
	tagged := climb(value, accountKey(x.account), path, true) == c.AppHash
	if !tagged && climb(value, accountKey(x.account), path, false) != c.AppHash {
		t.Fatal("the recorded path leads nowhere")
	}
	pageRoot := c.AppHash
	for url := range k.accounts {
		var in struct{ Account struct{ Type, URL string } }
		if err := json.Unmarshal(k.accounts[url], &in); err != nil {
			t.Fatal(url, err)
		}
		if url == lower(x.account) || in.Account.Type != "keyPage" && in.Account.Type != "dataAccount" {
			continue
		}
		p, _ := recordedPath(url)
		on := pages
		if len(delegates) > 0 && strings.HasSuffix(url, ".acme/book/1") {
			on = delegates[0]
		}
		n.at[url] = served{partition: on, block: pageBlock, path: p}
	}

	url := func(p string) string { return partitionURL(p) + "/anchors" }
	names := []string{"BVN1", "BVN2", "BVN3"}
	others := []string{}
	for _, p := range names {
		others = append(others, lower(p))
	}
	mine := newAnchors(t, url(paying))
	if paying == "Directory" {
		mine = newAnchors(t, url(paying), others...)
	}
	switch {
	case paying == "Directory": // one step: the page's root stands on the paying partition
		mine.anchored(lower(pages), partitionURL(pages), pageRoot, pageBlock, block-3)
	case pages == "Directory": // one step, by the directory's root
		mine.anchored("directory", "acc://dn.acme", pageRoot, pageBlock, block-3)
	default: // two steps: the page's root in the directory, and the directory's root on the paying partition
		directory := newAnchors(t, url("Directory"), others...)
		for _, p := range append([]string{pages}, delegates...) {
			directory.anchored(lower(p), partitionURL(p), pageRoot, pageBlock, 6990)
		}
		idle(directory)
		directory.close()
		dnPath := []hop{hopTo(sum("beside the directory's anchors"), true)}
		dnRoot := climb(directory.v, accountKey(directory.url), dnPath, tagged)
		n.made[directory.url] = directory
		n.at[directory.url] = served{partition: "Directory", block: dnBlock, path: dnPath}
		mine.anchored("directory", "acc://dn.acme", dnRoot, dnBlock, block-3)
	}
	// an anchor that came after the block counts for nothing
	after := "directory"
	if paying == "Directory" {
		after = lower(pages)
	}
	if pages == "Directory" || paying == "Directory" || fresher {
		idle(mine)
	}
	mine.close() // the state of the block: what comes on the chains from here on is not in it
	mine.anchored(after, "acc://dn.acme", sum("a root that came too late"), 9999, block+4)

	// one tree over the paying account and the anchors account of its partition
	beside := climb(value, accountKey(x.account), path, tagged)
	accountPath := append(slices.Clone(path), hopTo(climb(mine.v, accountKey(mine.url), nil, tagged), true))
	payingRoot := climb(value, accountKey(x.account), accountPath, tagged)
	inMine := []hop{hopTo(beside, false)}
	if climb(mine.v, accountKey(mine.url), inMine, tagged) != payingRoot {
		t.Fatal("the tree of the paying partition has two roots")
	}
	n.made[mine.url] = mine
	n.at[mine.url] = served{partition: paying, block: block, path: inMine}
	n.at[lower(x.account)] = served{partition: paying, block: block, path: accountPath}

	head := Commit{Height: x.commit, ChainID: f.ChainID, AppHash: payingRoot, aunts: [4][32]byte{sum("a"), sum("b"), sum("c"), sum("d")}}
	head.Hash = madeHead(head)
	f.Headers = map[uint64][32]byte{head.Height: head.Hash}
	return n, f, head
}

// built is what Build makes over the network, which the check has to take.
func built(t *testing.T, n *network, f Facts, head Commit) (*evidence.Authority, *Approvers) {
	t.Helper()
	a, err := Build(context.Background(), n.source, f, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := evidence.Bytes(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Check(raw, f)
	if err != nil {
		t.Fatal(err)
	}
	return a, got
}

// onOnePartition is what the check says of the leg as Kermit has it, on one partition.
func onOnePartition(t *testing.T, x leg) string {
	t.Helper()
	k := newKermit(t)
	c := commitAt(t, x.commit)
	f := x.facts(t, k, c)
	a, err := Build(context.Background(), k.source, f, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := evidence.Bytes(a)
	got, err := Check(raw, f)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(got)
	return string(out)
}

// A node with history gives a past state through the past root on to the present one, not up to the past root.
func TestBuildFromANodeThatHasGoneOn(t *testing.T) {
	x := twoOfTwo
	k := newKermit(t)
	c := commitAt(t, x.commit)
	f := x.facts(t, k, c)
	source := func(ctx context.Context, scope string, q map[string]any) (json.RawMessage, error) {
		if q["queryType"] != "default" {
			return k.source(ctx, scope, q)
		}
		raw, err := k.source(ctx, scope, map[string]any{"queryType": "default", "includeReceipt": true})
		if err != nil {
			return nil, err
		}
		var in map[string]any
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		r := in["receipt"].(map[string]any)
		list := r["entries"].([]any)
		if _, past := q["includeReceipt"].(map[string]any); past {
			r["entries"] = append(list, map[string]any{"hash": hexOf(sum("later")), "right": true})
		} else {
			r["entries"] = append(list[:2:2], map[string]any{"hash": hexOf(sum("now")), "right": true}) // the present tree is another one
		}
		r["anchor"] = hexOf(sum("the present root"))
		return json.Marshal(in)
	}
	a, err := Build(context.Background(), source, f, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := evidence.Bytes(a)
	if _, err := Check(raw, f); err != nil {
		t.Fatal(err)
	}
}

func TestApproversOnAnotherPartition(t *testing.T) {
	for _, at := range []struct{ name, paying, pages string }{
		{"a block partition from a block partition", "BVN1", "BVN2"},
		{"the directory from a block partition", "BVN1", "Directory"},
		{"a block partition from the directory", "Directory", "BVN2"},
	} {
		for leg, x := range map[string]leg{"two of two": twoOfTwo, "a delegate": oneBook} {
			t.Run(at.name+", "+leg, func(t *testing.T) {
				n, f, head := moved(t, x, at.paying, at.pages)
				a, got := built(t, n, f, head)
				out, _ := json.Marshal(got)
				if want := onOnePartition(t, x); string(out) != want {
					t.Fatalf("%s, and on one partition %s", out, want)
				}
				roots := 1
				if at.paying == "BVN1" && at.pages == "BVN2" {
					roots = 2
				}
				if len(a.Roots) != roots {
					t.Fatalf("%d roots", len(a.Roots))
				}
			})
		}
	}
}

// However long the approver's partition has been idle, the anchor that brought its root is found.
func TestAnIdlePartitionIsFound(t *testing.T) {
	quiet = 1000
	defer func() { quiet = 0 }()
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	if _, got := built(t, n, f, head); got == nil {
		t.Fatal("nothing")
	}
}

// A book that signs for a page may be on a third partition.
func TestADelegateOnAThirdPartition(t *testing.T) {
	n, f, head := moved(t, oneBook, "BVN1", "BVN2", "BVN3")
	a, got := built(t, n, f, head)
	out, _ := json.Marshal(got)
	if want := onOnePartition(t, oneBook); string(out) != want || len(a.Roots) != 3 {
		t.Fatalf("%d roots, %s", len(a.Roots), out)
	}
}

// Without history the page's state under the anchored root is gone, and that is said by name.
func TestApproversOnAnotherPartitionWithoutHistory(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	n.history = false
	_, err := Build(context.Background(), n.source, f, head, nil)
	if !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "no BPT history") {
		t.Fatal(err)
	}
}

// What a node says of the block of a root is only where to look: another block gives no file.
func TestAnotherBlockForARootGivesNothing(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	for _, a := range n.made {
		for _, v := range a.chains["main"].values {
			if v != nil {
				v.(map[string]any)["message"].(map[string]any)["transaction"].(map[string]any)["body"].(map[string]any)["minorBlockIndex"] = uint64(1)
			}
		}
	}
	if _, err := Build(context.Background(), n.source, f, head, nil); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}

// A chain without an index, as major-block, may have grown since the block: its length is found by the account's hash.
func TestAChainWithoutAnIndexThatGrewSince(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	for _, a := range n.made {
		a.chains["major-block"].add(sum("came after"), nil)
	}
	built(t, n, f, head)
}

// madeHead is the hash of a made header.
func madeHead(c Commit) [32]byte {
	v := sha256.Sum256(append([]byte{0, 0x0a, 0x20}, c.AppHash[:]...))
	for i, aunt := range c.aunts {
		l, r := v, aunt
		if i == 1 || i == 3 {
			l, r = aunt, v
		}
		v = inner(l, r)
	}
	return v
}
