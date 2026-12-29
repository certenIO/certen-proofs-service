package authority

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// Finding is why a check does not hold. One that is not Refused is a thing that the evidence does not show.
type Finding struct {
	Refused bool
	Name    string
	Detail  string
}

func (f *Finding) Error() string {
	return map[bool]string{true: "refused", false: "unverifiable"}[f.Refused] + "{" + f.Name + "}: " + f.Detail
}

func refuse(name, detail string, x ...any) error {
	return &Finding{true, "authority_" + name, fmt.Sprintf(detail, x...)}
}

func unshown(name, detail string, x ...any) error {
	return &Finding{false, "authority_" + name, fmt.Sprintf(detail, x...)}
}

// Facts are what the core of the file proves.
type Facts struct {
	Core    string
	Account string   // the principal, a URL
	Tx      [32]byte // its transaction
	Raw     []byte   // the transaction's encoding
	Height  uint64   // of the header after its block
	Index   uint64   // its place on the main chain
	ChainID string   // of the consensus: network and partition
	Headers map[uint64][32]byte
	// Steps judges one path of steps from a header that the core reaches, and gives the hash of its last header.
	Steps func(steps []rules.Step, headers map[uint64][32]byte, to uint64) ([32]byte, error)
}

// Approvers is the answer.
type Approvers struct {
	Authorities []Approval `json:"authorities"`
}

// Approval is one authority, by the page that decided.
type Approval struct {
	Authority string   `json:"authority"`
	Page      string   `json:"page"`
	Version   uint64   `json:"version"`
	Threshold uint64   `json:"threshold"`
	Signers   []Signer `json:"signers"`
}

// Signer is a key, or a book that signed for the page.
type Signer struct {
	Key  string `json:"key,omitempty"`
	Type string `json:"type,omitempty"`

	Delegate  string   `json:"delegate,omitempty"`
	Page      string   `json:"page,omitempty"`
	Version   uint64   `json:"version,omitempty"`
	Threshold uint64   `json:"threshold,omitempty"`
	Signers   []Signer `json:"signers,omitempty"`
}

// networks are those of which it is known that nothing but an account has the form of one: an executor v2 from the first block on.
var networks = []string{"DevNet"}

const (
	mostAccounts = 256
	mostNodes    = 65536
	mostHops     = 255
)

// Check judges an addition by the rules of ZKEV1.md 9.6.
func Check(raw []byte, f Facts) (*Approvers, error) {
	a, err := parse(raw, f.Core)
	if err != nil {
		return nil, err
	}
	c := &checker{f: f}
	if err := c.header(a.Header); err != nil {
		return nil, err
	}
	network, partition, ok := cutLast(f.ChainID, ".")
	if !ok || !slices.Contains(networks, network) {
		return nil, unshown("state_unproven", "network %q", network)
	}
	c.network = network
	c.roots = []root{{hash: c.appHash, partition: partitionURL(partition)}}
	if err := c.open(a); err != nil {
		return nil, err
	}
	out, err := c.votes()
	if err != nil {
		return nil, err
	}
	// an account that is used uses the account whose chain holds its root, and so on back to the header's
	for i := len(c.accounts) - 1; i >= 0; i-- {
		if x := c.accounts[i]; x.used && x.root > 0 {
			c.accounts[c.roots[x.root].account].used = true
		}
	}
	for _, x := range c.accounts {
		if !x.used {
			return nil, refuse("not_needed", "%s", x.url)
		}
	}
	for k := 1; k < len(c.roots); k++ {
		if !slices.ContainsFunc(c.accounts, func(x *account) bool { return x.used && x.root == k }) {
			return nil, refuse("not_needed", "root %d", k)
		}
	}
	return out, nil
}

var (
	hash32Text  = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	hexText     = regexp.MustCompile(`^0x([0-9a-f]{2})+$`)
	decimalText = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
)

// parse reads the form of an addition, and all that can be judged without its hashes.
func parse(raw []byte, core string) (*evidence.Authority, error) {
	if _, err := canon.Parse(raw); err != nil {
		return nil, refuse("form", "%v", err)
	}
	var a evidence.Authority
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return nil, refuse("form", "%v", err)
	}
	if again, err := evidence.Bytes(&a); err != nil || !bytes.Equal(again, raw) || a.Core != core { // no key is missing, and kind and format are right
		return nil, refuse("form", "no addition of this core: %v", err)
	}
	if len(a.Accounts) > mostAccounts {
		return nil, &Finding{false, "too_large", "accounts"}
	}
	hashes := append([]string{a.Header.AppHash}, a.Header.Aunts...)
	if len(a.Header.Aunts) != 4 || !decimalText.MatchString(a.Header.Height) {
		return nil, refuse("form", "header")
	}
	nodes := 0
	for i, x := range a.Accounts {
		if x.Root < 0 || x.Root > len(a.Roots) || i > 0 && x.Root < a.Accounts[i-1].Root || !hexText.MatchString(x.State) {
			return nil, refuse("form", "account %d", i)
		}
		if len(x.Path) > mostHops {
			return nil, &Finding{false, "too_large", "path"}
		}
		hashes = append(hashes, x.E1, x.E3)
		for _, h := range x.Path {
			hashes = append(hashes, h.Hash)
		}
		for _, c := range x.Chains {
			if nodes += len(c.Nodes); nodes > mostNodes {
				return nil, &Finding{false, "too_large", "nodes"}
			}
			for _, n := range c.Nodes {
				switch {
				case n.Hash != "":
					if hashes = append(hashes, n.Hash); n.Height < 0 || n.Height > 62 {
						return nil, refuse("form", "height %d", n.Height)
					}
				case n.Data != "":
					if !hexText.MatchString(n.Data) {
						return nil, refuse("form", "data")
					}
				case !hexText.MatchString(n.Body) || !hexText.MatchString(n.Header) || n.Signature != "" && !hexText.MatchString(n.Signature):
					return nil, refuse("form", "transaction")
				}
			}
		}
	}
	for i, r := range a.Roots {
		if r.Account < 0 || r.Account >= len(a.Accounts) || a.Accounts[r.Account].Root > i {
			return nil, refuse("form", "root %d", i+1)
		}
		hashes = append(hashes, r.Hash)
	}
	for _, h := range hashes {
		if !hash32Text.MatchString(h) {
			return nil, refuse("form", "%.80q is no hash", h)
		}
	}
	return &a, nil
}

func unhex(s string) []byte { b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x")); return b }

func hashOf(s string) (h [32]byte) { copy(h[:], unhex(s)); return h }

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// partitionURL is the identity of a partition (STATEMENTS 16.2).
func partitionURL(id string) string {
	if strings.EqualFold(id, "Directory") {
		return "acc://dn.acme"
	}
	return "acc://bvn-" + lower(id) + ".acme"
}

type checker struct {
	f        Facts
	network  string
	appHash  [32]byte
	roots    []root
	accounts []*account
}

// root is a state root of a partition.
type root struct {
	hash      [32]byte
	partition string // the identity of the partition
	account   int    // whose chain holds it (from root 1 on)
}

// header fixes the app_hash: field 10 of the 14 of a header that the core or a step proves.
func (c *checker) header(h evidence.AuthorityHeader) error {
	height, err := strconv.ParseUint(h.Height, 10, 64)
	if err != nil {
		return refuse("form", "height")
	}
	want, ok := c.f.Headers[height]
	if len(h.Steps) > 0 {
		if want, err = c.f.Steps(h.Steps, c.f.Headers, height); err != nil {
			return err
		}
	} else if !ok {
		return refuse("header", "nothing in the core reaches %d", height)
	}
	c.appHash = hashOf(h.AppHash)
	v := sha256.Sum256(append([]byte{0, 0x0a, 0x20}, c.appHash[:]...))
	for i, x := range h.Aunts {
		aunt := hashOf(x)
		l, r := v, aunt
		if i == 1 || i == 3 {
			l, r = aunt, v
		}
		v = sha256.Sum256(append(append([]byte{1}, l[:]...), r[:]...))
	}
	if v != want {
		return refuse("header", "app_hash of %d", height)
	}
	return nil
}

// account is one of the file, after its place under the state root was checked.
type account struct {
	url        string
	kind       uint64
	state      one      // of a page or a data account
	index      uint64   // of a ledger
	partitions []string // that an anchors account knows
	root       int
	chains     map[string]*opened
	used       bool
}

// The lists of chains that an account may have.
var (
	fourChains = []string{"main", "main-index", "signature", "signature-index"}
	sixChains  = []string{"main", "main-index", "scratch", "scratch-index", "signature", "signature-index"}
)

// open checks every account of the file, and every other root.
func (c *checker) open(a *evidence.Authority) error {
	next := 0
	for k := 0; k <= len(a.Roots); k++ {
		if k > 0 {
			if err := c.another(k, a.Roots[k-1]); err != nil {
				return err
			}
		}
		for ; next < len(a.Accounts) && a.Accounts[next].Root == k; next++ {
			x, err := c.account(a.Accounts[next])
			if err != nil {
				return err
			}
			c.accounts = append(c.accounts, x)
		}
	}
	return nil
}

func (c *checker) account(a evidence.AuthorityAccount) (*account, error) {
	raw := unhex(a.State)
	x := &account{root: a.Root, chains: map[string]*opened{}}
	var url string
	if len(raw) > 1 && raw[0] == 1 && (raw[1] == anchorLedger || raw[1] == systemLedger) {
		var err error
		if url, x.kind, x.index, x.partitions, err = systemAccount(raw); err != nil {
			return nil, refuse("state", "account %d: %v", len(c.accounts), err)
		}
	} else {
		state, err := decodeUnion("account", raw)
		if err != nil || len(raw) == 64 {
			return nil, refuse("state", "account %d: %v", len(c.accounts), err)
		}
		x.state, x.kind, url = state, state.num("type"), state.text("url")
		if x.kind != keyPage && x.kind != dataAccount {
			return nil, refuse("state", "%s is of type %d", url, x.kind)
		}
	}
	x.url = lower(url)
	if !plainURL(url) {
		return nil, refuse("state", "account %d has no plain URL", len(c.accounts))
	}
	for _, y := range c.accounts {
		if y.root == x.root && y.url >= x.url {
			return nil, refuse("form", "the order of accounts: %s", x.url)
		}
		if y.url == x.url && x.kind != systemLedger && x.kind != anchorLedger {
			return nil, refuse("form", "%s under two roots", x.url)
		}
	}
	names := []string{}
	held := map[string]bool{}
	for _, y := range a.Chains {
		names = append(names, y.Name)
		held[y.Name] = len(y.Nodes) > 0
	}
	if !chainsKnown(x, names) {
		return nil, unshown("chains_unknown", "%s has %q", x.url, names)
	}
	users := x.kind == keyPage || x.kind == dataAccount
	for _, name := range names { // only scratch and signature of a page or data account may be empty, and then with their index
		other, isIndex := strings.CutSuffix(name, "-index")
		if !isIndex {
			other = name + "-index"
		}
		if !held[name] && !(users && (strings.HasPrefix(name, "scratch") || strings.HasPrefix(name, "signature")) && !held[other]) {
			return nil, unshown("chains_unknown", "%s has no entry on %s", x.url, name)
		}
	}
	anchors := [][32]byte{}
	for _, y := range a.Chains {
		o, err := openChain(y, users)
		if err != nil {
			return nil, refuse("chain", "%s, %s: %v", x.url, y.Name, err)
		}
		x.chains[y.Name] = o
		anchors = append(anchors, o.anchor)
	}
	for _, name := range names {
		base, index := x.chains[name], x.chains[name+"-index"]
		if index == nil || base.count == 0 {
			continue
		}
		if err := index.close(base.count); err != nil {
			return nil, refuse("chain", "%s, %s-index: %v", x.url, name, err)
		}
	}
	for _, name := range names { // an index chain that closes nothing has to read as one all the same
		if o := x.chains[name]; strings.HasSuffix(name, "-index") {
			if err := o.read(); err != nil {
				return nil, refuse("chain", "%s, %s: %v", x.url, name, err)
			}
		}
	}
	if !onTheWay(a.Path, x.url) {
		return nil, refuse("state", "the path of %s has directions that are not its own", x.url)
	}
	v := pair(pair(sha256.Sum256(raw), hashOf(a.E1)), pair(list(anchors), hashOf(a.E3)))
	if !underRoot(v, accountKey(x.url), a.Path, c.roots[a.Root].hash) {
		return nil, refuse("state", "%s is not under root %d", x.url, a.Root)
	}
	return x, nil
}

// underRoot says whether the way leads from an account's value to the root. From KourouPatch2 on the state tree hashes a tag first: a leaf is
// sha256(0xFE, key, value) and a branch sha256(0xFF, left, right). A node of one tree has 65 bytes and of the other 64, so a root that one reaches
// the other reaches only by a collision.
func underRoot(value, key [32]byte, path []evidence.AuthorityHop, want [32]byte) bool {
	up := func(v [32]byte, tag []byte) [32]byte {
		for _, h := range path {
			l, r := v, hashOf(h.Hash)
			if !h.Right {
				l, r = r, v
			}
			v = sha256.Sum256(append(append(append([]byte{}, tag...), l[:]...), r[:]...))
		}
		return v
	}
	return up(sha256.Sum256(append(append([]byte{0xfe}, key[:]...), value[:]...)), []byte{0xff}) == want || up(value, nil) == want
}

// accountKey is the place of an account in the state tree (SB B-7.1).
func accountKey(url string) [32]byte {
	zero := [32]byte{}
	return pair(sha256.Sum256(append(zero[:], "Account"...)), sha256.Sum256([]byte(strings.TrimPrefix(lower(url), "acc://"))))
}

var plain = regexp.MustCompile(`^acc://[A-Za-z0-9.-]+(?:/[A-Za-z0-9\-_.~$&+=:@]+)*$`)

func plainURL(u string) bool { return plain.MatchString(u) }

// onTheWay says whether the directions of a path can be those to the key of an account. Heights are not hashed, so this binds little alone.
func onTheWay(path []evidence.AuthorityHop, url string) bool {
	key := accountKey(url)
	height := 0
	for i := len(path) - 1; i >= 0; i-- {
		for ; height < 255 && (key[height/8]&(0x80>>(height%8)) != 0) != path[i].Right; height++ {
		}
		if height == 255 {
			return false
		}
		height++
	}
	return true
}

// opened is a chain of the file.
type opened struct {
	name   string
	count  uint64
	anchor [32]byte
	entries
}

// entries are the opened ones, and all that stand as a hash of height 0.
type entries []item

// item is one entry.
type item struct {
	at   uint64
	hash [32]byte

	message bool // of the kinds 6 and 7
	value   one  // a message or a signature
	header  one  // of a transaction
	body    one
	began   one // the signature that began it

	source, block uint64 // of an index chain

	data []byte // a message as it stands in the file
	tx   transaction
}

func (i item) isOpen() bool { return i.value != nil || i.body != nil }

// read reads the entries of an index chain: each is one, and they rise.
func (o *opened) read() error {
	for i := range o.entries {
		e := &o.entries[i]
		var ok bool
		if e.source, e.block, ok = indexed(e.hash, o.name == "root-index"); !ok {
			return fmt.Errorf("entry %d is none of an index", e.at)
		}
		if i > 0 && (o.entries[i-1].source >= e.source || o.entries[i-1].block >= e.block) {
			return fmt.Errorf("entry %d does not rise", e.at)
		}
	}
	return nil
}

// openChain folds a chain. Only a page and a data account (users) have content.
func openChain(x evidence.AuthorityChain, users bool) (*opened, error) {
	o := &opened{name: x.Name}
	var c chain
	for _, n := range x.Nodes {
		it := item{at: c.count}
		switch {
		case n.Hash != "":
			if !c.add(hashOf(n.Hash), n.Height) {
				return nil, fmt.Errorf("a subtree of height %d at %d", n.Height, it.at)
			}
			if it.hash = hashOf(n.Hash); n.Height == 0 {
				o.entries = append(o.entries, it)
			}
			continue
		case n.Data != "":
			if !users || x.Name != "signature" {
				return nil, fmt.Errorf("a message at %d", it.at)
			}
			if err := it.openMessage(unhex(n.Data)); err != nil {
				return nil, fmt.Errorf("entry %d: %w", it.at, err)
			}
		default:
			if !users || x.Name != "main" {
				return nil, fmt.Errorf("a transaction at %d", it.at)
			}
			if err := it.openTransaction(transaction{unhex(n.Header), unhex(n.Body), unhex(n.Signature)}); err != nil {
				return nil, fmt.Errorf("entry %d: %w", it.at, err)
			}
		}
		c.add(it.hash, 0)
		o.entries = append(o.entries, it)
	}
	o.count, o.anchor = c.count, c.anchor()
	return o, nil
}

func (i *item) openMessage(raw []byte) error {
	if len(raw) == 64 {
		return errors.New("64 bytes, as an inner node has")
	}
	kind, v, err := message(raw)
	i.hash, i.value, i.message, i.data = sha256.Sum256(raw), v, kind == "message", raw
	return err
}

func (i *item) openTransaction(t transaction) (err error) {
	// Accumulate puts one zero byte after a header or a body of exactly 64 bytes in a transaction that it makes itself, and hashes the 65.
	if i.header, err = inTransaction(t.header, func(b []byte) (one, error) { return decode("header", b) }); err != nil {
		return err
	}
	if i.header.text("principal") == "" {
		return errors.New("no principal")
	}
	if i.body, err = inTransaction(t.body, decodeBody); err != nil {
		return err
	}
	if len(t.signature) > 0 {
		if i.body.num("type") != updateKey {
			return errors.New("a signature beside a transaction that needs none")
		}
		if i.began, err = decodeUnion("signature", t.signature); err != nil {
			return err
		}
	}
	i.hash, i.tx = t.hash(), t
	return nil
}

func inTransaction(raw []byte, read func([]byte) (one, error)) (one, error) {
	x, err := read(raw)
	if err != nil && len(raw) == 65 && raw[64] == 0 {
		return read(raw[:64])
	}
	return x, err
}

const updateKey = 22

// close checks an index chain against the chain it belongs to: its first and last entry are there, and they rise and end where the chain ends.
func (o *opened) close(base uint64) error {
	if err := o.read(); err != nil {
		return err
	}
	if len(o.entries) == 0 || o.entries[0].at != 0 || o.entries[len(o.entries)-1].at != o.count-1 {
		return fmt.Errorf("its first or last entry is not shown")
	}
	if last := o.entries[len(o.entries)-1].source; last != base-1 {
		return fmt.Errorf("it ends at %d, and the chain has %d", last, base)
	}
	return nil
}

// blockOf is the block in which entry i of the chain of this index came.
func (o *opened) blockOf(i uint64) (uint64, error) {
	for k, e := range o.entries {
		if e.source < i {
			continue
		}
		if e.at > 0 && (k == 0 || o.entries[k-1].at != e.at-1) {
			break
		}
		return e.block, nil
	}
	return 0, unshown("bytes_missing", "the block of entry %d is not shown by %s", i, o.name)
}

// entry is the one at a place, when it is there by itself.
func (o *opened) entry(at uint64) (item, bool) {
	k, ok := slices.BinarySearchFunc(o.entries, at, func(e item, at uint64) int {
		switch {
		case e.at < at:
			return -1
		case e.at > at:
			return 1
		}
		return 0
	})
	if !ok {
		return item{}, false
	}
	return o.entries[k], true
}

// find gives the account of a URL.
func (c *checker) find(url string) *account {
	for _, x := range c.accounts {
		if x.url == lower(url) && x.kind != systemLedger && x.kind != anchorLedger {
			x.used = true
			return x
		}
	}
	return nil
}

// Types of accounts, by number.
const (
	anchorLedger = 1
	keyPage      = 9
	dataAccount  = 11
	systemLedger = 14
	liteIdentity = 15
)

// txOf opens a transaction's id.
func txOf(id string) (h [32]byte, account string) {
	s, account, _ := strings.Cut(strings.TrimPrefix(id, "acc://"), "@")
	copy(h[:], unhex(s))
	return h, "acc://" + account
}

// votes finds the authorities that voted, on the chain of the principal.
func (c *checker) votes() (*Approvers, error) {
	x := c.find(c.f.Account)
	if x == nil || x.kind != dataAccount {
		return nil, refuse("state", "the principal %s is not there", c.f.Account)
	}
	index := x.chains["signature-index"]
	last, found := uint64(0), false
	for _, e := range index.entries {
		if e.block == c.f.Height-1 {
			last, found = e.source, true
		}
	}
	if !found {
		return nil, refuse("block", "%s has no signature in block %d", x.url, c.f.Height-1)
	}
	if e, ok := x.chains["main"].entry(c.f.Index); !ok || e.hash != c.f.Tx {
		return nil, refuse("transaction", "entry %d of %s", c.f.Index, x.url)
	}
	signatures := x.chains["signature"]
	start, found := uint64(0), false
	for _, e := range signatures.entries {
		if !found && e.at <= last && e.message && e.value.num("type") == creditPayment && e.value["initiator"] == true && c.isTx(e.value.text("txID")) {
			start, found = e.at, true
		}
	}
	if !found {
		return nil, refuse("start", "no payment that began the transaction is shown")
	}
	var list []one
	voted := false
	for at := start; at <= last; at++ {
		e, ok := signatures.entry(at)
		if !ok || !e.isOpen() {
			return nil, unshown("bytes_missing", "entry %d on the signature chain of %s", at, x.url)
		}
		if e.message {
			continue
		}
		if e.value.num("type") != authorityVote {
			return nil, refuse("chain", "entry %d on the signature chain of %s is no vote", at, x.url)
		}
		if !c.isTx(e.value.text("txID")) || len(e.value.list("delegator")) > 0 {
			continue
		}
		if voted = true; e.value.num("vote") != 0 {
			continue
		}
		for _, y := range list {
			if strings.EqualFold(y.text("authority"), e.value.text("authority")) {
				return nil, refuse("twice", "%s", y.text("authority"))
			}
		}
		list = append(list, e.value)
	}
	if !voted {
		return nil, refuse("missing", "no authority voted")
	}
	if len(list) == 0 { // an account whose authorities are all disabled runs a transaction after a vote of any kind
		return nil, unshown("none_accepted", "authorities voted, and none accepted")
	}
	slices.SortFunc(list, func(a, b one) int { return strings.Compare(lower(a.text("authority")), lower(b.text("authority"))) })
	out := &Approvers{}
	for _, v := range list {
		s, err := c.page(v, nil, 0)
		if err != nil {
			return nil, err
		}
		out.Authorities = append(out.Authorities, Approval{s.Delegate, s.Page, s.Version, s.Threshold, s.Signers})
	}
	return out, nil
}

// isTx says whether an id is that of the transaction: its hash and its principal.
func (c *checker) isTx(id string) bool {
	return strings.EqualFold(id, fmt.Sprintf("acc://%x@%s", c.f.Tx, strings.TrimPrefix(lower(c.f.Account), "acc://")))
}

const creditPayment = 7
