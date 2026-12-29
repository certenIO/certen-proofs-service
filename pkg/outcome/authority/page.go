package authority

import (
	"slices"
	"strconv"
	"strings"
)

// spec is an entry of a key page.
type spec struct {
	key      string // the hash, as it stands on the page
	delegate string // a book, in lower case
}

// page is what of a key page counts for votes.
type page struct {
	block                             uint64 // since when
	version, accept, reject, response uint64
	specs                             []spec
}

func specOf(x one, key string) spec {
	return spec{string(x.bytes(key)), lower(x.text("delegate"))}
}

// bookOf cuts the number off a page's URL.
func bookOf(url string) (book string, number uint64, ok bool) {
	i := strings.LastIndex(url, "/")
	n, err := strconv.ParseUint(url[i+1:], 10, 63)
	if i <= len("acc://") || err != nil || n == 0 || strconv.FormatUint(n, 10) != url[i+1:] {
		return url, 0, false
	}
	return url[:i], n, true
}

// find looks for an entry as Accumulate does: by its key, and only when there is none, by its delegate.
func (p *page) find(s spec) int {
	if s.key != "" {
		if i := slices.IndexFunc(p.specs, func(x spec) bool { return x.key == s.key }); i >= 0 {
			return i
		}
	}
	if s.delegate == "" {
		return -1
	}
	book, _, _ := bookOf(s.delegate)
	return slices.IndexFunc(p.specs, func(x spec) bool { return x.delegate == book })
}

func (p *page) clone() *page {
	q := *p
	q.specs = slices.Clone(p.specs)
	return &q
}

// replace puts a new entry in the place of an old one.
func (p *page) replace(old, by spec, keepDelegate bool) bool {
	i := p.find(old)
	if i < 0 || by == (spec{}) {
		return false
	}
	if j := p.find(by); j >= 0 && j != i {
		return false
	}
	if keepDelegate && by.delegate == "" {
		by.delegate = p.specs[i].delegate
	}
	p.specs[i] = by
	return true
}

// apply does one operation of an updateKeyPage. False: Accumulate would have refused it.
func (p *page) apply(op one, number uint64) bool {
	entry := func(name string) spec { x, _ := op[name].(one); return specOf(x, "keyHash") }
	n, all := op.num("threshold"), uint64(len(p.specs))
	switch op.num("type") {
	case 1:
		return entry("oldEntry") != (spec{}) && p.replace(entry("oldEntry"), entry("newEntry"), false)
	case 2:
		i := p.find(entry("entry"))
		if i < 0 || all == 1 && number == 1 {
			return false
		}
		p.specs = slices.Delete(p.specs, i, i+1)
		p.accept, p.reject, p.response = min(p.accept, all-1), min(p.reject, all-1), min(p.response, all-1)
	case 3:
		s := entry("entry")
		if s == (spec{}) || p.find(s) >= 0 {
			return false
		}
		p.specs = append(p.specs, s)
	case 4:
		p.accept = n
		return n > 0 && n <= all
	case 6:
		p.reject = n
		return n < all
	case 7:
		p.response = n
		return n < all
	}
	return true
}

// ofState reads a page's state.
func ofState(x one) *page {
	p := &page{version: x.num("version"), accept: x.num("acceptThreshold"), reject: x.num("rejectThreshold"), response: x.num("responseThreshold")}
	for _, k := range x.list("keys") {
		p.specs = append(p.specs, specOf(k.(one), "publicKeyHash"))
	}
	return p
}

func (p *page) like(q *page) bool {
	sorted := func(s []spec) []spec {
		s = slices.Clone(s)
		slices.SortFunc(s, func(a, b spec) int { return strings.Compare(a.key+"\x00"+a.delegate, b.key+"\x00"+b.delegate) })
		return s
	}
	return p.version == q.version && p.accept == q.accept && p.reject == q.reject && p.response == q.response && slices.Equal(sorted(p.specs), sorted(q.specs))
}

// history replays the main chain of a page from its beginning to the state that is proven.
func (x *account) history() ([]*page, error) {
	main, index := x.chains["main"], x.chains["main-index"]
	if uint64(len(main.entries)) != main.count || uint64(len(index.entries)) != index.count {
		return nil, unshown("history_missing", "%s is not shown from its beginning", x.url)
	}
	_, number, _ := bookOf(x.url)
	var states []*page
	raising := -1 // from this entry on an updateKey raises the version (KourouPatch1)
	for i, e := range main.entries {
		if e.body == nil {
			return nil, unshown("history_missing", "entry %d of %s", i, x.url)
		}
		block, err := index.blockOf(e.at)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			p, err := x.creation(e)
			if err != nil {
				return nil, err
			}
			p.block = block
			states = append(states, p)
			if raising, err = x.firstRaising(p.version); err != nil {
				return nil, err
			}
			continue
		}
		p := states[len(states)-1].clone()
		p.block = block
		switch t := e.body.num("type"); t {
		case 15, 22:
			if lower(e.header.text("principal")) != x.url {
				return nil, refuse("history", "entry %d of %s is for another page", i, x.url)
			}
			if t == 15 {
				for k, op := range e.body.list("operation") {
					if !p.apply(op.(one), number) {
						return nil, refuse("history", "entry %d of %s, operation %d", i, x.url, k)
					}
				}
				p.version++
			} else if err := x.updateKey(p, e); err != nil {
				return nil, err
			} else if raising >= 0 && i >= raising {
				p.version++
			}
			states = append(states, p)
		case 17, 52: // credits
		default:
			return nil, unshown("history_missing", "entry %d of %s is of type %d", i, x.url, t)
		}
	}
	for _, p := range states {
		seen := map[string]bool{}
		for _, s := range p.specs {
			if s.key != "" && seen[s.key] {
				return nil, unshown("key_twice", "%s has one key in two entries", x.url)
			}
			seen[s.key] = s.key != ""
		}
	}
	if !states[len(states)-1].like(ofState(x.state)) {
		return nil, refuse("history", "the changes of %s do not lead to its state", x.url)
	}
	return states, nil
}

// firstRaising finds the first updateKey that raised the version. The file does not say from which entry on they did: the proven version does, as the
// last n of them did, n being what the creation and the updateKeyPages do not account for.
func (x *account) firstRaising(made uint64) (int, error) {
	main, index := x.chains["main"], x.chains["main-index"]
	var keys []int
	pages := uint64(0)
	for i, e := range main.entries {
		if e.body == nil {
			return -1, unshown("history_missing", "entry %d of %s", i, x.url)
		}
		switch e.body.num("type") {
		case 15:
			pages++
		case updateKey:
			keys = append(keys, i)
		}
	}
	now := x.state.num("version")
	if now < made+pages {
		return -1, refuse("history", "%s has fewer versions than it was changed", x.url)
	}
	n := now - made - pages
	if n == 0 || n > uint64(len(keys)) {
		return -1, nil // none raised it; more than there are, the end does not fit
	}
	at := len(keys) - int(n)
	if at > 0 {
		before, err := index.blockOf(main.entries[keys[at-1]].at)
		if err != nil {
			return -1, err
		}
		after, err := index.blockOf(main.entries[keys[at]].at)
		if err != nil {
			return -1, err
		}
		if before == after {
			return -1, refuse("history", "two updateKeys of %s in block %d, of which only one raised its version", x.url, after)
		}
	}
	return keys[at], nil
}

// creation is the page as the first transaction made it.
func (x *account) creation(e item) (*page, error) {
	p := &page{version: 1, accept: 1}
	key := func(name string) { p.specs = []spec{{key: string(e.body.bytes(name))}} }
	book, number, _ := bookOf(x.url)
	switch t := e.body.num("type"); t {
	case 1:
		if key("keyHash"); lower(e.body.text("keyBookUrl")) != book || number != 1 {
			return nil, refuse("history", "%s was not made by its first entry", x.url)
		}
	case 13:
		p.accept = 0 // the executor leaves it unset
		if key("publicKeyHash"); lower(e.body.text("url")) != book || number != 1 {
			return nil, refuse("history", "%s was not made by its first entry", x.url)
		}
	case 12:
		if lower(e.header.text("principal")) != book {
			return nil, refuse("history", "%s was not made by its first entry", x.url)
		}
		for _, k := range e.body.list("keys") {
			x := specOf(k.(one), "keyHash")
			x.delegate = "" // the executor takes the hashes only
			p.specs = append(p.specs, x)
		}
	case 49:
		for _, a := range e.body.list("accounts") {
			if a := a.(one); a.num("type") == keyPage && lower(a.text("url")) == x.url {
				return ofState(a), nil
			}
		}
		return nil, refuse("history", "%s was not made by its first entry", x.url)
	default:
		return nil, unshown("history_missing", "%s begins with a transaction of type %d", x.url, t)
	}
	return p, nil
}

// updateKey gives the one who began the transaction another key.
func (x *account) updateKey(p *page, e item) error {
	if e.began == nil {
		return unshown("history_missing", "who began entry %d of %s", e.at, x.url)
	}
	h, ok := beginning(e.began)
	initiator := e.header.hash("initiator")
	inner, _, isKey := unwrap(e.began)
	if !isKey || metadata(e.began) != initiator && (!ok || h != initiator) {
		return refuse("history", "another signature than the one that began entry %d of %s", e.at, x.url)
	}
	signer := lower(inner.text("signer"))
	old := spec{delegate: signer}
	if signer == x.url {
		old = spec{key: string(keyHash(inner.num("type"), inner.bytes("publicKey")))}
		if old.key == "" {
			return refuse("history", "a key without a hash")
		}
	}
	if !p.replace(old, spec{key: string(e.body.bytes("newKeyHash"))}, true) {
		return refuse("history", "entry %d of %s", e.at, x.url)
	}
	return nil
}

// ballot is one vote on a page for the transaction.
type ballot struct {
	who    spec
	vote   uint64
	signer Signer
	by     one // the vote of a delegate
	on     *page
	entry  int
}

// page judges the vote of an authority, or of a delegate, by the page that decided it. way is the pages that its book signs for.
func (c *checker) page(vote one, way []string, depth int) (s Signer, err error) {
	book, url := vote.text("authority"), vote.text("origin")
	s = Signer{Delegate: book, Page: url}
	if len(way) > deepest || depth > deepest {
		return s, refuse("page", "more than %d delegations", deepest)
	}
	if b, _, ok := bookOf(url); !ok || !strings.EqualFold(b, book) {
		return s, refuse("page", "%s is no page of %s", url, book)
	}
	x := c.find(url)
	if x == nil {
		return s, unshown("bytes_missing", "the account %s", url)
	}
	if x.kind != keyPage {
		return s, refuse("page", "%s is of type %d", url, x.kind)
	}
	states, err := x.history()
	if err != nil {
		return s, err
	}
	run, err := x.run(vote.text("cause"))
	if err != nil {
		return s, err
	}
	set, p, err := c.tally(x, states, run, way)
	if err != nil {
		return s, err
	}
	s.Version, s.Threshold = p.version, max(p.accept, 1)
	for _, b := range set {
		if b.vote != 0 {
			continue
		}
		if b.by != nil {
			if b.signer, err = c.page(b.by, b.by.texts("delegator"), depth+1); err != nil {
				return s, err
			}
		}
		s.Signers = append(s.Signers, b.signer)
	}
	return s, nil
}

// tally counts the votes of a run of entries like the executor: the set is emptied by a new version of the page and by each decision, and a vote
// belongs to the number of its entry on the page, by whichever of key and delegate it came. At the last entry it has to say accept.
func (c *checker) tally(x *account, states []*page, run entries, way []string) (set []ballot, at *page, err error) {
	var sure bool // the pages of the set are one, and no updateKey in a block leaves open which
	for i, e := range run {
		last := i == len(run)-1
		b, ok, err := c.ballot(x, e, way)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			if last {
				return nil, nil, refuse("cause", "what decided on %s is no vote for the transaction", x.url)
			}
			continue
		}
		block, err := x.chains["signature-index"].blockOf(e.at)
		if err != nil {
			return nil, nil, err
		}
		on, only, err := held(states, block, b, e.value, x.url)
		if err != nil {
			return nil, nil, err
		}
		if len(set) > 0 && set[0].on.version != on.version {
			set = nil
		}
		if len(set) > 0 && (!sure || !only || slices.ContainsFunc(set, func(o ballot) bool { return o.on != on })) {
			return nil, nil, unshown("key_replaced", "an updateKey of %s stands between two votes, or may stand there, and it can move the entries", x.url)
		}
		b.on, b.entry, sure = on, slices.IndexFunc(on.specs, b.who.is), only
		set = append(slices.DeleteFunc(set, func(o ballot) bool { return o.entry == b.entry }), b)
		done, accepted := decided(on, set)
		if !last {
			if done {
				set = nil
			}
			continue
		}
		if !done || !accepted { // what empties a set besides is not seen here, so a count that does not come out says nothing against the file
			return nil, nil, unshown("threshold", "the %d votes that are shown for %s do not accept at the one that decided", len(set), x.url)
		}
		at = on
	}
	return set, at, nil
}

// is says whether an entry of a page is the one that this vote needs.
func (who spec) is(x spec) bool {
	return who.key != "" && x.key == who.key || who.key == "" && x.delegate == who.delegate
}

// run is the opened entries of the signature chain that end at the one that decided.
func (x *account) run(cause string) (entries, error) {
	hash, _ := txOf(cause)
	chain := x.chains["signature"]
	all := chain.entries
	i := slices.IndexFunc(all, func(e item) bool { return e.hash == hash })
	if i < 0 && uint64(len(all)) == chain.count {
		return nil, unshown("cause_elsewhere", "%s is not on %s", cause, x.url)
	}
	if i < 0 || !all[i].isOpen() {
		return nil, unshown("bytes_missing", "%s on %s", cause, x.url)
	}
	first := i
	for first > 0 && all[first-1].isOpen() && all[first-1].at == all[first].at-1 {
		first--
	}
	return all[first : i+1], nil
}

// ballot says whether an entry of a page's signature chain is a vote for the transaction by this way.
func (c *checker) ballot(x *account, e item, way []string) (b ballot, ok bool, err error) {
	if e.message {
		return b, false, nil
	}
	v := e.value
	if v.num("type") == authorityVote {
		if !c.isTx(v.text("txID")) || v.num("vote") > 2 || !sameURLs(v.texts("delegator"), append([]string{x.url}, way...)) {
			return b, false, nil
		}
		return ballot{who: spec{delegate: lower(v.text("authority"))}, vote: v.num("vote"), by: v}, true, nil
	}
	inner, its, ok := unwrap(v)
	if !ok { // a delegated signature around something else than a key's, or delegated too often: the SDK refuses the chain
		return b, false, refuse("chain", "entry %d on the signature chain of %s is no signature of a key", e.at, x.url)
	}
	if !x.signs(inner.text("signer")) || !sameURLs(its, way) || inner.num("vote") > 2 {
		return b, false, nil
	}
	switch verify(v, c.f.Tx, c.f.Raw, c.network) {
	case invalid: // over another transaction
		return b, false, nil
	case older:
		return b, false, unshown("vote_unsigned", "entry %d of %s: the key signed the transaction, and not its vote", e.at, x.url)
	}
	t := inner.num("type")
	key := keyHash(t, inner.bytes("publicKey"))
	if len(key) == 0 {
		return b, false, refuse("key", "a key without a hash")
	}
	return ballot{who: spec{key: string(key)}, vote: inner.num("vote"), signer: Signer{Key: "0x" + hexed(key), Type: typeName(t)}}, true, nil
}

// signs says whether a signature that names a signer is one of this account.
func (x *account) signs(signer string) bool { return lower(signer) == x.url }

func sameURLs(a, b []string) bool { return slices.EqualFunc(a, b, strings.EqualFold) }

// held is the page as it was when a vote came. only: there was one state it could be.
func held(states []*page, block uint64, b ballot, v one, url string) (at *page, only bool, err error) {
	var during []*page
	for _, p := range states {
		switch {
		case p.block < block:
			during = []*page{p}
		case p.block == block:
			during = append(during, p)
		}
	}
	if b.by == nil {
		inner, _, _ := unwrap(v)
		version := inner.num("signerVersion")
		if during = slices.DeleteFunc(during, func(p *page) bool { return p.version != version }); len(during) == 0 {
			return nil, false, refuse("version", "%s had no version %d in block %d", url, version, block)
		}
	}
	if during = slices.DeleteFunc(during, func(p *page) bool { return !slices.ContainsFunc(p.specs, b.who.is) }); len(during) == 0 {
		return nil, false, refuse("key", "%s had no such entry in block %d", url, block)
	}
	if during[0].version != during[len(during)-1].version {
		return nil, false, unshown("order", "%s changed in block %d, in which a delegate voted", url, block)
	}
	return during[len(during)-1], len(during) == 1, nil
}

// decided counts as Accumulate does.
func decided(p *page, set []ballot) (done, accepted bool) {
	var accept, reject uint64
	for _, b := range set {
		switch b.vote {
		case 0:
			accept++
		case 1:
			reject++
		}
	}
	all, entries := uint64(len(set)), uint64(len(p.specs))
	needs := max(p.accept, 1)
	against := p.reject
	if against == 0 {
		against = needs
	}
	switch {
	case all < p.response:
		return false, false
	case accept >= needs:
		return true, true
	case reject >= against:
		return true, false
	}
	open := entries - min(all, entries)
	return accept+open < needs && reject+open < against, false
}
