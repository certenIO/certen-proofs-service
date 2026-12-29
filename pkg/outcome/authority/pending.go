package authority

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gitlab.com/accumulatenetwork/accumulate/pkg/types/encoding"
	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
)

// The last of the four parts of an account's hash is what is pending on it: a Merkle hash (hashPending of Accumulate's database observer) over, for each
// pending transaction in the order of the hashes, its id and what the account holds for it: the payments, the votes of authorities and the active
// signatures. A key page holds, after its own ones, what it has for each that is pending on its book. The file carries this part as e3 and says
// nothing about it. Here it is made again as it was at the block of the root. A node shows what is pending now, so what came after the block is taken
// away, by the signature chain, and what ended since is put back. The proven state says whether the outcome is right, so nothing here is believed.

const (
	mostPending = 400  // transactions looked at for one account; each is a question
	mostSince   = 1000 // entries of the signature chain since the block
	pendingPage = 50
	suggestion  = 3 // a vote that counts for nothing
)

// pendingList is what an account's answer says of it.
type pendingList struct {
	Records []struct{ Value string }
	Total   uint64
}

// whole gives the transactions; false when the answer does not list all.
func (p *pendingList) whole() ([]string, bool) {
	if p == nil || uint64(len(p.Records)) != p.Total {
		return nil, false
	}
	return p.ids(), true
}

func (p *pendingList) ids() (out []string) {
	for _, r := range p.Records {
		out = append(out, r.Value)
	}
	return out
}

// pending finds the hash of what was pending on an account; fits says whether it is that of the proven state.
func (d *draft) pending(ctx context.Context, fits func([32]byte) bool) (e3 [32]byte, err error) {
	since, touched, err := d.since(ctx)
	if err != nil {
		return e3, err
	}
	own, ownNow, err := d.b.listed(ctx, d, d.url, touched)
	if err != nil {
		return e3, err
	}
	var book, bookNow []string
	if d.kind == keyPage {
		name, _, _ := bookOf(d.url)
		if book, bookNow, err = d.b.listed(ctx, d, name, touched); err != nil {
			return e3, err
		}
	}
	if n := len(own) + len(book); n > mostPending {
		return e3, fmt.Errorf("%d transactions are pending on the account, and %d are looked at at most", n, mostPending)
	}
	held := map[string]holding{}
	for _, id := range slices.Concat(own, book) {
		if _, ok := held[id]; ok {
			continue
		}
		if held[id], err = d.holds(ctx, id, since); err != nil {
			return e3, fmt.Errorf("%s: %w", id, err)
		}
	}
	// The node marks the signatures that count now, and that holds for the block when nothing came for the transaction since. It does not when it was on
	// the book's list, went from it and came again, which only another page's chain says: so all are counted if that does not fit.
	for _, count := range []bool{false, true} {
		leaves := [][32]byte{}
		for k, l := range [][]string{own, book} {
			now := [][]string{ownNow, bookNow}[k]
			for _, id := range l {
				if k == 0 {
					x, err := url.ParseTxID(id)
					if err != nil {
						return e3, err
					}
					leaves = append(leaves, pair(x.Hash(), x.Account().Hash32()))
				}
				h := held[id]
				more, err := d.leaves(ctx, h, !count && !h.later && slices.Contains(now, id))
				if err != nil {
					return e3, fmt.Errorf("%s: %w", id, err)
				}
				leaves = append(leaves, more...)
			}
		}
		if e3 = [32]byte{}; len(leaves) > 0 {
			e3 = list(leaves)
		}
		if fits(e3) {
			return e3, nil
		}
	}
	return e3, fmt.Errorf("%w (%d on the account, %d on its book)", errPending, len(own), len(book))
}

// since gives the entries that came to the signature chain after the block, and the transactions that they are for.
func (d *draft) since(ctx context.Context) (map[[32]byte]bool, []string, error) {
	out, touched := map[[32]byte]bool{}, []string{}
	s := d.series("signature")
	if s == nil || s.now <= s.count {
		return out, nil, nil
	}
	if s.now-s.count > mostSince {
		return nil, nil, fmt.Errorf("%d signatures came to the account since the block: too many to know what was pending", s.now-s.count)
	}
	if err := s.read(ctx, s.count, s.now, true); err != nil {
		return nil, nil, err
	}
	for i := s.count; i < s.now; i++ {
		k := s.known[i]
		out[k.hash] = true
		var v struct {
			Message struct {
				TxID      string
				Signature struct{ TxID string }
			}
		}
		if json.Unmarshal(k.value, &v) == nil {
			touched = append(touched, v.Message.TxID, v.Message.Signature.TxID)
		}
	}
	return out, touched, nil
}

// listed gives what was pending on an account (that of the draft, or a page's book) at the block of the draft, in the order of Accumulate, and what is
// pending on it now. An answer that was given for the draft's root has the list itself; else what ended since is among those that were touched since.
func (b *builder) listed(ctx context.Context, d *draft, of string, touched []string) (then, now []string, err error) {
	for from := uint64(0); ; {
		raw, err := b.s(ctx, of, map[string]any{"queryType": "pending", "range": map[string]any{"start": from, "count": uint64(pendingPage)}})
		if err != nil {
			return nil, nil, err
		}
		var l pendingList
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, nil, err
		}
		if l.Total > mostPending {
			return nil, nil, fmt.Errorf("%d transactions are pending on %s, and %d are looked at at most", l.Total, of, mostPending)
		}
		now = append(now, l.ids()...)
		if from += uint64(len(l.Records)); from >= l.Total || len(l.Records) == 0 {
			break
		}
	}
	list := d.listing
	if of != d.url {
		list = b.listing(ctx, d, of)
	}
	if ids, ok := list.whole(); ok {
		return ordered(ids), now, nil
	}
	all := slices.Concat(now, touched)
	if list != nil {
		all = append(all, list.ids()...)
	}
	for _, id := range ordered(all) {
		was := true
		if of == d.url {
			if was, err = d.waited(ctx, id); err != nil {
				return nil, nil, err
			}
		}
		if was {
			then = append(then, id)
		}
	}
	return then, now, nil
}

// listing is a book's list under the root of a page's draft, when it was kept.
func (b *builder) listing(ctx context.Context, d *draft, book string) *pendingList {
	var x answer
	if b.kept == nil || json.Unmarshal(b.kept.State(ctx, lower(book), d.at.hash), &x) != nil || len(x.Receipt.Entries) < 2 {
		return nil
	}
	y := &draft{account: account{url: lower(book)}}
	if y.decode(x.Account) != nil {
		return nil
	}
	if ok, err := y.reaches(x.Receipt, d.at.hash); !ok || err != nil {
		return nil // of another state
	}
	return x.Pending
}

// waited says whether a transaction that was touched since the block, or is pending now, was pending on the draft's own account at the block: it had begun.
// One that had ended is not among them, since nothing comes to an account's chain for it any more.
func (d *draft) waited(ctx context.Context, id string) (bool, error) {
	since, _, err := d.since(ctx)
	if err != nil {
		return false, err
	}
	l, err := d.holds(ctx, id, since)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(l.list, func(h item) bool {
		return h.message && h.value.num("type") == creditPayment && h.value["initiator"] == true
	}), nil
}

// ordered sorts ids as Accumulate keeps them, each once.
func ordered(ids []string) []string {
	var out []string
	for _, id := range ids {
		if strings.Contains(id, "@") {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, func(x, y string) int {
		a, of := txOf(x)
		b, other := txOf(y)
		return cmp.Or(bytes.Compare(a[:], b[:]), strings.Compare(lower(of), lower(other)))
	})
	return slices.CompactFunc(out, func(x, y string) bool { return lower(x) == lower(y) })
}

// holding is what an account got for a transaction up to the block.
type holding struct {
	list  []item
	marks []bool // the node says that it counts now
	later bool   // more came since the block
}

// holds reads what an account got for a transaction, in the order in which it came.
func (d *draft) holds(ctx context.Context, id string, since map[[32]byte]bool) (out holding, err error) {
	raw := d.b.asked[id]
	if raw == nil {
		if raw, err = d.b.s(ctx, id, map[string]any{"queryType": "default"}); err != nil {
			return out, err
		}
		if d.b.asked == nil {
			d.b.asked = map[string]json.RawMessage{}
		}
		d.b.asked[id] = raw
	}
	var in struct {
		Signatures struct {
			Records []struct {
				Account    struct{ URL string }
				Signatures struct {
					Records []struct {
						ID         string
						Historical bool
						Message    json.RawMessage
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return out, err
	}
	for _, r := range in.Signatures.Records {
		if lower(r.Account.URL) != d.url {
			continue
		}
		for _, m := range r.Signatures.Records {
			hash, _ := txOf(m.ID)
			if since[hash] {
				out.later = true
				continue
			}
			var t struct{ Type string }
			if json.Unmarshal(m.Message, &t) != nil || t.Type != "signature" && t.Type != "creditPayment" {
				continue // it is no part of the hash
			}
			b, err := messageBytes(m.Message)
			if err != nil {
				return out, err
			}
			h := item{hash: hash}
			if err := h.openMessage(b); err != nil {
				return out, err
			}
			h.hash = hash
			out.list, out.marks = append(out.list, h), append(out.marks, !m.Historical)
		}
	}
	return out, nil
}

// leaves are what an account holds for one transaction: the payments by their hashes, the votes by the authorities, the signatures by the places of
// their keys on the page. Which signatures count is found as Accumulate does it, one after the other, or taken from the node's marks.
func (d *draft) leaves(ctx context.Context, held holding, marked bool) (out [][32]byte, err error) {
	type vote struct {
		by   string
		leaf [32]byte
	}
	type signed struct {
		key  uint64
		path []string
		hash [32]byte
		vote uint64
	}
	var votes []vote
	var set []signed
	version := uint64(0)
	for i, h := range held.list {
		v := h.value
		if h.message {
			out = append(out, h.hash)
			continue
		}
		if v.num("type") == authorityVote && len(v.list("delegator")) == 0 {
			leaf, err := entryHash(func(w *encoding.Writer) error { return writeURLs(w, 1, v.text("authority")) }, 2, h.hash)
			if err != nil {
				return nil, err
			}
			votes = append(votes, vote{lower(v.text("authority")), leaf})
			continue
		}
		if marked && !held.marks[i] {
			continue
		}
		s := signed{hash: h.hash}
		var who spec
		of := uint64(0)
		if v.num("type") == authorityVote {
			if s.path = v.texts("delegator"); lower(s.path[0]) != d.url {
				return nil, fmt.Errorf("a vote for %.80q", s.path[0])
			}
			s.path, who, s.vote = s.path[1:], spec{delegate: lower(v.text("authority"))}, v.num("vote")
			if of, err = d.versionAt(ctx, h.hash); err != nil {
				return nil, err
			}
		} else {
			inner, way, ok := unwrap(v)
			if !ok || !d.signs(inner.text("signer")) {
				return nil, errors.New("a signature for another account")
			}
			if inner.num("vote") == suggestion {
				continue
			}
			s.path, of = way, inner.num("signerVersion")
			who, s.vote = spec{key: string(keyHash(inner.num("type"), inner.bytes("publicKey")))}, inner.num("vote")
		}
		p, err := d.pageOf(of)
		if err != nil {
			return nil, err
		}
		if s.key, err = placeOf(who, p); err != nil {
			return nil, err
		}
		if of > version { // the first under a newer page puts the older ones out
			version, set = of, nil
		}
		same := func(x signed) bool { return x.key == s.key && sameURLs(x.path, s.path) }
		if i := slices.IndexFunc(set, same); i >= 0 {
			set[i] = s
		} else {
			set = append(set, s)
		}
		if marked || p == nil {
			continue
		}
		var votes []ballot
		for _, x := range set {
			if sameURLs(x.path, s.path) {
				votes = append(votes, ballot{vote: x.vote})
			}
		}
		if done, _ := decided(p, votes); done {
			set = nil // the authority has voted, and that puts all out; one that comes after it begins anew
		}
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	slices.SortStableFunc(votes, func(a, b vote) int { return strings.Compare(a.by, b.by) })
	for _, v := range votes {
		out = append(out, v.leaf)
	}
	slices.SortFunc(set, func(a, b signed) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(len(a.path), len(b.path)),
			slices.CompareFunc(a.path, b.path, func(x, y string) int { return strings.Compare(lower(x), lower(y)) }))
	})
	for _, s := range set {
		leaf, err := entryHash(func(w *encoding.Writer) error {
			w.WriteUint(1, s.key)
			if version > 0 {
				w.WriteUint(2, version)
			}
			return writeURLs(w, 3, s.path...)
		}, 4, s.hash)
		if err != nil {
			return nil, err
		}
		out = append(out, leaf)
	}
	return out, nil
}

func writeURLs(w *encoding.Writer, n uint, list ...string) error {
	for _, s := range list {
		u, err := url.Parse(s)
		if err != nil {
			return err
		}
		w.WriteUrl(n, u)
	}
	return nil
}

// entryHash is the hash of an entry of a set, whose last field is the hash of the message.
func entryHash(fields func(*encoding.Writer) error, n uint, hash [32]byte) ([32]byte, error) {
	var b bytes.Buffer
	w := encoding.NewWriter(&b)
	if err := fields(w); err != nil {
		return [32]byte{}, err
	}
	w.WriteHash(n, &hash)
	if _, _, err := w.Reset(nil); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b.Bytes()), nil
}

// pageOf is the page as it was in a version, with its entries sorted, as Accumulate keeps them; nil for an account of one key.
func (d *draft) pageOf(version uint64) (*page, error) {
	if d.kind != keyPage {
		return nil, nil
	}
	if p := ofState(d.state); p.version == version {
		return p, nil
	}
	i := slices.IndexFunc(d.states, func(p *page) bool { return p.version == version })
	if i < 0 {
		return nil, fmt.Errorf("version %d of the page is not known", version)
	}
	p := d.states[i].clone()
	slices.SortStableFunc(p.specs, func(a, b spec) int {
		return cmp.Or(strings.Compare(a.key, b.key), strings.Compare(a.delegate, b.delegate))
	})
	return p, nil
}

// placeOf is the place of a key or delegate on a page.
func placeOf(who spec, p *page) (uint64, error) {
	if p == nil {
		return 0, nil
	}
	i := p.find(who)
	if i < 0 {
		return 0, errors.New("a signature of a key that is not on the page")
	}
	return uint64(i), nil
}

// versionAt is the version of the page when an entry of its signature chain came: a delegate's vote does not say it.
func (d *draft) versionAt(ctx context.Context, hash [32]byte) (uint64, error) {
	now := d.state.num("version")
	if len(d.states) < 2 {
		return now, nil
	}
	at, err := d.series("signature").at(ctx, hash)
	if err != nil {
		return 0, err
	}
	index := d.series("signature-index")
	if index == nil {
		return now, nil
	}
	k, err := index.search(ctx, func(source, _ uint64) bool { return source >= at })
	if err != nil || k == index.count {
		return now, err
	}
	x, err := index.peek(ctx, k)
	if err != nil {
		return 0, err
	}
	for _, p := range d.states {
		if p.block <= x.block {
			now = p.version
		}
	}
	return now, nil
}
