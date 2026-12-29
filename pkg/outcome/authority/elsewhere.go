package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// An approver's page on another partition than the paying account's is read under a state root of its own partition that stands in the
// anchors account of a partition whose root is known (ZKEV1.md 9.6 B.2 step 4): the directory's root on a block partition, a block
// partition's root on the directory. The newest that had come there by the block is after the vote: a vote of another partition reaches the
// paying one only once the anchor that proves it has.

const directory = "acc://dn.acme"

// place is a state root of a partition, and how it is reached.
type place struct {
	id    string // the identity of the partition
	index int    // its number among the roots; 0 is the header's
	hash  [32]byte
	block uint64 // of the partition, whose state it is
	from  *draft // the anchors account whose chain holds it
	chain string
}

// mostKept is how many roots of a partition are tried for one account, beside the newest.
const mostKept = 64

// elsewhere reads an account of another partition: under a root that is used already, else under the newest that was anchored by the block, else under
// any under which the account was kept and that was anchored by then. A page that is too old for the vote is found out by what is read from it.
func (b *builder) elsewhere(ctx context.Context, id, url string, now answer) (*draft, error) {
	for _, at := range b.places[id] {
		if d, err := b.under(ctx, url, at, now, nil); err == nil {
			return d, nil
		}
	}
	hub, err := b.anchors(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	name := "directory"
	if id != directory {
		name = strings.TrimSuffix(strings.TrimPrefix(id, "acc://bvn-"), ".acme")
	}
	chain := "anchor(" + name + ")-bpt"
	s := hub.series(chain)
	if s == nil || s.count == 0 {
		return nil, fmt.Errorf("%s: %s holds no root of %s at block %d", url, hub.url, id, hub.block)
	}
	if err := s.read(ctx, s.count-1, s.count, false); err != nil {
		return nil, err
	}
	d, first := b.at(ctx, hub, id, chain, s.count-1, url, now)
	if first == nil || b.kept == nil {
		return d, first
	}
	for i, root := range b.kept.Roots(ctx, lower(url)) {
		if i == mostKept || ctx.Err() != nil {
			break
		}
		at, err := s.at(ctx, root)
		if err != nil || s.read(ctx, at, at+1, false) != nil || s.known[at].hash != root {
			continue // it was not anchored by the block, or never
		}
		if d, err := b.at(ctx, hub, id, chain, at, url, now); err == nil {
			return d, nil
		}
	}
	return nil, first
}

// at reads an account under the root that is an entry of a chain of roots. Only a root that serves stays.
func (b *builder) at(ctx context.Context, hub *draft, id, chain string, entry uint64, url string, now answer) (*draft, error) {
	s := hub.series(chain)
	p := &place{id: id, from: hub, chain: chain, hash: s.known[entry].hash, index: len(b.roots) + 1}
	var err error
	if p.block, err = hub.anchored(ctx, id, p.hash, chain, entry); err != nil {
		return nil, err
	}
	d, err := b.under(ctx, url, p, now, nil)
	if err != nil {
		return nil, err
	}
	s.want[entry] = &item{at: entry, hash: p.hash}
	b.roots = append(b.roots, p)
	b.places[id] = append(b.places[id], p)
	return d, nil
}

// anchors is the account whose chains hold the roots of a partition: that of the paying partition, or the directory's.
func (b *builder) anchors(ctx context.Context, id string) (*draft, error) {
	url := b.own.id + "/anchors"
	if b.own.id != directory && id != directory {
		url = directory + "/anchors"
	}
	if d := b.by[url]; d != nil {
		return d, nil
	}
	now, err := b.ask(ctx, url, true)
	if url == b.own.id+"/anchors" {
		return b.under(ctx, url, b.own, now, err)
	}
	return b.elsewhere(ctx, directory, url, now)
}

// anchored finds the block whose state a root is, by the anchor that brought it, the entry at in the chain of roots. The block of this account's
// partition in which it came is in that chain's index, and the anchors of one block stand together on the main chain: however long ago it came,
// only they are read. What an anchor says is only where to look, as the state of that block has to lead to the root.
func (d *draft) anchored(ctx context.Context, source string, root [32]byte, chain string, at uint64) (uint64, error) {
	lost := fmt.Errorf("%s shows no anchor of %s that brought its root %x", d.url, source, root[:4])
	roots, main, blocks := d.series(chain+"-index"), d.series("main"), d.series("main-index")
	if roots == nil || main == nil || blocks == nil {
		return 0, lost
	}
	k, err := roots.search(ctx, func(entry, _ uint64) bool { return entry >= at })
	if err != nil || k == roots.count {
		return 0, errors.Join(lost, err)
	}
	came, err := roots.peek(ctx, k)
	if err != nil {
		return 0, err
	}
	m, err := blocks.search(ctx, func(_, block uint64) bool { return block >= came.block })
	if err != nil || m == blocks.count {
		return 0, errors.Join(lost, err)
	}
	last, err := blocks.peek(ctx, m)
	if err != nil {
		return 0, err
	}
	first := uint64(0)
	if m > 0 {
		before, err := blocks.peek(ctx, m-1)
		if err != nil {
			return 0, err
		}
		first = before.source + 1
	}
	for to := min(last.source+1, main.count); to > first; {
		from := to - min(to-first, 10)
		if err := main.read(ctx, from, to, true); err != nil {
			return 0, err
		}
		for ; to > from; to-- {
			var v struct {
				Message struct {
					Transaction struct {
						Body struct {
							Source          string
							MinorBlockIndex uint64
							StateTreeAnchor string
						}
					}
				}
			}
			if err := json.Unmarshal(main.known[to-1].value, &v); err != nil {
				continue // an entry that is shown otherwise is no anchor
			}
			x := v.Message.Transaction.Body
			if h, err := bytes32(x.StateTreeAnchor); err == nil && h == root && lower(x.Source) == source {
				return x.MinorBlockIndex, nil
			}
		}
	}
	return 0, lost
}
