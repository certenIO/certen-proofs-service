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
// partition's root on the directory. Each is the newest that had come there by the block, which is after the vote: a vote of another
// partition reaches the paying one only once the anchor that proves it has.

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

// place gives the root of a partition, and makes the way to it.
func (b *builder) place(ctx context.Context, id string) (*place, error) {
	if p := b.places[id]; p != nil {
		return p, nil
	}
	hub := b.own
	if b.own.id != directory && id != directory {
		var err error
		if hub, err = b.place(ctx, directory); err != nil {
			return nil, err
		}
	}
	url := hub.id + "/anchors"
	now, err := b.ask(ctx, url, true)
	d, err := b.under(ctx, url, hub, now, err)
	if err != nil {
		return nil, err
	}
	name := "directory"
	if id != directory {
		name = strings.TrimSuffix(strings.TrimPrefix(id, "acc://bvn-"), ".acme")
	}
	p := &place{id: id, from: d, chain: "anchor(" + name + ")-bpt"}
	s := d.series(p.chain)
	if s == nil || s.count == 0 {
		return nil, fmt.Errorf("%s holds no root of %s at block %d", url, id, hub.block)
	}
	if err := s.read(ctx, s.count-1, s.count, false); err != nil {
		return nil, err
	}
	p.hash = s.known[s.count-1].hash
	s.want[s.count-1] = &item{at: s.count - 1, hash: p.hash}
	if p.block, err = d.anchored(ctx, id, p.hash, p.chain, s.count-1); err != nil {
		return nil, err
	}
	b.roots = append(b.roots, p)
	p.index = len(b.roots)
	b.places[id] = p
	return p, nil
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
