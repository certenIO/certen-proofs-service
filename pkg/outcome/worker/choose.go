package worker

import (
	"context"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

// This file finds the blocks that can decide a leg without reading every block. rules.Decide wants a history without gaps. It gets one that
// holds each block that matters with its real parent before it, numbered without gaps, and the numbers are put back after.

// header is the agreed header of a final block.
func (p *pass) header(ctx context.Context, n uint64) (*types.Header, error) {
	if h, ok := p.headers[n]; ok {
		return h, nil
	}
	h, err := p.chain.Header(ctx, n)
	if err == nil {
		p.headers[n] = h
	}
	return h, err
}

// byEpoch: the chain has epochs of its own, and its time may run back where one ends.
func (p *pass) byEpoch() bool { return p.chain.ID == chain.Adiri }

func (p *pass) epoch(h *types.Header) uint64 {
	if !p.byEpoch() {
		return 0
	}
	return h.Nonce.Uint64() >> 32
}

// lowest is the lowest block from lo to hi where ok holds, when it holds at hi and never ends once it has begun. Where it does end, the block
// found still follows one where it does not hold.
func (p *pass) lowest(ctx context.Context, lo, hi uint64, ok func(*types.Header) bool) (uint64, error) {
	for lo < hi {
		mid := lo + (hi-lo)/2
		h, err := p.header(ctx, mid)
		if err != nil {
			return 0, err
		}
		if ok(h) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return hi, nil
}

// firstAt is the lowest final block from `from` on whose time is at least t; found is false when there is none yet.
func (p *pass) firstAt(ctx context.Context, from, t uint64) (n uint64, found bool, err error) {
	late := func(h *types.Header) bool { return h.Time >= t }
	end := p.final.Number.Uint64()
	if from > end {
		return 0, false, nil
	}
	if !late(p.final) {
		if !p.byEpoch() {
			return 0, false, nil
		}
		// The newest epoch may have begun early. Only the one before it can have ended late: each epoch begins after the end of the second before it.
		begin, err := p.beginOf(ctx, end)
		if err != nil || begin <= from {
			return 0, false, err
		}
		h, err := p.header(ctx, begin-1)
		if err != nil || !late(h) {
			return 0, false, err
		}
		end = begin - 1
	}
	if n, err = p.lowest(ctx, from, end, late); err != nil || !p.byEpoch() {
		return n, err == nil, err
	}
	// The epoch before may have ended late as well.
	begin, err := p.beginOf(ctx, n)
	if err != nil || begin <= from {
		return n, err == nil, err
	}
	h, err := p.header(ctx, begin-1)
	if err != nil || !late(h) {
		return n, err == nil, err
	}
	before, err := p.beginOf(ctx, begin-1)
	if err != nil {
		return 0, false, err
	}
	n, err = p.lowest(ctx, max(from, before), begin-1, late)
	return n, err == nil, err
}

// beginOf is the first block of the chain epoch that block n is in.
func (p *pass) beginOf(ctx context.Context, n uint64) (uint64, error) {
	h, err := p.header(ctx, n)
	if err != nil {
		return 0, err
	}
	e := p.epoch(h)
	return p.lowest(ctx, 0, n, func(h *types.Header) bool { return p.epoch(h) >= e })
}

// after is the first block of the next chain epoch; found is false when the chain has none yet.
func (p *pass) after(ctx context.Context, n uint64) (next uint64, found bool, err error) {
	h, err := p.header(ctx, n)
	if err != nil || p.epoch(p.final) == p.epoch(h) {
		return 0, false, err
	}
	e := p.epoch(h)
	next, err = p.lowest(ctx, n+1, p.final.Number.Uint64(), func(h *types.Header) bool { return p.epoch(h) > e })
	return next, err == nil, err
}

// shortest is how long an epoch of Adiri must last, in seconds. The rules for the two ends of an epoch hold only while an epoch is far longer than
// any clock is wrong; its governance can change the length.
const shortest = 3600

// ends marks both ends of the chain epoch of block n, and remembers an epoch that was too short to rely on.
func (p *pass) ends(ctx context.Context, n uint64, mark func(uint64)) (next uint64, found bool, err error) {
	begin, err := p.beginOf(ctx, n)
	if err != nil {
		return 0, false, err
	}
	mark(begin)
	next, found, err = p.after(ctx, n)
	if err != nil || !found {
		return 0, false, err
	}
	mark(next)
	if begin == 0 {
		return next, true, nil
	}
	last, err := p.header(ctx, begin-1)
	if err != nil {
		return 0, false, err
	}
	end, err := p.header(ctx, next-1)
	if err != nil {
		return 0, false, err
	}
	if end.Time < last.Time+shortest {
		p.short = held("epoch_too_short", "chain epoch %d lasted under an hour, up to block %d: the rules for its ends are not safe", p.epoch(end), next-1)
	}
	return next, true, nil
}

// facts are the history for the rules. number[i] is the real number of its block i.
type facts struct {
	rules.Facts
	number []uint64
}

// candidates are the blocks that can be D, and the ends of their chain epochs: the lowest whose time is past the window, and the lowest from the
// CONTROL on that ended the leg's epoch. Neither counts before T.
func (p *pass) candidates(ctx context.Context, created uint64) ([]uint64, error) {
	var out []uint64
	mark := func(n uint64) { out = append(out, n) }
	late := max(p.rule.Time, p.rule.NotAfter+1)
	for from := created; ; {
		n, found, err := p.firstAt(ctx, from, late)
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}
		mark(n)
		if !p.byEpoch() {
			break
		}
		next, found, err := p.ends(ctx, n, mark)
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}
		h, err := p.header(ctx, next)
		if err != nil {
			return nil, err
		}
		if h.Time >= late {
			break
		}
		from = next // the leg could still run there: the answer comes later
	}
	epoch := ""
	for _, e := range p.kernelLog {
		switch {
		case e.event.Create != nil:
			epoch = "0"
		case e.event.Control != nil:
			if epoch == p.rule.Epoch {
				n, found, err := p.firstAt(ctx, e.log.BlockNumber, p.rule.Time)
				if err != nil {
					return nil, err
				}
				if found {
					mark(n)
					if p.byEpoch() {
						if _, _, err := p.ends(ctx, n, mark); err != nil {
							return nil, err
						}
					}
				}
			}
			epoch = e.event.Control.NewEpoch
		}
	}
	return out, nil
}

// history puts the events, the marked blocks and the parent of each into one list. Two blocks that follow each other must be linked by the hash: the
// time of a parent decides which block is the first one past the window, and nothing else checks it.
func (p *pass) history(ctx context.Context, events []logged, marks ...uint64) (facts, error) {
	for _, e := range events {
		marks = append(marks, e.log.BlockNumber)
	}
	marks = append(marks, p.final.Number.Uint64())
	for _, n := range marks {
		if n > 0 {
			marks = append(marks, n-1)
		}
	}
	slices.Sort(marks)
	f := facts{rules.Facts{Leg: p.rule, Releases: p.releases}, slices.Compact(marks)}
	// Epochs without gaps too. 0 stays 0, because the first epoch of the chain has none before it.
	var dense, last uint64
	for i, n := range f.number {
		h, err := p.header(ctx, n)
		if err != nil {
			return f, err
		}
		if i > 0 && f.number[i-1] == n-1 && h.ParentHash != p.headers[n-1].Hash() {
			return f, fmt.Errorf("%w: block %d does not follow the block that was shown before it", chain.ErrDisagree, n)
		}
		if e := p.epoch(h); i > 0 && e != last || i == 0 && e > 0 {
			dense++
		}
		last = p.epoch(h)
		f.Blocks = append(f.Blocks, rules.Block{Number: uint64(i), Hash: h.Hash().Hex(), Time: h.Time, ChainEpoch: dense})
	}
	for _, e := range events {
		i, _ := slices.BinarySearch(f.number, e.log.BlockNumber)
		f.Blocks[i].Events = append(f.Blocks[i].Events, e.event)
	}
	return f, nil
}

// index is where a real block number stands in the history.
func (f facts) index(n uint64) uint64 {
	i, _ := slices.BinarySearch(f.number, n)
	return uint64(i)
}

// core and state give what the rules made of the history its real numbers back.
func (p *pass) core(f facts) (rules.Core, bool, error) {
	c, ok, err := rules.CoreOf(f.Facts)
	if !ok || err != nil {
		return c, ok, err
	}
	c.Number = f.number[c.Number]
	c.ChainEpoch = p.epoch(p.headers[c.Number])
	c.ParentTime = p.headers[c.Number-1].Time
	c.Created.Number = f.number[c.Created.Number]
	for i := range c.Controls {
		c.Controls[i].Number = f.number[c.Controls[i].Number]
	}
	for _, l := range []*rules.Log{c.AfterRun, c.Proof} {
		if l != nil {
			l.Number = f.number[l.Number]
		}
	}
	return c, true, nil
}

func (p *pass) state(f facts, w uint64) (rules.State, error) {
	c, _, err := rules.CoreOf(f.Facts)
	if err != nil {
		return rules.State{}, err
	}
	s := rules.StateOf(f.Facts, c, f.index(w))
	s.Number = f.number[s.Number]
	for i := range s.Controls {
		s.Controls[i].Number = f.number[s.Controls[i].Number]
	}
	for i := range s.Later {
		s.Later[i].Number = f.number[s.Later[i].Number]
	}
	if s.Edges != nil {
		for _, m := range [][]rules.Mark{s.Edges.Before, s.Edges.After} {
			for i := range m {
				h := p.headers[f.number[m[i].Number]]
				m[i].Number, m[i].Parent, m[i].ChainEpoch = h.Number.Uint64(), h.ParentHash.Hex(), p.epoch(h)
			}
		}
	}
	return s, nil
}
