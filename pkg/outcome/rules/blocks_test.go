package rules

import (
	"maps"
	"slices"
	"testing"
)

// Two blocks of one number are two blocks, also where a caller calls both final (zkev/1, review 2, section 5). Each case takes one that proves its core
// and moves one thing of it into the other block of the number that it has, or must not go past.
func TestAnotherBlockOfThatNumber(t *testing.T) {
	const other = "another"
	v := loadStates(t)
	moves := []struct {
		name, want string
		move       func(*Core, *State) (number uint64, ok bool)
	}{
		{"the state", badBeforeBlock, func(c *Core, s *State) (uint64, bool) {
			ok := s.Number == c.Number && len(s.Controls)+len(s.Later) == 0
			s.Hash = other
			return s.Number, ok
		}},
		{"the creation", badCreated, func(c *Core, _ *State) (uint64, bool) {
			c.Created.Number, c.Created.Hash = c.Number, other
			return c.Number, true
		}},
		{"the first proof", badProofLog, func(c *Core, _ *State) (uint64, bool) {
			if c.Proof == nil {
				return 0, false
			}
			x := *c.Proof
			x.Number, x.Hash, c.Proof = c.Number, other, &x
			return c.Number, true
		}},
		{"the run of afterTx", badAfterTx, func(c *Core, _ *State) (uint64, bool) {
			if c.AfterRun == nil {
				return 0, false
			}
			x := *c.AfterRun
			x.Number, x.Hash, c.AfterRun = c.Number, other, &x
			return c.Number, true
		}},
		{"a CONTROL", badHistory, func(c *Core, _ *State) (uint64, bool) {
			if len(c.Controls) == 0 {
				return 0, false
			}
			c.Controls = slices.Clone(c.Controls)
			x := &c.Controls[len(c.Controls)-1]
			x.Number, x.Hash = c.Number, other
			return c.Number, true
		}},
		{"a later CONTROL", badHistory, func(_ *Core, s *State) (uint64, bool) {
			if len(s.Controls) == 0 {
				return 0, false
			}
			s.Controls = slices.Clone(s.Controls)
			x := &s.Controls[len(s.Controls)-1]
			x.Number, x.Hash = s.Number, other
			return s.Number, true
		}},
		{"a later event", badHistory, func(_ *Core, s *State) (uint64, bool) {
			if len(s.Later) == 0 {
				return 0, false
			}
			s.Later = slices.Clone(s.Later)
			x := &s.Later[len(s.Later)-1]
			x.Number, x.Hash = s.Number, other
			return s.Number, true
		}},
	}
	for _, m := range moves {
		seen := 0
		for _, x := range v.Cases {
			if x.Want != "" {
				continue
			}
			c, s, final := x.Core, x.State, maps.Clone(x.Final)
			n, ok := m.move(&c, &s)
			if !ok {
				continue
			}
			final[other] = n
			receipts := slices.Clone(x.Receipts)
			for i, r := range receipts { // the receipt says the same block, so that only the block itself is wrong
				for _, y := range slices.Concat(c.Controls, s.Controls) {
					if y.TxHash == r.Of {
						receipts[i].Log.Number, receipts[i].Log.Hash = y.Number, y.Hash
					}
				}
			}
			seen++
			if got := CheckState(x.Leg, x.Releases, c, s, sources(v.next, final, receipts)); got != m.want {
				t.Errorf("%s in another block, %s: %q, want %q", m.name, x.Name, got, m.want)
			}
		}
		if seen == 0 {
			t.Errorf("no case has %s", m.name)
		}
	}
}

// Once the epoch has moved, the run of afterTx says nothing about the leg: StateOf leaves it out, and CheckState refuses it.
func TestEarlierLegRanAfterTheEpochMoved(t *testing.T) {
	v := loadStates(t)
	seen := 0
	for _, x := range v.Cases {
		if x.Want != "" || x.Facts == nil || x.Core.Reason != EpochMoved || x.Leg.Kind != 1 {
			continue
		}
		f := *x.Facts
		f.Leg.AfterTx = "earlier"
		last := f.Blocks[len(f.Blocks)-1]
		if last.Number <= x.Core.Number || last.Number != x.State.Number {
			continue
		}
		run := Event{Run: &Run{TxHash: "earlier", Leaf: "l", Verifier: "v"}}
		f.Blocks = slices.Clone(f.Blocks)
		last.Events = append(slices.Clone(last.Events), run)
		f.Blocks[len(f.Blocks)-1] = last
		c, ok, err := CoreOf(f)
		if err != nil || !ok || c.Reason != EpochMoved {
			continue
		}
		s := StateOf(f, c, last.Number)
		if got := CheckState(f.Leg, f.Releases, c, s, sources(v.next, x.Final, x.Receipts)); got != "" || !s.AfterUsed || slices.ContainsFunc(s.Later, func(l Log) bool { return l.Event.Run != nil && l.Event.Run.TxHash == "earlier" }) {
			t.Errorf("%s: %q, %+v", x.Name, got, s.Later)
		}
		s.Later = append(s.Later, Log{Number: last.Number, Hash: last.Hash, Event: run})
		if got := CheckState(f.Leg, f.Releases, c, s, sources(v.next, x.Final, x.Receipts)); got != badEvents {
			t.Errorf("%s: shown, %q", x.Name, got)
		}
		seen++
	}
	if seen == 0 {
		t.Error("no case")
	}
}
