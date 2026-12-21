package rules

// InForce is the release of C9 that judges a block with time t. rs must not be empty.
func InForce(rs []Release, t uint64) Release { return inForce(rs, t) }

// SetOf is the set S of C5 for the core of a leg that did not run: the verifiers whose anchors the state addition must show. It is empty for
// a core whose history is impossible; CheckState refuses that one.
func SetOf(l Leg, c Core) Slots {
	k := newKernel()
	if c.Created.Event.Create == nil || !k.apply(c.Created.Event) {
		return Slots{}
	}
	for _, x := range c.Controls {
		if !k.apply(Event{Control: &Control{TxHash: x.TxHash, NewEpoch: NextEpoch(k.epoch, x.Salt, x.TxHash), Changes: x.Changes}}) {
			return Slots{}
		}
	}
	if set, had := k.sets[l.Epoch]; had {
		return set
	}
	return k.set
}

// Has says whether the set holds the row's adapter with the row's code.
func (s Slots) Has(r Row) bool {
	i := s.index(r.Adapter)
	return i >= 0 && s[i].CodeHash == r.CodeHash
}
