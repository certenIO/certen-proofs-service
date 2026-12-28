package zkev

// The ends of an epoch of Adiri (ZKEV1.md 7.4 "Adiri").

const adiri = "2017"

type endsQuestion struct {
	block, parent  *block
	reason         string
	notAfter       uint64
	floor          uint64 // T
	createdInBlock bool
	left           *uint64 // number of the block in which the kernel left the leg's epoch
	before, after  []*block
	given          bool
}

func edges(why string) error { return fail("epoch_edges", why) }

// judge gives missing when the ends are needed and not shown.
func (q *endsQuestion) judge() (missing bool, err error) {
	d := q.block
	late := func(t uint64) bool { return t > q.notAfter && t >= q.floor }
	epochMoved := q.reason == reasonEpoch
	// Only for the window does it matter whether the kernel was there at the parent. The order of the times is one of the chain.
	parentLate := !q.createdInBlock && late(q.parent.time)
	older := d.time < q.parent.time
	needBefore := d.epoch > 0 && ((q.left != nil && *q.left < d.number) || older || (epochMoved && parentLate))
	if !q.given {
		return needBefore || !epochMoved || parentLate, nil
	}
	first := false
	if needBefore {
		if err := pairOfEnds(q.before, d.epoch-1); err != nil {
			return false, err
		}
		first = q.before[1].hash == d.hash
	} else if len(q.before) != 0 {
		return false, edges("the ends of the epoch before are there and nothing asks for them")
	}
	needAfter := !epochMoved || (parentLate && !first)
	if needAfter {
		if err := pairOfEnds(q.after, d.epoch); err != nil {
			return false, err
		}
	} else if len(q.after) != 0 {
		return false, edges("the ends of the epoch of the block are there and nothing asks for them")
	}
	if !needBefore && !needAfter {
		return false, edges("the ends of an epoch are there and nothing asks for them")
	}
	if older && !first {
		return false, fail("block_time_invalid", "the deciding block is older than its parent, inside one epoch of the chain")
	}
	if needAfter {
		next := late(q.after[1].time)
		if !epochMoved && !next {
			return false, fail("block_time_invalid", "the leg can still run in the next epoch of the chain")
		}
		if epochMoved && next {
			return false, fail("canonical_choice", "the parent of the deciding block was dead for good already")
		}
	}
	if first && epochMoved && parentLate && late(d.time) {
		return false, fail("canonical_choice", "the last block of the epoch before was dead for good already")
	}
	if needBefore && q.left != nil && *q.left <= q.before[0].number && q.before[0].time >= q.floor {
		return false, fail("canonical_choice", "the kernel had left the epoch by the last block of the epoch before")
	}
	return false, nil
}

// pairOfEnds wants the last block of an epoch and the first of the next.
func pairOfEnds(pair []*block, epoch uint64) error {
	if len(pair) != 2 {
		return edges("the ends of an epoch are not two blocks")
	}
	a, b := pair[0], pair[1]
	if b.number != a.number+1 || a.number+1 == 0 || b.parent != a.hash {
		return edges("the two ends are not neighbours")
	}
	if a.epoch != epoch || b.epoch != epoch+1 {
		return edges("the two ends are of other epochs")
	}
	return nil
}
