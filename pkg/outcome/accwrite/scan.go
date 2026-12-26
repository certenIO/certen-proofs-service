package accwrite

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// apart is how far the partition times of two nodes may be from each other. One that is further behind is no witness.
const apart = 5 * time.Minute

// found is an entry of this module on the account.
type found struct {
	position uint64
	tx       string
	key      store.Key
	keyed    bool // it names a leg
	said     *entry.Said
	other    bool              // it is, or claims to be, a correction: no entry of a leg, whatever is in it
	fix      *entry.Correction // what it says
	bytes    []byte
	whose    whose
}

// one is a transaction of the main chain, and what of it is ours to look at.
type one struct {
	tx    string
	entry *found
}

// view is what the nodes of at least two operators show of the account.
type view struct {
	list []one  // on which all agree
	tail []one  // what only some of them show
	at   uint64 // the time of the partition that is behind; every block up to it is in the list
	node accumulate.Node
}

// named are the entries of a leg.
func named(list []one, k store.Key) (out []*found) {
	for _, x := range list {
		if x.entry != nil && x.entry.keyed && !x.entry.other && x.entry.key == k {
			out = append(out, x.entry)
		}
	}
	return out
}

// mirror is the main chain as one node has shown it since the start of this program.
type mirror struct{ list []one }

// scan reads the main chain to its end on every node. Two operators must answer, and their lists must fit: one is the beginning of the other. What a
// node has shown once it must go on showing. Else nothing is known, and nothing is done.
func (w *Writer) scan(ctx context.Context) (v view, err error) {
	var errs []error
	seen, first, late := map[string]bool{}, true, uint64(0)
	var long []one
	for i, n := range w.Nodes {
		m := &w.mirrors[i]
		more, at, err := n.Main(ctx, w.Account, uint64(len(m.list)), w.pinned)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			continue
		}
		for _, x := range more {
			m.list = append(m.list, w.look(x, uint64(len(m.list))))
		}
		if first {
			v.list, long, v.at, v.node = m.list, m.list, unix(at), n
		}
		for j := range min(len(m.list), len(long)) {
			if m.list[j].tx != long[j].tx {
				return view{}, fmt.Errorf("%s shows another main chain than the nodes before: entry %d", n.Operator, j)
			}
		}
		if len(m.list) < len(v.list) {
			v.list = m.list
		} else if len(m.list) > len(long) {
			long = m.list
		}
		v.at, late, first = min(v.at, unix(at)), max(late, unix(at)), false
		seen[w.witness(i)] = true
	}
	if len(seen) < w.need() {
		return view{}, errors.Join(append(errs, fmt.Errorf("the nodes of two %s must show the account", w.witnesses()))...)
	}
	if late-v.at > uint64(apart/time.Second) {
		return view{}, fmt.Errorf("one node is %d seconds behind the other", late-v.at)
	}
	v.tail = long[len(v.list):]
	// A signature that holds proves itself, so one node that shows it is enough.
	v.list = slices.Clone(v.list)
	for j, x := range v.list {
		for _, m := range w.mirrors {
			if x.entry != nil && x.entry.whose == unknown && j < len(m.list) && m.list[j].tx == x.tx {
				x = m.list[j]
				v.list[j] = x
			}
		}
	}
	return v, nil
}

// forget lets the entries be read again from the first one on of which a node has not shown who wrote it.
func (w *Writer) forget() {
	for i := range w.mirrors {
		m := &w.mirrors[i]
		if j := slices.IndexFunc(m.list, func(x one) bool { return x.entry != nil && x.entry.whose == unknown }); j >= 0 {
			m.list = m.list[:j]
		}
	}
}

// look says what a transaction is.
func (w *Writer) look(x accumulate.Written, position uint64) one {
	out := one{tx: fmt.Sprintf("0x%x", x.Hash)}
	for _, b := range x.Data {
		said, err := entry.Read(b)
		if errors.Is(err, entry.ErrOther) {
			c, err := entry.ReadCorrection(b)
			if errors.Is(err, entry.ErrOther) {
				continue
			}
			if out.entry = (&found{position: position, tx: out.tx, bytes: b, whose: w.whose(x), other: true}); err == nil && len(x.Data) == 1 {
				out.entry.fix, out.entry.key, out.entry.keyed = &c, c.Key, true
			}
			break
		}
		f := &found{position: position, tx: out.tx, bytes: b, whose: w.whose(x)}
		if out.entry = f; err == nil && len(x.Data) == 1 {
			f.said, f.key, f.keyed = &said, said.Key, true
		} else {
			f.key, f.keyed = entry.Broken(b)
		}
		break
	}
	return out
}
