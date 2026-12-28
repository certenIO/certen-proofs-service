// Package olderhead keeps an old leg provable. A finality proof carries every Ethereum header from the finalized head down to the block
// the leg stands in, at most MaxSpineHeaders of them: about 54 hours. A leg that was not proven by then has no proof from the newest head
// any more. The light-client evidence of the newest head holds the best update of every period before it, and each of them names a
// finalized head of its own: this package takes the oldest one that still covers the leg. The result is evidence of the same form, judged
// by the same verifier; nothing here is trusted.
package olderhead

import (
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/lcssz"
)

// Head is a finalized head with the light-client evidence that proves it, and the number of its Ethereum block.
type Head struct {
	LC     ethl1.LC
	Fin    ethl1.FinalizedHead
	Number uint64
}

// For returns `newest` when its headers down to block `low` are within the bound, or else the oldest head among those that its own links
// prove which covers block `high`. ok is false when none is within the bound. number reads the number of the Ethereum block with a hash;
// its error ends the search and is returned: the caller asks again later.
func For(pins ethl1.Pins, newest Head, low, high uint64, number func(hash [32]byte) (uint64, error)) (h Head, ok bool, err error) {
	return search(pins, newest, low, high, number, ethl1.VerifyFinalizedHead)
}

func search(pins ethl1.Pins, newest Head, low, high uint64, number func([32]byte) (uint64, error), verify func(ethl1.Pins, ethl1.LC) (ethl1.FinalizedHead, error)) (h Head, ok bool, err error) {
	fits := func(h Head) bool {
		return h.Number >= high && h.Number >= low && h.Number-low < uint64(pins.MaxSpineHeaders)
	}
	h = newest
	if fits(h) {
		return h, true, nil
	}
	for i := len(newest.LC.Links) - 1; i >= 0 && h.Number >= high; i-- {
		c := newest.LC
		c.Links = newest.LC.Links[:i:i]
		fu, cerr := lcssz.UpdateToFinalityUpdate(lcssz.Layout(newest.LC.Links[i].Layout), newest.LC.Links[i].SSZ)
		if cerr != nil {
			continue
		}
		c.FinalUpdate = ethl1.LB{Layout: newest.LC.Links[i].Layout, SSZ: fu}
		fin, verr := verify(pins, c)
		if verr != nil { // an update without a finalized header, or one the pins do not take: another period may serve
			continue
		}
		n, nerr := number(fin.ExecHash)
		if nerr != nil {
			return newest, false, nerr
		}
		if n < high {
			break
		}
		h = Head{LC: c, Fin: fin, Number: n}
	}
	return h, fits(h), nil
}
