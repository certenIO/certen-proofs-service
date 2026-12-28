package olderhead

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/lcssz"
)

// chain is light-client evidence with one update for each period; the update of period i names the finalized head nums[i].
func chain(nums ...uint64) (Head, func([32]byte) (uint64, error), func(ethl1.Pins, ethl1.LC) (ethl1.FinalizedHead, error)) {
	mark := func(size, i int) []byte {
		b := make([]byte, size)
		binary.LittleEndian.PutUint64(b[size-8:], uint64(i)) // the signature slot, which the conversion keeps
		return b
	}
	lc := ethl1.LC{}
	for i := range nums[:len(nums)-1] {
		lc.Links = append(lc.Links, ethl1.LB{Layout: ethl1.LayoutGloas, SSZ: mark(lcssz.GloasUpdateSize, i)})
	}
	last := len(nums) - 1
	lc.FinalUpdate = ethl1.LB{Layout: ethl1.LayoutGloas, SSZ: mark(lcssz.GloasFinalityUpdateSize, last)}
	hash := func(i int) (h [32]byte) { h[0] = byte(i + 1); return }
	verify := func(_ ethl1.Pins, c ethl1.LC) (ethl1.FinalizedHead, error) {
		i := int(binary.LittleEndian.Uint64(c.FinalUpdate.SSZ[len(c.FinalUpdate.SSZ)-8:]))
		if len(c.Links) != i || len(c.FinalUpdate.SSZ) != lcssz.GloasFinalityUpdateSize {
			return ethl1.FinalizedHead{}, fmt.Errorf("update %d after %d links", i, len(c.Links))
		}
		if nums[i] == 0 {
			return ethl1.FinalizedHead{}, errors.New("no finalized header in it")
		}
		return ethl1.FinalizedHead{ExecHash: hash(i)}, nil
	}
	number := func(h [32]byte) (uint64, error) {
		if h == ([32]byte{}) {
			return 0, errors.New("no hash")
		}
		return nums[h[0]-1], nil
	}
	return Head{LC: lc, Fin: ethl1.FinalizedHead{ExecHash: hash(last)}, Number: nums[last]}, number, verify
}

func TestTheHeadThatIsTaken(t *testing.T) {
	pins := ethl1.Pins{MaxSpineHeaders: 100}
	for name, c := range map[string]struct {
		nums      []uint64
		low, high uint64
		want      uint64
		ok        bool
	}{
		"a new leg keeps the newest head":              {[]uint64{10, 50, 120, 199}, 100, 100, 199, true},
		"one block over the bound":                     {[]uint64{10, 50, 120, 200}, 100, 100, 120, true},
		"the oldest that covers":                       {[]uint64{10, 101, 150, 190, 900}, 100, 100, 101, true},
		"the head is the block itself":                 {[]uint64{10, 100, 900}, 100, 100, 100, true},
		"it must cover the higher of the two":          {[]uint64{10, 110, 150, 900}, 100, 120, 150, true},
		"the bound counts from the lower one":          {[]uint64{10, 210, 900}, 100, 120, 210, false},
		"no update reaches it within the bound":        {[]uint64{10, 90, 250, 900}, 100, 100, 250, false},
		"an update that names no head is passed over":  {[]uint64{10, 110, 0, 900}, 100, 100, 110, true},
		"the first update of all, with no link before": {[]uint64{105, 900}, 100, 100, 105, true},
		"nothing but the newest":                       {[]uint64{900}, 100, 100, 900, false},
		"a head below the leg is no head for it":       {[]uint64{10, 50, 90}, 100, 100, 90, false},
	} {
		newest, number, verify := chain(c.nums...)
		h, ok, err := search(pins, newest, c.low, c.high, number, verify)
		if err != nil || ok != c.ok || h.Number != c.want {
			t.Errorf("%s: head %d ok %v err %v, want %d %v", name, h.Number, ok, err, c.want, c.ok)
			continue
		}
		if fin, verr := verify(pins, h.LC); verr != nil || fin.ExecHash != h.Fin.ExecHash {
			t.Errorf("%s: the evidence does not prove the head that is returned: %v", name, verr)
		}
	}
}

func TestASourceThatDoesNotAnswerIsNoVerdict(t *testing.T) {
	newest, _, verify := chain(10, 110, 900)
	down := errors.New("down")
	h, ok, err := search(ethl1.Pins{MaxSpineHeaders: 100}, newest, 100, 100, func([32]byte) (uint64, error) { return 0, down }, verify)
	if ok || !errors.Is(err, down) || h.Number != 900 {
		t.Fatal(h.Number, ok, err)
	}
}
