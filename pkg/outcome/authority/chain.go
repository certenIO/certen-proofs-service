package authority

import (
	"bytes"
	"encoding/binary"
)

// chain is one of an account's chains while its nodes are added.
type chain struct {
	count uint64
	slots [64]*[32]byte
}

// add appends a closed subtree of 2^height entries. A single entry has height 0.
func (c *chain) add(h [32]byte, height int) bool {
	if height < 0 || height > 62 || c.count%(1<<height) != 0 || c.count+1<<height < c.count {
		return false
	}
	c.count += 1 << height
	k := height
	for ; c.slots[k] != nil; k++ {
		h = pair(*c.slots[k], h)
		c.slots[k] = nil
	}
	c.slots[k] = &h
	return true
}

// anchor is zero for an empty chain.
func (c *chain) anchor() (out [32]byte) {
	first := true
	for _, s := range c.slots {
		switch {
		case s == nil:
		case first:
			out, first = *s, false
		default:
			out = pair(*s, out)
		}
	}
	return out
}

// indexed reads an entry of an index chain (SB B-5.32): by this block, the entries up to source had come. timed is the root index of a ledger, which
// has a time and no anchor, and from KourouPatch1 on the executor's version after it.
func indexed(h [32]byte, timed bool) (source, block uint64, ok bool) {
	allowed := []byte{1, 2, 3}
	if timed {
		allowed = []byte{1, 3, 4, 6}
	}
	fields := map[byte]uint64{}
	i, last := 0, byte(0)
	for i < len(h) && h[i] != 0x20 {
		n := h[i]
		if n <= last || !bytes.Contains(allowed, []byte{n}) {
			return 0, 0, false
		}
		v, k := binary.Uvarint(h[i+1:])
		if k <= 0 || v == 0 || len(binary.AppendUvarint(nil, v)) != k {
			return 0, 0, false
		}
		fields[n], last, i = v, n, i+1+k
		most := 18
		if n == 6 {
			most = 20
		}
		if i > most {
			return 0, 0, false
		}
	}
	_, has3 := fields[3]
	_, has4 := fields[4]
	if i >= len(h) || !has3 || has4 != timed || len(bytes.Trim(h[i+1:], "\x00")) > 0 {
		return 0, 0, false
	}
	return fields[1], fields[3], true
}
