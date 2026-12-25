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

// indexed reads an entry of an index chain: by this block, the entries up to source had come. timed allows what only a ledger's root-index has.
func indexed(h [32]byte, timed bool) (source, block uint64, ok bool) {
	raw := h[:]
	fields := map[byte]uint64{}
	last := byte(0)
	for len(raw) > 0 && raw[0] != 0x20 {
		n := raw[0]
		most := byte(3)
		if timed {
			most = 5
		}
		if n <= last || n > most {
			return 0, 0, false
		}
		v, k := binary.Uvarint(raw[1:])
		if k <= 0 || v == 0 || len(binary.AppendUvarint(nil, v)) != k {
			return 0, 0, false
		}
		fields[n], last, raw = v, n, raw[1+k:]
	}
	size := 32 - len(raw)
	most := 18
	if timed {
		most = 30
	}
	if len(raw) == 0 || size > most || len(bytes.Trim(raw[1:], "\x00")) > 0 || fields[3] == 0 {
		return 0, 0, false
	}
	return fields[1], fields[3], true
}
