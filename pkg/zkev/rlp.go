package zkev

import "errors"

// Strict RLP (ZKEV1.md A.1). Nothing is copied and nothing is kept: a value is a window into the bytes of the file.

type rlpItem struct {
	list bool
	body []byte // what the string holds, or the items of the list one after the other
	raw  []byte // the whole, with its prefix
}

const maxLists = 64

var errRLP = errors.New("not strict RLP")

// rlpNext takes the first item from b. It does not look into a list.
func rlpNext(b []byte) (it rlpItem, rest []byte, err error) {
	if len(b) == 0 {
		return it, nil, errRLP
	}
	p := b[0]
	if p < 0x80 {
		return rlpItem{body: b[:1], raw: b[:1]}, b[1:], nil
	}
	it.list = p >= 0xc0
	short := p - 0x80
	if it.list {
		short = p - 0xc0
	}
	size, head := uint64(short), 1
	if short > 55 {
		n := int(short - 55)
		if len(b) < 1+n || b[1] == 0 {
			return it, nil, errRLP
		}
		size = 0
		for _, x := range b[1 : 1+n] {
			size = size<<8 | uint64(x)
		}
		if size <= 55 {
			return it, nil, errRLP
		}
		head += n
	}
	if size > uint64(len(b)-head) {
		return it, nil, errRLP
	}
	end := head + int(size)
	it.body, it.raw = b[head:end], b[:end]
	if !it.list && size == 1 && it.body[0] < 0x80 {
		return it, nil, errRLP
	}
	return it, b[end:], nil
}

// rlpWhole takes b as one item with nothing after it, and checks every list in it.
func rlpWhole(b []byte) (rlpItem, error) {
	it, rest, err := rlpNext(b)
	if err != nil || len(rest) != 0 {
		return it, errRLP
	}
	return it, rlpInside(it, 1)
}

func rlpInside(it rlpItem, depth int) error {
	if !it.list {
		return nil
	}
	if depth > maxLists {
		return errRLP
	}
	for b := it.body; len(b) > 0; {
		child, rest, err := rlpNext(b)
		if err != nil {
			return err
		}
		if err := rlpInside(child, depth+1); err != nil {
			return err
		}
		b = rest
	}
	return nil
}

// rlpFields gives the items of a list, when there are at least least and at most most of them.
func rlpFields(it rlpItem, least, most int) ([]rlpItem, bool) {
	if !it.list {
		return nil, false
	}
	var out []rlpItem
	for b := it.body; len(b) > 0; {
		child, rest, err := rlpNext(b)
		if err != nil || len(out) == most {
			return nil, false
		}
		out = append(out, child)
		b = rest
	}
	return out, len(out) >= least
}

// rlpNumber reads an integer of at most size bytes as a word.
func rlpNumber(it rlpItem, size int) (w word, ok bool) {
	if it.list || len(it.body) > size || (len(it.body) > 0 && it.body[0] == 0) {
		return w, false
	}
	copy(w[32-len(it.body):], it.body)
	return w, true
}

func rlpUint64(it rlpItem) (uint64, bool) {
	w, ok := rlpNumber(it, 8)
	n, _ := low64(w)
	return n, ok
}

// rlpIndex is the RLP of a number, the key in the tries of a block.
func rlpIndex(n uint64) []byte {
	if n == 0 {
		return []byte{0x80}
	}
	if n < 0x80 {
		return []byte{byte(n)}
	}
	w := wordOf(n)
	i := 24
	for w[i] == 0 {
		i++
	}
	return append([]byte{0x80 + byte(32-i)}, w[i:]...)
}
