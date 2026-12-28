package zkev

import "testing"

// masked is an ABI encoding with a mark on each bit that belongs to a value: any other bit has one right value.
type masked struct{ b, free []byte }

func (m *masked) add(b []byte, free func(i int) byte) {
	for i, x := range b {
		m.b, m.free = append(m.b, x), append(m.free, free(i))
	}
}

func (m *masked) fixed(b []byte) { m.add(b, func(int) byte { return 0 }) }

// value adds a word whose last n bytes are free.
func (m *masked) value(n int) {
	w := word{}
	for i := 32 - n; i < 32; i++ {
		w[i] = 0xa5
	}
	m.add(w[:], func(i int) byte {
		if i < 32-n {
			return 0
		}
		return 0xff
	})
}

func (m *masked) boolean() {
	w := wordOf(1)
	m.add(w[:], func(i int) byte { return byte(i / 31) })
}

// bytes gives a length, the bytes and the padding.
func maskedBytes(n int) masked {
	var m masked
	m.fixed(wordBytes(uint64(n)))
	b := make([]byte, n)
	for i := range b {
		b[i] = 0xff
	}
	m.add(b, func(int) byte { return 0xff })
	m.fixed(make([]byte, (32-n%32)%32))
	return m
}

func (m *masked) join(o masked) { m.b, m.free = append(m.b, o.b...), append(m.free, o.free...) }

// withTails is a tuple: the head with places for offsets, and the tails after it.
func withTails(head []any) masked {
	size := 0
	for _, h := range head {
		if x, ok := h.(masked); ok && h != nil {
			size += len(x.b)
		} else {
			size += 32
		}
	}
	var out, tail masked
	for _, h := range head {
		switch x := h.(type) {
		case masked:
			out.join(x)
		case *masked:
			out.fixed(wordBytes(uint64(size + len(tail.b))))
			tail.join(*x)
		}
	}
	out.join(tail)
	return out
}

func maskedValue(sizes ...int) (m masked) {
	for _, n := range sizes {
		m.value(n)
	}
	return m
}

func maskedCalls(datas ...int) masked {
	var items []any
	for _, n := range datas {
		yes := masked{}
		yes.boolean()
		data := maskedBytes(n)
		call := withTails([]any{maskedValue(20, 32), &data, maskedValue(32), yes})
		items = append(items, &call)
	}
	out := masked{}
	out.fixed(wordBytes(uint64(len(datas))))
	out.join(withTails(items))
	return out
}

// TestDirect: a call is direct only in its one canonical encoding (ZKEV1.md 6.2, 7.3). Every bit is turned once.
func TestDirect(t *testing.T) {
	list := func(sizes ...int) *masked {
		m := masked{}
		m.fixed(wordBytes(2))
		m.join(maskedValue(sizes...))
		return &m
	}
	bytesOf := func(n int) *masked { m := maskedBytes(n); return &m }
	fields := maskedValue(4, 32, 32, 8, 8, 32)
	calls, none := maskedCalls(31, 0, 32), maskedCalls()
	// Two steps leave two bits for their sides, and two sections one bit for the index.
	var sides, index masked
	last := func(m *masked, bits byte) {
		m.add(make([]byte, 32), func(i int) byte { return byte(i/31) * bits })
	}
	last(&sides, 3)
	last(&index, 1)
	for _, c := range []struct {
		name     string
		selector []byte
		args     masked
		direct   func([]byte) bool
	}{
		{"execute", selectorExecute, withTails([]any{fields, &calls, maskedValue(20), bytesOf(32)}),
			func(b []byte) bool { return directKernelCall(b, 1) }},
		{"execute-nothing", selectorExecute, withTails([]any{fields, &none, maskedValue(20), bytesOf(0)}),
			func(b []byte) bool { return directKernelCall(b, 1) }},
		{"control", selectorControl, withTails([]any{fields, list(1, 20, 32, 1, 20, 32), maskedValue(32, 20), bytesOf(31)}),
			func(b []byte) bool { return directKernelCall(b, 2) }},
		{"prove-4", selectorProve4, withTails([]any{bytesOf(64), bytesOf(31), bytesOf(32)}),
			func(b []byte) bool { return parseProofCall(b, 4) != nil }},
		{"prove-5", selectorProve5, withTails([]any{bytesOf(64), list(32, 32), bytesOf(31), bytesOf(32)}),
			func(b []byte) bool { return parseProofCall(b, 5) != nil }},
		{"record-leaf", selectorRecordLeaf, withTails([]any{bytesOf(416), bytesOf(320), list(32, 32), sides}),
			func(b []byte) bool { return parseLeafCall(b) != nil }},
		{"prove-batch", selectorProveBatch, withTails([]any{bytesOf(96), list(32, 32), bytesOf(832), index, bytesOf(356), bytesOf(260)}),
			func(b []byte) bool { return parseBatchCall(b) != nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			input := append(append([]byte{}, c.selector...), c.args.b...)
			free := append(make([]byte, 4), c.args.free...)
			if !c.direct(input) {
				t.Fatal("the canonical call is not direct")
			}
			for i := range input {
				for bit := byte(1); bit != 0; bit <<= 1 {
					input[i] ^= bit
					if got, want := c.direct(input), free[i]&bit != 0; got != want {
						t.Errorf("bit %x of byte %d turned: direct is %v", bit, i, got)
					}
					input[i] ^= bit
				}
			}
			for n := 0; n < len(input); n++ {
				if c.direct(input[:n]) {
					t.Errorf("direct with %d of %d bytes", n, len(input))
				}
			}
			for _, more := range []int{1, 32} {
				if c.direct(append(input[:len(input):len(input)], make([]byte, more)...)) {
					t.Errorf("direct with %d bytes more", more)
				}
			}
		})
	}
	// The call of one kind is not the call of the other.
	x := withTails([]any{fields, &calls, maskedValue(20), bytesOf(32)})
	if directKernelCall(append(append([]byte{}, selectorExecute...), x.b...), 2) {
		t.Error("execute counts as control")
	}
}
