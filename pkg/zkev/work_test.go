package zkev

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The work and the memory that a hostile file can ask for (ZKEV1.md 2.2).

func emptyItems(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = []byte{}
	}
	return out
}

// slotKeys gives slots whose hashes begin with these nibbles and go on with another one than not.
func slotKeys(n int, prefix []byte, not byte) (keys []word) {
	for i := uint64(0); len(keys) < n; i++ {
		k := wordOf(i)
		h := keccak(k[:])
		if at := nibbles(h[:]); bytes.Equal(at[:len(prefix)], prefix) && at[len(prefix)] != not {
			keys = append(keys, k)
		}
	}
	return keys
}

// within fails when f takes longer. The limits are far above the time of work that is done once for each byte.
func within(t *testing.T, most time.Duration, what string, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if took := time.Since(start); took > most {
		t.Errorf("%s took %s", what, took)
	}
}

// TestNestedNodes: what lies inside a node is read once, not once for each slot that goes through it.
func TestNestedNodes(t *testing.T) {
	bulk := make(rlpRaw, 0, 4<<20)
	bulk = append(bulk, 0xfa, 0x40, 0, 0)
	bulk = append(bulk, bytes.Repeat([]byte{1}, 4<<20)...)
	node := rlpList(append(emptyItems(15), bulk, []byte{}))
	for i := 0; i < 2; i++ {
		node = append(rlpList{node}, emptyItems(16)...)
	}
	raw := enc(node)
	a := address{1}
	at := keccak(a[:])
	root := keccak(raw)
	b := &trieBuilder{}
	state := b.root([]entry{{nibbles(at[:]), enc(rlpList{[]byte{}, []byte{}, root[:], make([]byte, 32)})}})
	p := newStateProof(state, &nodeSet{hexes: bareHex(sortedNodes(append(b.nodes, raw)))})
	if err := p.nodes.open(); err != nil {
		t.Fatal(err)
	}
	keys := slotKeys(1024, []byte{0, 0}, 15)
	within(t, 10*time.Second, "1,024 slots through a node of 4 MB", func() {
		for _, k := range keys {
			if r, err := p.slot(a, k); err != nil || !r.known || !isZero(r.value) {
				t.Fatal(r, err)
			}
		}
	})
	if p.nodes.unused() {
		t.Error("a node was not used")
	}
}

// oneForAll is a trie in which every key of 32 bytes leads to the same value.
func oneForAll(value []byte) (root word, nodes [][]byte) {
	node := enc(rlpList(append(emptyItems(16), value)))
	for i := 0; i < 64; i++ {
		nodes = append(nodes, node)
		h := keccak(node)
		all := emptyItems(17)
		for j := 0; j < 16; j++ {
			all[j] = h[:]
		}
		node = enc(rlpList(all))
	}
	return keccak(node), append(nodes, node)
}

// TestLargeAccount: an account is read once, also when many addresses lead to it or a walk is taken back.
func TestLargeAccount(t *testing.T) {
	bulk := append(rlpRaw{0xfa, 0x40, 0, 0}, bytes.Repeat([]byte{1}, 4<<20)...)
	root, nodes := oneForAll(enc(rlpList{bulk, []byte{}, emptyRoot[:], make([]byte, 32)}))
	p := newStateProof(root, &nodeSet{hexes: bareHex(sortedNodes(nodes))})
	if err := p.nodes.open(); err != nil {
		t.Fatal(err)
	}
	within(t, 10*time.Second, "1,024 addresses that lead to one account of 4 MB", func() {
		for i := 0; i < 1024; i++ {
			if r, err := p.slot(address{byte(i), byte(i >> 8)}, word{}); err != nil || !r.known {
				t.Fatal(r, err)
			}
		}
	})
	within(t, 10*time.Second, "1,024 walks that are taken back", func() {
		for i := 0; i < 1024; i++ {
			whole, err := p.try(func() (bool, error) {
				_, err := p.account(address{9})
				return false, err
			})
			if whole || err != nil {
				t.Fatal(whole, err)
			}
		}
	})
}

// TestTakenBack: a walk that is taken back leaves its nodes unused, and the next one counts again.
func TestTakenBack(t *testing.T) {
	root, nodes := oneForAll(enc(rlpList{[]byte{}, []byte{}, emptyRoot[:], make([]byte, 32)}))
	p := newStateProof(root, &nodeSet{hexes: bareHex(sortedNodes(nodes))})
	if err := p.nodes.open(); err != nil {
		t.Fatal(err)
	}
	read := func(whole bool) {
		if _, err := p.try(func() (bool, error) { _, err := p.account(address{}); return whole, err }); err != nil {
			t.Fatal(err)
		}
	}
	if read(false); !p.nodes.unused() {
		t.Error("the nodes of a walk that was taken back count as used")
	}
	if read(true); p.nodes.unused() {
		t.Error("the nodes of the second walk do not count as used")
	}
}

// TestManySegments: the list ends at the first segment that does not rise, and holds little for each one that does.
func TestManySegments(t *testing.T) {
	memory := func(f func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	same := `["0x"` + strings.Repeat(`,"0x"`, 2_000_000) + `]`
	var err error
	if used := memory(func() { err = readSegments(same, &file{}) }); nameOf(err) != "format" || used > 32<<20 {
		t.Errorf("%v with %d bytes", err, used)
	}
}
