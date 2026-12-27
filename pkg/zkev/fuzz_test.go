package zkev

import (
	"encoding/json"
	"io/fs"
	"sort"
	"strings"
	"testing"
)

func fuzzBases(f *testing.F) (bases []any, list *ReleaseList) {
	folder, err := roomFolder()
	if err != nil {
		f.Fatal(err)
	}
	names, err := fs.Glob(folder, "bases/*.json")
	if err != nil || len(names) == 0 {
		f.Fatal("no bases", err)
	}
	sort.Strings(names)
	for _, n := range names {
		bases = append(bases, readRoom(f, n))
	}
	b, err := fs.ReadFile(folder, "release-lists/test-only-two-releases.json")
	if err != nil {
		f.Fatal(err)
	}
	if list, err = ParseReleaseList(b); err != nil {
		f.Fatal(err)
	}
	return bases, list
}

// holdsTogether checks what is true of every answer.
func holdsTogether(t *testing.T, data []byte, list *ReleaseList) {
	a, err := Verify(data, Options{ReleaseList: list})
	if err != nil {
		t.Fatalf("a file led to no answer: %v", err)
	}
	if a.Verdict == Verified {
		t.Fatal("verified without any block that is authenticated")
	}
	if a.Reason == nil || a.Detail == "" || len(a.Summary) == 0 || a.IntentProven != nil {
		t.Fatalf("the answer does not hold together: %s", a.JSON())
	}
	if (a.Outcome == nil) != (a.ActionKey == nil) || (a.Outcome == nil) != (a.Effects == nil) {
		t.Fatalf("a part of the outcome: %s", a.JSON())
	}
	if a.Verdict == Refused && (a.Outcome != nil || len(a.Blocks) > 0) {
		t.Fatalf("a refusal with an outcome: %s", a.JSON())
	}
	if !json.Valid(a.JSON()) || a.Text() == "" {
		t.Fatal("the answer cannot be written")
	}
}

// FuzzVerify gives any bytes.
func FuzzVerify(f *testing.F) {
	bases, list := fuzzBases(f)
	for _, b := range bases {
		f.Add(canonicalBytes(f, b))
	}
	f.Fuzz(func(t *testing.T, data []byte) { holdsTogether(t, data, list) })
}

// leaves lists the strings and numbers of a tree, each as a function that changes it.
func leaves(v any, set func(any), see func(old any, set func(any))) {
	switch x := v.(type) {
	case object:
		var keys []string
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			leaves(x[k], func(n any) { x[k] = n }, see)
		}
	case []any:
		see(v, set)
		for i := range x {
			leaves(x[i], func(n any) { x[i] = n }, see)
		}
	default:
		see(v, set)
	}
}

// FuzzFile changes values inside a true file and keeps it canonical, so that the deep checks see the change.
func FuzzFile(f *testing.F) {
	bases, list := fuzzBases(f)
	for i := range bases {
		f.Add(uint8(i), uint16(3*i), uint16(7*i), []byte{1}, uint16(9), uint16(40), []byte{0xff, 0})
	}
	f.Fuzz(func(t *testing.T, base uint8, leafA, atA uint16, withA []byte, leafB, atB uint16, withB []byte) {
		var root any
		d := json.NewDecoder(strings.NewReader(string(canonicalBytes(t, bases[int(base)%len(bases)]))))
		d.UseNumber()
		if err := d.Decode(&root); err != nil {
			t.Fatal(err)
		}
		change := func(leaf, at uint16, with []byte) {
			var all []func()
			leaves(root, func(n any) { root = n }, func(old any, set func(any)) {
				all = append(all, func() {
					switch x := old.(type) {
					case []any:
						if len(x) == 0 {
							return
						}
						i := int(at) % len(x)
						switch {
						case len(with) == 0:
							set(append(x[:i:i], x[i+1:]...))
						case with[0]%2 == 0:
							set(append(append(x[:i:i], x[i]), x[i:]...))
						default:
							j := int(with[0]) % len(x)
							x[i], x[j] = x[j], x[i]
						}
					case string:
						if !strings.HasPrefix(x, "0x") {
							set(x + string(with))
							return
						}
						b := unhex(x[2:])
						if len(b) == 0 {
							set(hexOf(with))
							return
						}
						i := int(at) % len(b)
						for j := 0; j < len(with) && i+j < len(b); j++ {
							b[i+j] ^= with[j]
						}
						set(hexOf(b))
					case json.Number:
						set(int(at))
					case nil:
						set(hexOf(with))
					}
				})
			})
			all[int(leaf)%len(all)]()
		}
		change(leafA, atA, withA)
		change(leafB, atB, withB)
		if file, ok := root.(object); ok && file["core"] != nil {
			(&synthFile{file: file}).fixCores(t)
		}
		holdsTogether(t, canonicalBytes(t, root), list)
	})
}

func (s *synthFile) fixCores(t testing.TB) {
	h := sha(canonicalBytes(t, s.file["core"]))
	additions, _ := s.file["additions"].([]any)
	for _, a := range additions {
		if a, ok := a.(object); ok && a["core"] != nil {
			a["core"] = hexOf(h[:])
		}
	}
}

// FuzzRLP: what is taken as RLP is the only form of what it holds.
func FuzzRLP(f *testing.F) {
	for _, s := range []string{"\x80", "\xc0", "\x81\x80", "\xc2\x01\x02", "\xb8\x38" + strings.Repeat("a", 56), "\xf8\x38" + strings.Repeat("a", 56)} {
		f.Add([]byte(s))
	}
	var again func(it rlpItem) any
	again = func(it rlpItem) any {
		if !it.list {
			return it.body
		}
		out := rlpList{}
		for rest := it.body; len(rest) > 0; {
			i, after, err := rlpNext(rest)
			if err != nil {
				return nil
			}
			out, rest = append(out, again(i)), after
		}
		return out
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		it, err := rlpWhole(data)
		if err != nil {
			return
		}
		if got := enc(again(it)); string(got) != string(data) {
			t.Fatalf("%x is taken, and its form is %x", data, got)
		}
	})
}

// FuzzTrie walks over nodes that are made of the input, and compares true tries with a map.
func FuzzTrie(f *testing.F) {
	f.Add([]byte{0xc2, 0x20, 0x01}, []byte{1, 2, 3}, uint8(3))
	f.Add([]byte{0xe2}, []byte{0xff}, uint8(0))
	f.Fuzz(func(t *testing.T, bad, key []byte, n uint8) {
		h := keccak(bad)
		(&nodeSet{byHash: map[word]*trieNode{h: {bytes: bad}}}).walk(h, key)

		slots := map[word]word{}
		for i := 0; i <= int(n)%50; i++ {
			slots[keccak(key, []byte{byte(i)})] = wordOf(uint64(i))
		}
		a := address{1}
		root, nodes := synthState(map[address]synthAccount{a: {slots: slots}, {2}: {}})
		set := &nodeSet{hexes: bareHex(nodes)}
		if !set.load() {
			t.Fatal("the nodes do not rise")
		}
		p := newStateProof(root, set)
		for k, v := range slots {
			if r, err := p.slot(a, k); err != nil || !r.known || r.value != v {
				t.Fatalf("slot %x: %v %v", k, r, err)
			}
			k[0] ^= 1
			if r, err := p.slot(a, k); err != nil || !r.known || !isZero(r.value) {
				t.Fatalf("slot %x that is not there: %v %v", k, r, err)
			}
		}
	})
}

// FuzzPair changes proofs, programs and public values. A changed statement never holds.
func FuzzPair(f *testing.F) {
	var good vector
	for _, v := range readRoom(f, "pair-vectors.json").([]any) {
		if at(v, "expect", "verdict") == Verified {
			if err := json.Unmarshal(canonicalBytes(f, v), &good); err != nil {
				f.Fatal(err)
			}
			break
		}
	}
	if good.ProofA == nil {
		f.Fatal("no pair of proofs that holds")
	}
	f.Add(uint8(0), uint16(40), []byte{1})
	f.Add(uint8(1), uint16(4), []byte{0xff})
	f.Add(uint8(2), uint16(100), []byte{0x80})
	f.Add(uint8(3), uint16(0), []byte{1})
	f.Fuzz(func(t *testing.T, which uint8, at uint16, with []byte) {
		x := good
		text := []**string{&x.ProofA, &x.ProofB, &x.PublicValuesA, &x.ProgramA, &x.ProgramB}[which%5]
		b := hexText(*text)
		before := string(b)
		for i, w := range with {
			b[(int(at)+i)%len(b)] ^= w
		}
		*text = ptr(hexOf(b))
		x.PublicValuesB = x.PublicValuesA
		x.Programs = [][2]string{{*x.ProgramA, *x.ProgramB}}
		if err := x.runPair(); err == nil && string(b) != before && which%5 > 1 {
			t.Fatal("proofs hold for another statement")
		}
	})
}

// FuzzABI reads any bytes as calls.
func FuzzABI(f *testing.F) {
	f.Add(append(append([]byte{}, selectorProve4...), make([]byte, 200)...))
	f.Add(append(append([]byte{}, selectorProve5...), make([]byte, 200)...))
	f.Add(append(append([]byte{}, selectorExecute...), make([]byte, 600)...))
	f.Add(append(append([]byte{}, selectorControl...), make([]byte, 600)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		for version := uint64(4); version < 6; version++ {
			c := parseProofCall(data, version)
			if c == nil {
				continue
			}
			parts := [][]byte{abiPad(c.publicValues)}
			if version == 5 {
				list := wordBytes(uint64(len(c.chains)))
				for _, w := range c.chains {
					list = append(list, w[:]...)
				}
				parts = append(parts, list)
			}
			parts = append(parts, abiPad(c.proofA), abiPad(c.proofB))
			out, body := append([]byte{}, data[:4]...), []byte(nil)
			for _, p := range parts {
				out = append(out, wordBytes(uint64(32*len(parts)+len(body)))...)
				body = append(body, p...)
			}
			if string(out)+string(body) != string(data) {
				t.Fatal("a call is taken that is not in its canonical form")
			}
		}
		directKernelCall(data, 1)
		directKernelCall(data, 2)
		_, _ = parseIntent(data)
		_, _ = parseIndex(data)
	})
}

// FuzzLists gives any bytes as a release list and as a segment file: a caller hands both over beside the file. What is taken as a
// segment is the one text of its steps.
func FuzzLists(f *testing.F) {
	folder, err := roomFolder()
	if err != nil {
		f.Fatal(err)
	}
	list, err := fs.ReadFile(folder, "release-lists/test-only-two-releases.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(list)
	row, _ := realSteps(f)
	steps := at(readRoom(f, "bases/executed-cfdc0555.json"), "authorization", "steps", "updates", "rest").([]any)
	_, segment := segmentOf(f, row, steps)
	f.Add([]byte(segment))
	f.Fuzz(func(t *testing.T, data []byte) {
		if l, err := ParseReleaseList(data); err == nil {
			if l.SHA256() == "" || len(l.releases) == 0 || !json.Valid(data) {
				t.Fatal("a release list does not hold together")
			}
			for _, r := range l.releases {
				if why := r.wrong(); why != "" || l.find(r.id) != r {
					t.Fatal(why)
				}
			}
		}
		if steps, ok := readSegment(string(data), row.chainID, row.lightClient); ok {
			var v any
			d := json.NewDecoder(strings.NewReader(string(data)))
			d.UseNumber()
			if err := d.Decode(&v); err != nil || string(canonicalBytes(t, v)) != string(data) || len(steps) != len(at(v, "steps").([]any)) {
				t.Fatal("a segment is taken that is not in its canonical form")
			}
		}
	})
}
