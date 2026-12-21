package rules

import (
	"reflect"
	"testing"
)

func TestReleaseVectors(t *testing.T) {
	var v struct {
		Format, Book string
		Cases        []struct {
			Name  string
			Reads []ListRead
			D     uint64
			Hold  string
			Want  *Release
			Void  []string // of the first reading's entries
		}
		// Gate: worker and gate each hold valid releases; same says whether they judge a block of time D by one release.
		Gate []struct {
			Name         string
			Worker, Gate []Release
			D            uint64
			Same         bool
		}
	}
	read(t, "release_vectors.json", &v)
	if len(v.Cases) < 28 || len(v.Gate) < 11 {
		t.Fatalf("%d and %d cases", len(v.Cases), len(v.Gate))
	}
	for _, c := range v.Gate {
		if got := SameRelease(c.Worker, c.Gate, c.D); got != c.Same {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
	for _, c := range v.Cases {
		got, hold, err := ReleaseAt(v.Book, c.Reads, c.D)
		want := Release{}
		if c.Want != nil {
			want = *c.Want
		}
		if err != nil || hold != c.Hold || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %q %v, want %+v %q", c.Name, got, hold, err, want, c.Hold)
		}
		if _, void, err := ValidReleases(v.Book, c.Reads[0].Entries); err != nil || !reflect.DeepEqual(void, c.Void) {
			t.Errorf("%s: void %q %v, want %q", c.Name, void, err, c.Void)
		}
	}
}

// Over random lists with every kind of bad entry: whoever reads at or after D, and whenever, gets the same release. It would not be
// so for a reading one second before D.
func TestEveryReadingGivesOneRelease(t *testing.T) {
	early := 0
	for seed := range uint64(20000) {
		r := newWorld(seed).r
		var all []ListEntry
		now := uint64(50000)
		for p := range uint64(1 + r.IntN(7)) {
			now += uint64(r.IntN(4000))
			e := ListEntry{MainChain: r.IntN(8) > 0, Position: p, Time: now, Book: pick(r, "b", "b", "b", "b", "x")}
			if r.IntN(8) > 0 {
				e.Release = &Release{ValidFrom: now + uint64(r.IntN(5))*1200, Rows: []Row{{Adapter: dec(p)}}}
			}
			all = append(all, e)
		}
		d := 50000 + uint64(r.IntN(30000))
		at := func(node uint64) (Release, bool) {
			n := 0
			for n < len(all) && all[n].Time <= node {
				n++
			}
			x, hold, err := ReleaseAt("b", []ListRead{{"one", max(node, d), all[:n]}, {"two", max(node, d), all[:n]}}, d)
			if err != nil {
				t.Fatal(err)
			}
			return x, hold == ""
		}
		want, ok := at(d)
		for _, node := range []uint64{d + 1, d + 900, d + 3600, d + 9000, d + 100000} {
			got, _ := at(node)
			if ok && !reflect.DeepEqual(got, want) {
				t.Fatalf("seed %d: D %d, read at D %+v, at %d %+v\n%+v", seed, d, want, node, got, all)
			}
		}
		// what a node that stood two hours before D would have said, if it were believed
		if got, had := at(d - 7200); had && ok && !reflect.DeepEqual(got, want) {
			early++
		}
	}
	if early == 0 {
		t.Error("an early reading never differs: the test sees nothing")
	}
}

func TestAListThatCannotBeIsRefused(t *testing.T) {
	x := &Release{Rows: []Row{{}}}
	for name, es := range map[string][]ListEntry{
		"a position twice":    {{MainChain: true, Position: 1, Release: x}, {MainChain: true, Position: 1, Release: x}},
		"time runs backwards": {{MainChain: true, Time: 5, Release: x}, {MainChain: true, Position: 1, Time: 4, Release: x}},
	} {
		if _, _, err := ValidReleases("", es); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
