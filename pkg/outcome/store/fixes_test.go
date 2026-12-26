package store_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func hashed(b string) string { return evidence.Hash([]byte(b)) }

// fixes are the entries of corrections: one for each leg and evidence, one open at a time, for written legs only. The leg stays what it was.
func fixes(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := store.Key{ChainID: 4713, Kernel: "0x" + hashed("k")[26:], Kind: 1, TxHash: hashed("fixed")}
	file := []byte("a file of a written leg")
	is := store.State{Phase: store.Verified, Status: "executed", Block: 7, Time: 8, BlockHash: hashed("b"), Evidence: hashed("c"), Size: 6, File: evidence.Hash(file), Tx: hashed("t")}
	ok(errors.Join(s.AddLeg(ctx, store.Leg{Key: key, Operators: 2}), s.PutFile(ctx, is.File, file), s.SetState(ctx, key, is)))
	claim := func(of, envelope string) store.WriteBack { // of the entry before, which is another one for "two"
		return store.WriteBack{Key: key, Corrects: map[bool]string{true: hashed("one's own"), false: hashed("eh")}[of == "two"], Account: "acc://a", Worker: "w", Evidence: hashed(of), Entry: []byte(of), EntryHash: entry.Hash([]byte(of)), Envelope: []byte("e"), EnvelopeTx: hashed(envelope), Expire: 100}
	}
	if s.ClaimFix(ctx, claim("one", "e1")) == nil {
		t.Fatal("a correction of a leg that has no entry")
	}
	is.Phase, is.EntryTx, is.EntryHash = store.Written, hashed("et"), hashed("eh")
	ok(s.SetState(ctx, key, is))
	ok(s.ClaimFix(ctx, claim("one", "e1")))
	for name, c := range map[string]store.WriteBack{"the same again": claim("one", "e2"), "another while one is open": claim("two", "e3")} {
		if err := s.ClaimFix(ctx, c); !errors.Is(err, store.ErrClaimed) {
			t.Fatal(name, err)
		}
	}
	bare := claim("two", "e4")
	bare.Envelope = nil
	if s.ClaimFix(ctx, bare) == nil {
		t.Fatal("a claim without an envelope")
	}
	list, err := s.Fixes(ctx)
	ok(err)
	mine := func(all []store.WriteBack) (out []store.WriteBack) {
		for _, x := range all {
			if x.Key == key {
				out = append(out, x)
			}
		}
		return out
	}
	first := mine(list)[0]
	if s.GiveUpFix(ctx, first.ID, 100) == nil {
		t.Fatal("given up before its end")
	}
	ok(s.GiveUpFix(ctx, first.ID, 101))
	if err := s.GiveUpFix(ctx, first.ID, 101); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	ok(s.ClaimFix(ctx, claim("one", "e5")))
	landed := claim("one", "")
	landed.Tx, landed.Position, landed.Receipt = hashed("a1"), 9, []byte(`{"a": 1}`)
	ok(s.LandFix(ctx, landed, []byte(`{"phase":"corrected"}`)))
	if err := s.LandFix(ctx, landed); !errors.Is(err, store.ErrClaimed) {
		t.Fatal(err)
	}
	for name, c := range map[string]store.WriteBack{"a second correction of one entry": claim("other", "e6"), "the same bytes": func() store.WriteBack { c := claim("one", "e7"); c.Corrects = hashed("z"); return c }()} {
		if err := s.ClaimFix(ctx, c); !errors.Is(err, store.ErrClaimed) {
			t.Fatal(name, err)
		}
	}
	rival := claim("rival", "") // another worker has corrected the same entry, and that stands on the account
	rival.Tx, rival.Position, rival.Receipt = hashed("a3"), 8, []byte(`{"a": 3}`)
	ok(s.LandFix(ctx, rival))
	found := claim("two", "") // it stood on the account, and this store did not know
	found.Tx, found.Position, found.Receipt = hashed("a2"), 10, []byte(`{"a": 2}`)
	ok(s.LandFix(ctx, found))
	if err := s.ClaimFix(ctx, func() store.WriteBack { c := claim("three", "e8"); c.Corrects = found.Corrects; return c }()); !errors.Is(err, store.ErrClaimed) {
		t.Fatal("an entry that another worker has corrected", err)
	}
	back := claim("back", "e9") // the first outcome holds again: its evidence does not matter, only the entry before it
	back.Evidence, back.Corrects = hashed("one"), found.EntryHash
	ok(s.ClaimFix(ctx, back))
	back.Tx, back.Position, back.Receipt = hashed("a4"), 11, []byte(`{"a": 4}`)
	ok(s.LandFix(ctx, back))
	nowhere := claim("three", "")
	if s.LandFix(ctx, nowhere) == nil {
		t.Fatal("landed nowhere")
	}
	list, err = s.Fixes(ctx)
	ok(err)
	var got []string
	for _, x := range mine(list) {
		got = append(got, x.State+" "+string(x.Entry))
		if x.State == store.Landed && (x.Tx == "" || x.Position == 0 || len(x.Receipt) == 0 || x.Corrects == "" || string(x.Entry) != "back" && x.Evidence != hashed(string(x.Entry)) || x.Since.IsZero()) {
			t.Fatalf("%+v", x)
		}
	}
	if want := []string{"not_sent one", "written one", "written rival", "written two", "written back"}; !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	if x, err := s.State(ctx, key); err != nil || x != is {
		t.Fatalf("the leg has changed: %+v %v", x, err)
	}
	if all, err := s.WriteBacks(ctx, store.Landed); err != nil || len(mine(all)) != 0 {
		t.Fatal("a correction is among the entries of legs", err)
	}
	if said, err := s.Pushes(ctx, key); err != nil || len(said) != 1 || string(said[0].Body) != `{"phase":"corrected"}` {
		t.Fatal(said, err)
	}
}

// Of two corrections of one entry the one that stands first on the account counts, and what follows the other one does not.
func TestChainEnd(t *testing.T) {
	row := func(position uint64, hash, corrects string) store.WriteBack {
		return store.WriteBack{State: store.Landed, Position: position, EntryHash: hash, Corrects: corrects}
	}
	claimed := row(9, "x", "b")
	claimed.State = store.Claimed
	for name, c := range map[string]struct {
		rows []store.WriteBack
		want string
	}{
		"none":                    {nil, ""},
		"the entry itself":        {[]store.WriteBack{row(1, "a", "")}, ""},
		"a chain, in any order":   {[]store.WriteBack{row(3, "c", "b"), row(2, "b", "a")}, "c"},
		"a fork":                  {[]store.WriteBack{row(4, "z", "a"), row(2, "b", "a")}, "b"},
		"what follows the other":  {[]store.WriteBack{row(4, "z", "a"), row(2, "b", "a"), row(5, "y", "z")}, "b"},
		"and what follows it":     {[]store.WriteBack{row(4, "z", "a"), row(2, "b", "a"), row(5, "y", "z"), row(6, "c", "b")}, "c"},
		"one that is not written": {[]store.WriteBack{row(2, "b", "a"), claimed}, "b"},
	} {
		got := ""
		if end := store.ChainEnd("a", c.rows); end != nil {
			got = end.EntryHash
		}
		if got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What counts after the lines of a leg, and whether the chain has its blocks.
func TestStand(t *testing.T) {
	state := func(name string) store.State {
		return store.State{Phase: store.Verified, Evidence: "core " + name, BlockHash: name, File: "file " + name}
	}
	gone := func(hash, found string) store.Correction {
		return store.Correction{About: store.Replaced, Number: 5, Hash: hash, Found: found}
	}
	back := func(hash string) store.Correction {
		return store.Correction{About: store.Restored, Number: 5, Hash: hash}
	}
	now := func(name string) store.Correction {
		s := state(name)
		return store.Correction{About: store.Outcome, Hash: name, State: &s, Blocks: []store.Block{{Hash: name}, {Hash: "w" + name}}}
	}
	ruled := func(name string) store.Correction { // a person says that it holds, with the block that decided the own one
		c := now(name)
		c.Hash, c.Found, c.Blocks = "a", "a", []store.Block{{Hash: "a"}, {Hash: "w" + name}}
		c.State.BlockHash = "a"
		return c
	}
	shown := ruled("a") // with another file than the leg's own
	shown.State.File = "file 2"
	old := ruled("a") // with the file of before, which names a block that is gone
	old.Blocks = []store.Block{{Hash: "a"}, {Hash: "wa", Gone: true}}
	other := now("a") // the same core, with another later block in its file
	other.Blocks, other.State.File = []store.Block{{Hash: "a"}, {Hash: "w2"}}, "file 2"
	type want struct {
		list   string
		stands bool
		file   string
	}
	for name, c := range map[string]struct {
		lines []store.Correction
		want
	}{
		"nothing":                         {nil, want{"", true, "file a"}},
		"replaced":                        {[]store.Correction{gone("a", "b")}, want{"", false, "file a"}},
		"and restored":                    {[]store.Correction{gone("a", "b"), back("a")}, want{"", true, "file a"}},
		"another outcome":                 {[]store.Correction{gone("a", "b"), now("b")}, want{"core b: a>b; ", true, "file b"}},
		"whose block is gone":             {[]store.Correction{gone("a", "b"), now("b"), gone("b", "c")}, want{"core b: a>b; ", false, "file b"}},
		"a third one":                     {[]store.Correction{gone("a", "b"), now("b"), gone("wb", "c"), now("c")}, want{"core b: a>b; core c: wb>c; ", true, "file c"}},
		"the own one again":               {[]store.Correction{gone("a", "b"), now("b"), back("a")}, want{"core b: a>b; core a: b>a; ", true, "file a"}},
		"not while another block is gone": {[]store.Correction{gone("a", "b"), gone("wa", "x"), now("b"), back("a")}, want{"core b: wa>x; ", true, "file b"}},
		"and the second again":            {[]store.Correction{gone("a", "b"), now("b"), back("a"), gone("b", "a"), gone("a", "b"), now("b")}, want{"core b: a>b; core a: b>a; core b: a>b; ", true, "file b"}},
		"the same outcome, another file":  {[]store.Correction{gone("wa", "x"), other}, want{"", true, "file 2"}},
		"a person rules":                  {[]store.Correction{ruled("b")}, want{"core b: a>a; ", true, "file b"}},
		"and for the own one":             {[]store.Correction{ruled("b"), ruled("a")}, want{"core b: a>a; core a: a>a; ", true, "file a"}},
		"he rules, and the own one's later block comes back": {[]store.Correction{gone("wa", "x"), ruled("b"), back("wa")}, want{"core b: a>a; ", true, "file b"}},
		"he rules, and the block is gone":                    {[]store.Correction{ruled("b"), gone("a", "c")}, want{"core b: a>a; ", false, "file b"}},
		"and is there again":                                 {[]store.Correction{ruled("b"), gone("a", "c"), back("a")}, want{"core b: a>a; ", true, "file b"}},
		"the own one stands, in spite of a later block":      {[]store.Correction{gone("wa", "x"), ruled("a")}, want{"", true, "file a"}},
		"a later block of that file comes back":              {[]store.Correction{shown, gone("wa", "x"), back("wa")}, want{"", true, "file 2"}},
		"OLD: he holds to the file of before":                {[]store.Correction{gone("wa", "x"), old}, want{"", true, "file a"}},
		"OLD: another block of before is gone as well":        {[]store.Correction{gone("wa", "x"), old, gone("w9", "x")}, want{"", true, "file a"}},
		"and that file was made again":                       {[]store.Correction{gone("wa", "x"), old, other}, want{"", true, "file 2"}},
		"and its block has come back":                        {[]store.Correction{gone("wa", "x"), old, back("wa")}, want{"", true, "file a"}},
		"and that file's block is gone":                      {[]store.Correction{gone("wa", "x"), other, gone("w2", "y")}, want{"", false, "file 2"}},
	} {
		for i := range c.lines {
			c.lines[i].ID = int64(i + 1)
		}
		is := store.Stand(state("a"), c.lines)
		if is.Old != strings.HasPrefix(name, "OLD:") || slices.ContainsFunc(is.Blocks, func(b store.Block) bool { return b.Gone }) {
			t.Errorf("%s: its file is old: %v, on %v", name, is.Old, is.Blocks)
		}
		got := ""
		for _, x := range is.Changes {
			got += x.State.Evidence + ": " + x.Hash + ">" + x.Found + "; "
		}
		if got != c.list || is.Stands != c.stands || is.Now.File != c.file {
			t.Errorf("%s: %q %+v, want %+v", name, got, is, c.want)
		}
	}
}

// The entry of a correction names the block that the outcome before has lost, and by a ruling the one that decided it.
func TestReplacementByARuling(t *testing.T) {
	state := func(name string, block uint64) *store.State {
		return &store.State{Phase: store.Verified, Evidence: "core " + name, Block: block, BlockHash: "a", File: "file " + name}
	}
	own := *state("a", 5)
	rule := func(name string) store.Correction {
		return store.Correction{About: store.Outcome, Number: 5, Hash: "a", Found: "a", State: state(name, 5), Blocks: []store.Block{{Hash: "a"}}}
	}
	third := *state("c", 5)
	third.BlockHash = "c"
	lines := []store.Correction{{About: store.Replaced, Number: 7, Hash: "wa", Found: "x"}, rule("b"), {About: store.Replaced, Number: 5, Hash: "a", Found: "c"},
		{About: store.Outcome, Number: 5, Hash: "c", State: &third, Blocks: []store.Block{{Hash: "c"}}}}
	for i := range lines {
		lines[i].ID = int64(i + 1)
	}
	for name, x := range map[string]struct {
		n        int
		evidence string
		want     store.Change
	}{
		"ruled, though a later block was replaced before":   {2, "core a", store.Change{Number: 5, Hash: "a", Found: "a"}},
		"the block is replaced, and the ruling was written": {4, "core b", store.Change{Number: 5, Hash: "a", Found: "c"}},
		"the block is replaced, and it was not":             {4, "core a", store.Change{Number: 5, Hash: "a", Found: "c"}},
	} {
		if got := store.Replacement(own, lines[:x.n], x.evidence); got.Number != x.want.Number || got.Hash != x.want.Hash || got.Found != x.want.Found {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if store.Overruled(own, lines[:1], "core a") || !store.Overruled(own, lines, "core a") || store.Overruled(own, append(lines[:2:2], rule("a")), "core a") || !store.Overruled(own, append(lines[:2:2], rule("a")), "core b") {
		t.Error("what a person has ruled against is not known")
	}
}
