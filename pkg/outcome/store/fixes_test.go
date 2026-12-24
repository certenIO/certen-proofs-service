package store_test

import (
	"errors"
	"reflect"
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
	claim := func(of, envelope string) store.WriteBack {
		return store.WriteBack{Key: key, Account: "acc://a", Worker: "w", Evidence: hashed(of), Entry: []byte(of), EntryHash: entry.Hash([]byte(of)), Envelope: []byte("e"), EnvelopeTx: hashed(envelope), Expire: 100}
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
	found := claim("two", "") // it stood on the account, and this store did not know
	found.Tx, found.Position, found.Receipt = hashed("a2"), 10, []byte(`{"a": 2}`)
	ok(s.LandFix(ctx, found))
	nowhere := claim("three", "")
	if s.LandFix(ctx, nowhere) == nil {
		t.Fatal("landed nowhere")
	}
	list, err = s.Fixes(ctx)
	ok(err)
	var got []string
	for _, x := range mine(list) {
		got = append(got, x.State+" "+string(x.Entry))
		if x.State == store.Landed && (x.Tx == "" || x.Position == 0 || len(x.Receipt) == 0 || x.Evidence != hashed(string(x.Entry)) || x.Since.IsZero()) {
			t.Fatalf("%+v", x)
		}
	}
	if want := []string{"not_sent one", "written one", "written two"}; !reflect.DeepEqual(got, want) {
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
		"and that file's block is gone":   {[]store.Correction{gone("wa", "x"), other, gone("w2", "y")}, want{"", false, "file 2"}},
	} {
		for i := range c.lines {
			c.lines[i].ID = int64(i + 1)
		}
		is := store.Stand(state("a"), c.lines)
		got := ""
		for _, x := range is.Changes {
			got += x.State.Evidence + ": " + x.Hash + ">" + x.Found + "; "
		}
		if got != c.list || is.Stands != c.stands || is.Now.File != c.file {
			t.Errorf("%s: %q %+v, want %+v", name, got, is, c.want)
		}
	}
}
