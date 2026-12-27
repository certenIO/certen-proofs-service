package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// parts takes a file apart: its core, and the block of every addition that names one, by kind.
func parts(t *testing.T, file []byte) (core string, blocks map[string]string) {
	t.Helper()
	var f evidence.File
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	blocks = map[string]string{}
	for _, raw := range f.Additions {
		var a struct{ Kind, Block, Core string }
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		if a.Block == "" {
			continue
		}
		if a.Core != evidence.Hash(f.Core) {
			t.Fatalf("the %s stands beside another core", a.Kind)
		}
		blocks[a.Kind] = a.Block
	}
	return evidence.Hash(f.Core), blocks
}

// Two judgements of one outcome give two cores, here because a second release is in force. What stands beside the first core is made again on the blocks of now, and the
// reference verifier takes the new file with the first core. This leg needs every kind of file.
func TestWhatStandsBesideACoreIsMadeAnew(t *testing.T) {
	t.Parallel()
	w := wrapped(t)
	l := w.leg(cfdc, cfdcTime)
	x := w.worker(nil)
	first := judge(t, x, l)
	built(t, x, first, rules.NotExecuted, rules.WindowPassed, rules.ProvenOnChain, w.s.Head()-2)
	old := fileOf(t, x, first)

	w.s.Finish() // the chain has gone on
	list := slices.Clone(w.list)
	second := list[0]
	second.ID, second.ValidFrom = second.ID+"-again", "1000" // before the leg, so it is the one in force
	w.list = append(w.list[:0:0], append([]release.Release{second}, list...)...)
	y := w.worker(nil)
	other := judge(t, y, l)
	if other.Phase != store.Built || other.Evidence == first.Evidence || other.Status != first.Status || other.BlockHash != first.BlockHash {
		t.Fatalf("the test shows too little: %+v", other)
	}

	z := w.worker(nil)
	z.Keep = old
	now := judge(t, z, l)
	file := fileOf(t, z, now)
	want := first
	want.File = now.File
	if now != want || now.File == first.File {
		t.Fatalf("%+v\nwant %+v, with another file", now, first)
	}
	core, blocks := parts(t, file)
	was, before := parts(t, old)
	for _, kind := range []string{"records", "state"} {
		if core != was || blocks[kind] == "" || blocks[kind] == before[kind] {
			t.Fatalf("the %s is of the block of before, or the core is another one", kind)
		}
	}
	if err := keepFor("made-anew", file, now); err != nil { // for the reference verifier
		t.Fatal(err)
	}

	// The core stays to the byte, whatever is in it that the chain says otherwise: the separate verifier judges that. Its header steps are those that are looked at.
	edited := func(from, to string) store.State {
		z := w.worker(nil)
		if z.Keep = bytes.Replace(old, []byte(from), []byte(to), 1); bytes.Equal(z.Keep, old) {
			t.Fatal(from, " is not in the core: the test shows nothing")
		}
		s := judge(t, z, l)
		var f evidence.File
		if err := json.Unmarshal(z.Keep, &f); err != nil {
			t.Fatal(err)
		}
		if s.Phase == store.Built {
			if core, _ := parts(t, fileOf(t, z, s)); core != evidence.Hash(f.Core) || s.Evidence != core {
				t.Fatalf("another core was taken: %+v", s)
			}
		}
		return s
	}
	if s := edited(`"controlUrl":"acc://`, `"controlUrl":"acc://x`); s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if s := edited(`"headerHash":"0x`, `"headerHash":"0x00`); s.Phase == store.Built {
		t.Fatal("the header steps of the core were not looked at")
	}

	// A core with another outcome, or of a release that nobody knows, does not stay.
	for name, change := range map[string][2]string{
		"another reason":  {`"reason":"window_passed"`, `"reason":"epoch_moved"`},
		"another release": {`"release":{"id":"`, `"release":{"id":"x`},
		"no file":         {`{"additions"`, `{"additions`},
	} {
		z := w.worker(nil)
		if z.Keep = bytes.Replace(old, []byte(change[0]), []byte(change[1]), 1); bytes.Equal(z.Keep, old) {
			t.Fatal(name, ": the test shows nothing")
		}
		if err := z.Store.AddLeg(ctx, l); err != nil {
			t.Fatal(err)
		}
		if s, err := z.Judge(ctx, l); !errors.Is(err, ErrCore) {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
}

// Nothing stands beside the core of a leg that ran by direct steps, and with it the file is made again to the byte.
func TestACoreWithNothingBesideIt(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	x := w.worker(nil)
	first := judge(t, x, l)
	if first.Phase != store.Built || first.Status != rules.Executed {
		t.Fatalf("%+v", first)
	}
	y := w.worker(nil)
	y.Keep = fileOf(t, x, first)
	if now := judge(t, y, l); now != first {
		t.Fatalf("%+v", now)
	}
}
