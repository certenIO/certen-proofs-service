package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// finals is what the finality of finished legs needs of a store. It uses a chain of its own.
func finals(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash := func(b string) string { return evidence.Hash([]byte(b)) }
	core, file, better := hash("a core"), []byte("the leg's file"), []byte("the same with finality")
	l := store.Leg{Key: store.Key{ChainID: 4711, Kernel: "0x" + hash("k")[26:], Kind: 1, TxHash: hash("tx")}, Operators: 2}
	ok(s.AddLeg(ctx, l))
	ok(s.PutFile(ctx, evidence.Hash(file), file))
	ok(s.PutFile(ctx, evidence.Hash(better), better))
	st := store.State{Phase: store.Built, Status: "executed", Block: 7, Time: 8, BlockHash: hash("b"), Evidence: core, Size: 6, File: evidence.Hash(file)}
	ok(s.SetState(ctx, l.Key, st))

	if _, err := s.Finality(ctx, core); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	f := store.Finality{Core: core, Blocks: []store.Block{{Hash: hash("b"), Number: "7", Role: "the deciding block"}}, Level: 1, Waits: "for the chain"}
	ok(s.SetFinality(ctx, f))
	accepted := func(raw []byte, want bool) {
		t.Helper()
		got, err := s.(interface {
			Accepted(context.Context, string) ([]byte, error)
		}).Accepted(ctx, evidence.Hash(raw))
		if want && (err != nil || !bytes.Equal(got, raw)) || !want && !errors.Is(err, store.ErrAbsent) {
			t.Fatalf("%s: %q %v", raw, got, err)
		}
	}
	accepted([]byte("no file"), false)
	serves := func(want []byte) {
		t.Helper()
		accepted(file, want != nil) // the leg's own, from the moment that it is verified
		accepted(better, bytes.Equal(want, better))
		got, err := s.(interface {
			Whole(context.Context, string) (string, error)
		}).Whole(ctx, core)
		if want == nil && errors.Is(err, store.ErrAbsent) {
			return
		}
		if ok(err); want == nil || got != evidence.Hash(want) {
			t.Fatalf("%s is served", got)
		}
	}
	serves(nil) // not verified yet
	st.Phase = store.Verified
	ok(s.SetState(ctx, l.Key, st))
	serves(file)
	f.Level, f.File, f.By, f.Waits = 3, evidence.Hash(better), "a build", ""
	ok(s.SetFinality(ctx, f))
	got, err := s.Finality(ctx, core)
	ok(err)
	if len(got.Blocks) != 1 || got.Blocks[0] != f.Blocks[0] || got.Level != 3 || got.File != f.File || got.By != f.By || got.Waits != "" {
		t.Fatalf("%+v", got)
	}
	serves(better)
	// An older version of the program writes this row and knows no list of the files that are given. What the row names is given all the same.
	ok(s.Disown(ctx, f.File))
	serves(better)
	ok(s.SetFinality(ctx, f))
	if is, err := s.State(ctx, l.Key); err != nil || is.File != evidence.Hash(file) || is.Evidence != core {
		t.Fatalf("the leg has changed: %+v %v", is, err)
	}
	for _, bad := range []store.Finality{{Core: core, Level: 3}, {Core: core, Level: 1, File: f.File}, {Core: core, Level: 2, File: f.File}, {Core: core, Level: 4, File: f.File, By: "x"}, {Core: core}} {
		if s.SetFinality(ctx, bad) == nil {
			t.Fatalf("taken: %+v", bad)
		}
	}
	// A newer one takes its place, or none: it is not the newest any more, and is still given to him who asks for it by its hash.
	best := []byte("the same with more finality")
	ok(s.PutFile(ctx, evidence.Hash(best), best))
	accepted(best, false)
	f.File = evidence.Hash(best)
	ok(s.SetFinality(ctx, f))
	accepted(best, true)
	accepted(better, true)
	f.Level, f.File, f.By = 1, "", ""
	ok(s.SetFinality(ctx, f))
	accepted(better, true)
	// The separate verifier refuses both afterwards.
	ok(s.Disown(ctx, evidence.Hash(better)))
	accepted(better, false)
	accepted(best, true)
	ok(s.Disown(ctx, evidence.Hash(best)))
	serves(file)

	if _, err := s.Addition(ctx, 4711, hash("b"), 3); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	for _, x := range []struct {
		level uint8
		raw   string
	}{{3, "wrong"}, {3, "right"}, {2, "posted"}} {
		ok(s.PutAddition(ctx, 4711, 7, hash("b"), x.level, []byte(x.raw)))
	}
	if raw, err := s.Addition(ctx, 4711, hash("b"), 3); err != nil || string(raw) != "right" {
		t.Fatalf("%s %v", raw, err)
	}

	c, k := s.Captures(), lift.CaptureKey{Chain: 84532, L1Block: 9, L1Hash: [32]byte{1}, Item: "blob/0"}
	ok(c.Put(ctx, k, []byte("seen")))
	ok(c.Put(ctx, k, []byte("seen")))
	if err := c.Put(ctx, k, []byte("other")); !errors.Is(err, lift.ErrCaptureConflict) {
		t.Fatalf("what was seen has changed: %v", err)
	}
	if raw, there, err := c.Get(ctx, k); err != nil || !there || !bytes.Equal(raw, []byte("seen")) {
		t.Fatalf("%s %v", raw, err)
	}
}
