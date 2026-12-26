package store_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// corrections are lines under a written leg, and the leg stays what it was. It uses a chain of its own.
func corrections(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hash := func(b string) string { return evidence.Hash([]byte(b)) }
	own, now := []byte("the evidence that was written"), []byte("the evidence of now")
	key := store.Key{ChainID: 4712, Kernel: "0x" + hash("k")[26:], Kind: 1, TxHash: hash("corrected")}
	was := store.State{Phase: store.Verified, Status: "executed", Block: 7, Time: 8, BlockHash: hash("b7"), Evidence: hash("c7"), Size: 6, File: evidence.Hash(own), Tx: hash("t")}
	ok(s.AddLeg(ctx, store.Leg{Key: key, Operators: 2}))
	ok(s.PutFile(ctx, was.File, own))
	ok(s.SetState(ctx, key, was))
	is := store.State{Phase: store.Verified, Status: "not_executed", Reason: "window_passed", Block: 9, Time: 10, BlockHash: hash("b9"), Evidence: hash("c9"), Size: 5, File: evidence.Hash(now), Final: true}
	replaced := store.Correction{Key: key, About: store.Replaced, Number: 7, Hash: hash("b7"), Found: hash("other")}
	outcome := store.Correction{Key: key, About: store.Outcome, Number: 9, Hash: hash("b9"), State: &is, Blocks: []store.Block{{Hash: hash("b9"), Number: "9", Role: "r"}}}
	restored := store.Correction{Key: key, About: store.Restored, Number: 7, Hash: hash("b7")}
	serves := s.(interface {
		Accepted(context.Context, string) ([]byte, error)
		Whole(context.Context, string) (string, error)
	})
	ok(s.Correct(ctx, replaced))
	if s.Correct(ctx, outcome) == nil {
		t.Fatal("an outcome whose file is not there")
	}
	ok(s.PutFile(ctx, is.File, now))
	if _, err := serves.Accepted(ctx, is.File); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	ok(s.Correct(ctx, outcome))
	ok(s.Correct(ctx, restored))
	if raw, err := serves.Accepted(ctx, is.File); err != nil || string(raw) != string(now) {
		t.Fatalf("%s %v", raw, err)
	}
	if file, err := serves.Whole(ctx, is.Evidence); err != nil || file != is.File {
		t.Fatal(file, err)
	}
	if file, err := serves.Whole(ctx, was.Evidence); err != nil || file != was.File {
		t.Fatal(file, err)
	}
	// The file with finality is the newest one of a corrected outcome too.
	final := []byte("the evidence of now, with finality")
	ok(s.PutFile(ctx, evidence.Hash(final), final))
	if _, err := serves.Accepted(ctx, evidence.Hash(final)); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	ok(s.SetFinality(ctx, store.Finality{Core: is.Evidence, Level: 3, File: evidence.Hash(final), By: "x"}))
	if file, err := serves.Whole(ctx, is.Evidence); err != nil || file != evidence.Hash(final) {
		t.Fatal(file, err)
	}
	for _, file := range [][]byte{now, final} {
		if raw, err := serves.Accepted(ctx, evidence.Hash(file)); err != nil || string(raw) != string(file) {
			t.Fatalf("%s %v", raw, err)
		}
	}
	// A block on which that file rests is replaced: it is not the newest any more, for its finality is that of a block that is gone. It is still given by its hash.
	rests := store.Finality{Core: is.Evidence, Level: 2, File: evidence.Hash(final), By: "x", Blocks: []store.Block{{Hash: hash("b9"), Number: "9"}, {Hash: hash("b10"), Number: "10"}}}
	ok(s.SetFinality(ctx, rests))
	whole := func(want string) {
		t.Helper()
		if file, err := serves.Whole(ctx, is.Evidence); err != nil || file != want {
			t.Fatal(file, err)
		}
		if raw, err := serves.Accepted(ctx, evidence.Hash(final)); err != nil || string(raw) != string(final) {
			t.Fatalf("%s %v", raw, err)
		}
	}
	whole(evidence.Hash(final))
	away := store.Correction{Key: key, About: store.Replaced, Number: 10, Hash: hash("b10"), Found: hash("other")}
	ok(s.Correct(ctx, away))
	whole(is.File)
	back := store.Correction{Key: key, About: store.Restored, Number: 10, Hash: hash("b10")}
	ok(s.Correct(ctx, back))
	whole(evidence.Hash(final))
	ok(s.Disown(ctx, evidence.Hash(final))) // as when an older version has written the row
	whole(evidence.Hash(final))
	unknown, same, half, unverified := replaced, replaced, outcome, outcome
	unknown.TxHash, same.Found, half.State = hash("no leg"), same.Hash, nil
	built := is
	built.Phase = store.Built
	unverified.State = &built
	for i, bad := range []store.Correction{unknown, same, half, unverified, {Key: key, About: "x", Hash: hash("b7")}, {Key: key, About: store.Restored}} {
		if s.Correct(ctx, bad) == nil {
			t.Errorf("%d was taken", i)
		}
	}
	ruled, one, two, five := outcome, 1, 2, 5
	ruled.Found, ruled.Operator, ruled.Reason, ruled.After = ruled.Hash, "eva", "a node lied", &five
	nobody, silent, elsewhere, plain, late, lone := ruled, ruled, ruled, outcome, ruled, restored
	nobody.Operator, silent.Reason, elsewhere.Found, plain.Operator, late.After = "", "", hash("other"), "eva", &two
	lone.Operator, lone.Reason, lone.Found = "eva", "x", lone.Hash
	for i, bad := range []store.Correction{nobody, silent, elsewhere, plain, late, lone} {
		if err := s.Correct(ctx, bad, []byte("{}")); err == nil || errors.Is(err, store.ErrMoved) != (i == 4) {
			t.Errorf("ruling %d: %v", i, err)
		}
	}
	other := key
	other.TxHash = hash("another leg")
	ok(s.AddLeg(ctx, store.Leg{Key: other, Operators: 2}))
	theirs := replaced
	theirs.Key, theirs.After = other, new(int)
	ok(s.Correct(ctx, theirs)) // the lines of other legs do not count
	theirs.Hash, theirs.After = hash("b8"), &one
	ok(s.Correct(ctx, theirs))
	ok(s.Correct(ctx, ruled))
	got, err := s.Corrections(ctx)
	ok(err)
	if said, err := s.Pushes(ctx, key); err != nil || len(said) != 0 {
		t.Fatal("a line that was refused has told something: ", said, err)
	}
	got = slices.DeleteFunc(got, func(c store.Correction) bool { return c.Key != key })
	ruled.After = nil
	if len(got) != 6 {
		t.Fatalf("%+v", got)
	}
	for i, want := range []store.Correction{replaced, outcome, restored, away, back, ruled} {
		x := got[i]
		if i > 0 && x.ID <= got[i-1].ID || x.At.IsZero() {
			t.Errorf("%+v", x)
		}
		x.ID, x.At = 0, want.At
		if len(x.Blocks) == 0 {
			x.Blocks = nil
		}
		if !reflect.DeepEqual(x, want) {
			t.Errorf("%+v, want %+v", x, want)
		}
	}
	if x, err := s.State(ctx, key); err != nil || x != was {
		t.Fatalf("the leg has changed: %+v %v", x, err)
	}
	// The first outcome shown again in another file: the newer file is served for its core, and the older one stays.
	anew, still := []byte("the evidence that was written, on the blocks of now"), was
	still.File = evidence.Hash(anew)
	ok(s.PutFile(ctx, still.File, anew))
	ok(s.Correct(ctx, store.Correction{Key: key, About: store.Outcome, Number: 7, Hash: hash("b7"), State: &still, Blocks: []store.Block{{Hash: hash("b7"), Number: "7"}, {Hash: hash("w"), Number: "8", Gone: true}}}))
	if file, err := serves.Whole(ctx, was.Evidence); err != nil || file != still.File {
		t.Fatal(file, err)
	}
	if list, err := s.Corrections(ctx); err != nil || !list[len(list)-1].Blocks[1].Gone || list[len(list)-1].Blocks[0].Gone {
		t.Fatalf("%+v %v", list, err)
	}
	for _, file := range [][]byte{own, anew} {
		if raw, err := serves.Accepted(ctx, evidence.Hash(file)); err != nil || string(raw) != string(file) {
			t.Fatalf("%s %v", raw, err)
		}
	}
}
