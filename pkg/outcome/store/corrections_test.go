package store_test

import (
	"context"
	"errors"
	"reflect"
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
	got, err := s.Corrections(ctx)
	ok(err)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	for i, want := range []store.Correction{replaced, outcome, restored} {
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
}
