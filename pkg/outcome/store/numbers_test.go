package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// numbers: every leg is counted once, with what stands of it, and only what this worker sent is a write.
func numbers(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	n := s.(interface {
		Counts(context.Context) ([]store.Count, error)
		LastWrite(context.Context) (time.Time, error)
	})
	begun := time.Now().Add(-time.Minute)
	key := func(what string) store.Key {
		return store.Key{ChainID: 4714, Kernel: "0x" + hashed("k")[26:], Kind: 1, TxHash: hashed(what)}
	}
	file := []byte("a counted file")
	is := store.State{Phase: store.Verified, Status: "executed", Block: 7, Time: 1797000000, BlockHash: hashed("b"), Evidence: hashed("counted"), Size: 6, File: evidence.Hash(file), Tx: hashed("t")}
	ok(errors.Join(s.AddLeg(ctx, store.Leg{Key: key("open"), Operators: 2}), s.AddLeg(ctx, store.Leg{Key: key("done"), Operators: 2}), s.PutFile(ctx, is.File, file), s.SetState(ctx, key("done"), is)))
	of := func(what string) (out store.Count) {
		t.Helper()
		all, err := n.Counts(ctx)
		ok(err)
		seen := 0
		for _, c := range all {
			if c.Key == key(what) {
				out, seen = c, seen+1
			}
		}
		if seen != 1 {
			t.Fatalf("%s is counted %d times", what, seen)
		}
		if out.Found.Before(begun) || out.Found.After(time.Now().Add(time.Minute)) {
			t.Errorf("%s was found at %s", what, out.Found)
		}
		return out
	}
	if c := of("open"); c.Phase != store.Open || c.Evidence != "" || c.Level != 0 || c.Decided != 0 {
		t.Errorf("%+v", c)
	}
	if c := of("done"); c.Phase != store.Verified || c.Evidence != is.Evidence || c.Level != 0 || c.Decided != is.Time {
		t.Errorf("%+v", c)
	}
	ok(s.PutFile(ctx, evidence.Hash([]byte("a file with finality")), []byte("a file with finality")))
	ok(s.SetFinality(ctx, store.Finality{Core: is.Evidence, Level: 2, File: evidence.Hash([]byte("a file with finality")), By: "x", Blocks: []store.Block{{Number: "7", Hash: hashed("b"), Role: "a"}}}))
	if c := of("done"); c.Level != 2 {
		t.Errorf("%+v", c)
	}
	last := func() time.Time {
		t.Helper()
		at, err := n.LastWrite(ctx)
		ok(err)
		return at
	}
	before := last()
	if _, memory := s.(*store.Memory); memory && !before.IsZero() {
		t.Fatalf("nothing was written, and that at %s", before)
	}
	// An entry that somebody else has written is found on the account. It is no write of this worker.
	written := is
	written.Phase, written.EntryHash, written.EntryTx = store.Written, entry.Hash([]byte("w")), hashed("tx")
	row := store.WriteBack{Key: key("done"), Account: "acc://a", Worker: "w", Entry: []byte("w"), EntryHash: entry.Hash([]byte("w")), Tx: hashed("tx"), Position: 1, Receipt: []byte(`{}`)}
	ok(s.Land(ctx, row, written))
	if at := last(); !at.Equal(before) {
		t.Fatalf("an entry of another writer counts, at %s", at)
	}
	fix := store.WriteBack{Key: key("done"), Corrects: written.EntryHash, Account: "acc://a", Worker: "w", Evidence: hashed("counted 2"), Entry: []byte("f"), EntryHash: entry.Hash([]byte("f")), Envelope: []byte("e"), EnvelopeTx: hashed("counted envelope"), Expire: 100}
	ok(s.ClaimFix(ctx, fix))
	if at := last(); !at.Equal(before) {
		t.Fatalf("a claim is no write, at %s", at)
	}
	// The clock of a computer may be set back (that of Docker Desktop is, by two seconds and more, several times a minute), and then this write would be older than those of the tests
	// before it.
	for !time.Now().After(before) {
		time.Sleep(10 * time.Millisecond)
	}
	fix.Tx, fix.Position, fix.Receipt = hashed("tx2"), 2, []byte(`{}`)
	ok(s.LandFix(ctx, fix))
	if at := last(); !at.After(before) || at.Before(begun) || at.After(time.Now().Add(time.Minute)) {
		t.Fatalf("the last write was at %s", at)
	}
}
