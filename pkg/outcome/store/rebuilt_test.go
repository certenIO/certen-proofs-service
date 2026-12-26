package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// rebuilt: rows are put all or none, also back, and every file is shown.
func rebuilt(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	h := func(n byte) string { return evidence.Hash([]byte{n}) }
	leg := store.Leg{Key: store.Key{ChainID: 77, Kernel: "0x" + h(1)[26:], Kind: 1, TxHash: h(2)}, Operators: 1}
	is := store.State{Phase: store.Verified, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 5, Time: 6, BlockHash: h(3), Tx: h(4), Leaf: h(5), Evidence: h(6), Size: 7,
		File: h(7), Final: true}
	written := is
	written.Phase, written.EntryHash, written.EntryTx, written.EntryPosition = store.Written, h(8), h(9), 4
	if err := errors.Join(s.AddLeg(ctx, leg), s.PutFile(ctx, h(7), []byte{7}), s.SetState(ctx, leg.Key, is)); err != nil {
		t.Fatal(err)
	}
	unknown := leg.Key
	unknown.TxHash = h(20)
	nofile := written
	nofile.File = h(21)
	for name, rows := range map[string]map[store.Key]store.State{"a leg that is not there": {leg.Key: written, unknown: is}, "no such file": {leg.Key: nofile}} {
		if s.PutStates(ctx, rows) == nil {
			t.Errorf("%s: taken", name)
		}
		if got, err := s.State(ctx, leg.Key); err != nil || got != is {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	for _, want := range []store.State{written, is} {
		if err := s.PutStates(ctx, map[store.Key]store.State{leg.Key: want}); err != nil {
			t.Fatal(err)
		}
		if got, err := s.State(ctx, leg.Key); err != nil || got != want {
			t.Errorf("%+v %v", got, err)
		}
	}
	n, stop := 0, errors.New("stop")
	if err := s.EachFile(ctx, func(hash string, raw []byte) error {
		if evidence.Hash(raw) != hash {
			t.Errorf("%s", hash)
		}
		if hash == h(7) {
			n++
		}
		return nil
	}); err != nil || n != 1 {
		t.Error(n, err)
	}
	if err := s.EachFile(ctx, func(string, []byte) error { return stop }); !errors.Is(err, stop) {
		t.Error(err)
	}
}
