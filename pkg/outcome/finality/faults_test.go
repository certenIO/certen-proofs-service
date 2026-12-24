package finality

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Each of these is a check that could be taken away without a test that noticed (REVIEW-PROOFS-ALL-1, the faults that were owed).

func TestLevel2IsNotLevel3(t *testing.T) {
	w := begin(t)
	w.open[2] = true
	w.pass(w.keeper("one"))
	w.has(2)
	if ok, err := Level3(w.store)(ctx, w.leg, w.is); ok || err != nil {
		t.Fatal(ok, err)
	}
}

// A level counts by a proof in the file only, and not by what the caller of the verifier has said.
func TestALevelWithoutAProofIsNone(t *testing.T) {
	rests := func(basis string, level uint8) []worker.Rests {
		return []worker.Rests{{Number: "9", Role: "r", Basis: basis, Level: level}}
	}
	if short(rests("finality", 3), 3) != nil || short(rests("caller", 3), 3) == nil || short(rests("finality", 2), 3) == nil {
		t.Fatal("who says it does not count")
	}
}

// liar makes proofs that do not hold.
type liar struct{ *world }

func (l liar) Make(context.Context, *types.Header, lift.BlockRef, lift.Level) ([]byte, *lift.PendingState, error) {
	return []byte("nonsense"), nil, nil
}

func TestANewProofThatDoesNotHoldIsNotKept(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	k.Maker = liar{w}
	w.pass(k)
	w.has(1)
	for _, level := range []uint8{2, 3} {
		if _, err := w.store.Addition(ctx, 84532, header(9).Hash().Hex(), level); !errors.Is(err, store.ErrAbsent) {
			t.Fatalf("level %d: %v", level, err)
		}
	}
}

// The evidence of a leg that the separate verifier has not accepted gets no finality, though all of it is there.
func TestBuiltEvidenceGetsNoFinality(t *testing.T) {
	w := begin(t)
	w.open[2], w.open[3] = true, true
	built := w.leg
	built.TxHash = "0xee"
	core := []byte(`{"a":2}`)
	file := []byte(`{"additions":[],"core":` + string(core) + `,"format":"zkev-file/1","segments":[]}`)
	s := store.State{Phase: store.Built, Status: "executed", Block: 9, Evidence: evidence.Hash(core), File: evidence.Hash(file)}
	if err := errors.Join(w.store.AddLeg(ctx, built), w.store.PutFile(ctx, s.File, file), w.store.SetState(ctx, built.Key, s)); err != nil {
		t.Fatal(err)
	}
	k := w.keeper("one")
	rests := k.Rests
	k.Rests = func(c context.Context, f []byte, l store.Leg, is store.State) ([]worker.Rests, error) {
		if l.Key == built.Key {
			t.Error("the separate verifier is asked about it")
		}
		return rests(c, f, w.leg, is)
	}
	w.pass(k)
	w.has(3)
	if _, err := w.store.Finality(ctx, s.Evidence); !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
}

func TestOtherPinsThanThePublishedOnesEndTheStart(t *testing.T) {
	was := pins
	defer func() { pins = was }()
	raw, err := os.ReadFile(pinsWithout(t, baseGame))
	if err != nil {
		t.Fatal(err)
	}
	pins = raw
	if _, err := Pins(""); err == nil || !strings.Contains(err.Error(), "published verifier") {
		t.Fatal(err)
	}
}

// The live game is pinned at its own address and for its own registry: the same code elsewhere, or beside another registry, is another contract.
func TestAGameIsPinnedWithItsPlace(t *testing.T) {
	real := l1(t, recorded(t))
	for _, field := range []string{"impl", "asr"} {
		var all map[string]any
		if err := json.Unmarshal(pins, &all); err != nil {
			t.Fatal(err)
		}
		changed := 0
		for _, r := range all["base_sepolia"].(map[string]any)["impl_pins"].(map[string]any) {
			row := r.(map[string]any)
			if at, _ := row["impl"].(string); strings.EqualFold(at, baseGame) {
				if _, ok := row[field].(string); ok {
					row[field] = "0x" + strings.Repeat("11", 20)
					changed++
				}
			}
		}
		raw, _ := json.Marshal(all)
		file := filepath.Join(t.TempDir(), "pins.json")
		if err := os.WriteFile(file, raw, 0o600); err != nil || changed != 1 {
			t.Fatal(field, changed, err)
		}
		if out, err := unpinned(t, lift.ChainBaseSepolia, Config{L1RPC: []string{real}, Pins: file}); err != nil || len(out) != 1 || !strings.Contains(out[0], "game_impl of type 621") {
			t.Errorf("another %s: %v %v", field, out, err)
		}
	}
}
