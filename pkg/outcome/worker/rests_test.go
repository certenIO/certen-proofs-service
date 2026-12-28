package worker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

type answers string

func (a answers) Verify(context.Context, []byte) ([]byte, error) { return []byte(a), nil }

// Rests believes the separate verifier only when it says verified, for this leg, this evidence and this outcome.
func TestRests(t *testing.T) {
	t.Parallel()
	w, _, l := alone(t)
	s := store.State{Phase: store.Verified, Status: "executed", Block: 7, Time: 8, BlockHash: "0x07", Leaf: "0x08", Tx: "0x09", Authorization: "proven_on_chain", Effect: "no_effect_declared", Evidence: "0x01"}
	say := func(verdict, evidence, blocks string) answers {
		key, _ := json.Marshal(map[string]any{"chainId": "84532", "kernel": l.Kernel, "kind": l.Kind, "legIndex": l.Index, "txHash": l.TxHash})
		return answers(`{"verdict":"` + verdict + `","reason":null,"evidenceHash":"` + evidence + `","actionKey":` + string(key) + `,"outcome":{"status":"executed","reason":null,"leaf":"0x08",
			"authorization":"proven_on_chain","transaction":"0x09","block":{"hash":"0x07","number":"7","timestamp":"8"}},"effects":{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null},
			"blocks":` + blocks + `}`)
	}
	one := `[{"role":"the deciding block","number":"7","hash":"0x07","basis":"finality","level":3}]`
	got, err := w.Rests(ctx, say("verified", "0x01", one), nil, l, s)
	if err != nil || len(got) != 1 || got[0] != (Rests{"the deciding block", "7", "0x07", "finality", 3}) {
		t.Fatal(got, err)
	}
	for _, a := range []answers{say("refused", "0x01", one), say("unverifiable", "0x01", one), say("verified", "0x02", one), say("verified", "0x01", "[]")} {
		if _, err := w.Rests(ctx, a, nil, l, s); !errors.Is(err, ErrOther) {
			t.Errorf("%.40s: %v", a, err)
		}
	}
	if _, err := w.Rests(ctx, answers("x"), nil, l, s); err == nil || errors.Is(err, ErrOther) {
		t.Errorf("no answer at all: %v", err)
	}
}
