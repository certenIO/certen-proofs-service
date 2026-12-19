package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Verifier runs the published verifier of zkev/1, which is not our code, over the bytes of a file. It gives the one line that the program wrote.
// An error is a crash, a timeout or an exit code that is not the one of `verified`.
type Verifier interface {
	Verify(ctx context.Context, file []byte) ([]byte, error)
}

// Verified is a leg whose file the separate verifier has called verified. Only Gate makes one, and the writer takes nothing else, so no entry can
// come from evidence that a stranger would refuse.
type Verified struct {
	leg   store.Leg
	state store.State
	file  []byte
}

// Open gives the leg, its state and the exact bytes that were judged.
func (v *Verified) Open() (store.Leg, store.State, []byte, error) {
	if v == nil || len(v.file) == 0 {
		return store.Leg{}, store.State{}, nil, errors.New("this leg has not been through the gate")
	}
	return v.leg, v.state, v.file, nil
}

// verdict is what the gate reads of the verifier's answer (ZKEV1.md section 8). Names and forms are those of the entry.
type verdict struct {
	Verdict      string  `json:"verdict"`
	Reason       *string `json:"reason"`
	EvidenceHash string  `json:"evidenceHash"`
	ActionKey    struct {
		ChainID  string `json:"chainId"`
		Kernel   string `json:"kernel"`
		Kind     uint8  `json:"kind"`
		LegIndex int    `json:"legIndex"`
		TxHash   string `json:"txHash"`
	} `json:"actionKey"`
	Outcome *struct {
		Status        string  `json:"status"`
		Reason        *string `json:"reason"`
		Leaf          string  `json:"leaf"`
		Authorization string  `json:"authorization"`
		Transaction   *string `json:"transaction"`
		Block         struct {
			Hash   string `json:"hash"`
			Number string `json:"number"`
		} `json:"block"`
	} `json:"outcome"`
	Effects *struct {
		Verdict string `json:"verdict"`
	} `json:"effects"`
}

var plain = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Gate runs the separate verifier over the evidence of a built leg. With any answer but `verified` for the same evidence, leg and outcome the leg
// is held, with an alarm, and there is nothing to write from.
func (w *Worker) Gate(ctx context.Context, v Verifier, leg store.Leg) (*Verified, error) {
	s, err := w.Store.State(ctx, leg.Key)
	if err != nil {
		return nil, err
	}
	if s.Phase != store.Built && s.Phase != store.Verified {
		return nil, fmt.Errorf("leg %s on chain %d has no finished evidence", leg.TxHash, leg.ChainID)
	}
	file, err := Bundle(ctx, w.Store, s.Evidence)
	if err != nil {
		return nil, err
	}
	line, err := v.Verify(ctx, file)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	name, detail := "verifier_crashed", ""
	var a verdict
	if err == nil {
		err = json.Unmarshal(line, &a)
	}
	switch {
	case err != nil:
		detail = err.Error()
	case a.Verdict == "refused" || a.Verdict == "unverifiable":
		if a.Reason != nil && plain.MatchString(*a.Reason) {
			name, detail = "evidence_refused:"+*a.Reason, "the separate verifier says "+a.Verdict
		}
	case a.Verdict == "verified":
		if a.says(leg, s) {
			s.Phase = store.Verified
			return &Verified{leg, s, file}, w.note(ctx, leg, s)
		}
		name, detail = "evidence_refused:gate_mismatch", "the separate verifier has verified something else than this leg's outcome"
	}
	s.Phase, s.Hold, s.Detail = store.Held, name, detail
	if err := w.note(ctx, leg, s); err != nil {
		return nil, err
	}
	w.alarm(leg, s)
	return nil, held(name, "%s", detail)
}

// says is whether the answer is about this leg, this evidence and this outcome.
func (a *verdict) says(leg store.Leg, s store.State) bool {
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	k, o := a.ActionKey, a.Outcome
	return a.Reason == nil && o != nil && a.Effects != nil && a.EvidenceHash == s.Evidence &&
		k.ChainID == strconv.FormatUint(leg.ChainID, 10) && k.Kernel == leg.Kernel && k.Kind == leg.Kind && k.LegIndex == leg.Index && k.TxHash == leg.TxHash &&
		o.Status == s.Status && text(o.Reason) == s.Reason && o.Leaf == s.Leaf && o.Authorization == s.Authorization && text(o.Transaction) == s.Tx &&
		o.Block.Hash == s.BlockHash && o.Block.Number == strconv.FormatUint(s.Block, 10) && a.Effects.Verdict == s.Effect
}

// note writes a state down together with what the gateway is to hear of it.
func (w *Worker) note(ctx context.Context, leg store.Leg, s store.State) error {
	in, err := accumulate.Open(leg.Record.Transaction)
	if err != nil {
		return err
	}
	before, err := w.Store.Pushes(ctx, leg.Key)
	if err != nil {
		return err
	}
	news, err := status.News(leg, in.Legs, s, before)
	if err != nil {
		return err
	}
	return w.Store.SetState(ctx, leg.Key, s, news...)
}
