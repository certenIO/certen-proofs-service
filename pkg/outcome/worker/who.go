package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A node keeps the state of the accounts only for a short while, so who approved a payment is read when the worker first sees it, under the
// header after its block, and kept. The file of the evidence takes the kept copy once the leg is proven. Nothing here says anything against a
// leg, or holds it.

const (
	captureTime   = 5 * time.Minute
	captureTries  = 40 // some three hours, with the waits below
	captureSpace  = 10 * time.Second
	captureMost   = 5 * time.Minute // the longest wait between two tries
	captureAtOnce = 3               // the nodes serve the rest of the worker too
	captureKept   = 24 * time.Hour  // how long a transaction is remembered here
)

// unnamed stands where the name of the core goes: it is not known when the accounts are read.
var unnamed = []byte(`"core":"0x` + strings.Repeat("0", 64) + `"`)

// taking is the state of reading one transaction's approvers.
type taking struct {
	busy  bool
	tries int
	last  time.Time
}

// takeApprovers begins to read who approved a leg, beside the leg, unless that is kept, on its way, or was tried often enough.
func (w *Worker) takeApprovers(ctx context.Context, l store.Leg) {
	if w.Capture == nil || w.Store == nil || l.Record.Block == 0 {
		return
	}
	now := w.now()
	w.taken.Lock()
	defer w.taken.Unlock()
	if w.taking == nil {
		w.taking = map[string]*taking{}
	}
	t := w.taking[l.TxHash]
	if t == nil {
		for tx, old := range w.taking {
			if !old.busy && now.Sub(old.last) > captureKept {
				delete(w.taking, tx)
			}
		}
		t = &taking{}
		w.taking[l.TxHash] = t
	}
	wait := min(captureSpace<<min(t.tries, 10), captureMost)
	if t.busy || t.tries >= captureTries || !t.last.IsZero() && now.Sub(t.last) < wait || w.reading >= captureAtOnce {
		return
	}
	t.busy, t.last = true, now
	w.reading++
	w.captured.Add(1)
	go func() {
		defer w.captured.Done()
		err := w.safely(func() error { return w.readApprovers(context.WithoutCancel(ctx), l) })
		w.taken.Lock()
		defer w.taken.Unlock()
		t.busy = false
		w.reading--
		if err == nil {
			t.tries = captureTries
			return
		}
		if t.tries++; t.tries == captureTries {
			w.tell("%s: who approved it will not be shown in its evidence: %v", subject(l.Key), err)
		}
	}()
}

func (w *Worker) readApprovers(ctx context.Context, l store.Leg) error {
	ctx, stop := context.WithTimeout(ctx, captureTime)
	defer stop()
	if _, err := w.Store.Approval(ctx, l.TxHash); !errors.Is(err, store.ErrAbsent) {
		return err // kept already, or the store does not answer
	}
	in, err := accumulate.Open(l.Record.Transaction)
	if err != nil {
		return err
	}
	raw, err := w.Capture(ctx, authority.Want{Core: "0x" + strings.Repeat("0", 64), Account: in.Principal, Tx: common.HexToHash(l.TxHash),
		Raw: l.Record.Transaction, Block: l.Record.Block}, []authority.Head{{Height: l.Record.Block + 1}})
	if err != nil {
		return err
	}
	return w.Store.PutApproval(ctx, l.TxHash, raw)
}

// whoApproved gives the kept addition under the name of the core, or nil.
func (p *pass) whoApproved(ctx context.Context, core string) []byte {
	if p.w.Capture == nil || p.w.Store == nil {
		return nil
	}
	raw, err := p.w.Store.Approval(ctx, p.leg.TxHash)
	if err != nil || bytes.Count(raw, unnamed) != 1 {
		if err != nil && !errors.Is(err, store.ErrAbsent) {
			p.w.tell("%s: who approved it is not read from the store: %v", subject(p.leg.Key), err)
		}
		return nil
	}
	return bytes.Replace(raw, unnamed, []byte(`"core":"`+core+`"`), 1)
}

// Unapproved is a file without who approved, when it has that.
func Unapproved(file []byte) ([]byte, bool) { return unapproved(file) }

func unapproved(file []byte) ([]byte, bool) {
	var f evidence.File
	if json.Unmarshal(file, &f) != nil {
		return nil, false
	}
	had := len(f.Additions)
	f.Additions = slices.DeleteFunc(f.Additions, func(a json.RawMessage) bool {
		var x struct{ Kind string }
		return json.Unmarshal(a, &x) == nil && x.Kind == "authority"
	})
	if len(f.Additions) == had {
		return nil, false
	}
	raw, err := evidence.Bytes(&f)
	return raw, err == nil
}

// Taken asks the verifier about a file. When that gives an error of any kind (a refusal, a crash, a timeout), and the file names approvers, it asks about the
// file without them: who approved never decides. taken is the file that counts from then on, and the hash that names it is that of these bytes; against is what
// was said against the approvers when it goes without them. When neither file is taken, err is what was said of the one without them, so that no answer
// stays no answer. After the end of ctx nobody is asked. A crash over the file with approvers may pass, so it is asked about a second time at once: see mayPass.
// A verifier that hangs has two of its times so, and no more.
func Taken[T any](ctx context.Context, file []byte, ask func(file []byte) (T, error)) (taken []byte, out T, against, err error) {
	if out, err = ask(bytes.Clone(file)); err == nil || ctx.Err() != nil {
		return file, out, nil, err
	}
	bare, ok := unapproved(file)
	if !ok {
		return file, out, nil, err
	}
	if mayPass(err) {
		if out, err = ask(bytes.Clone(file)); err == nil || ctx.Err() != nil {
			return file, out, nil, err
		}
	}
	against = err
	if out, err = ask(bytes.Clone(bare)); err != nil {
		return file, out, nil, err
	}
	return bare, out, against, nil
}

// mayPass is whether the verifier is asked a second time at once: after a crash, a broken pipe or an answer that nobody can read. A refusal is an answer, and a
// verifier that took all its time would take it again, while others wait.
func mayPass(err error) bool {
	return err != nil && !errors.Is(err, ErrOther) && !errors.Is(err, context.DeadlineExceeded)
}

// without keeps the file that Taken gave in the place of one with approvers, before anything names it.
func (w *Worker) without(ctx context.Context, k store.Key, bare []byte, against error) error {
	w.tell("%s: the verifier does not take who approved it (%v), so its file names no approver", subject(k), against)
	return w.Store.PutFile(ctx, evidence.Hash(bare), bare)
}

// why is what the verifier said against a file.
func why(a verdict, err error) string {
	if err != nil {
		return err.Error()
	}
	if a.Verdict == "verified" {
		return "it has verified something else than this leg's outcome"
	}
	if a.Reason != nil && plain.MatchString(*a.Reason) {
		return *a.Reason
	}
	return a.Verdict
}
