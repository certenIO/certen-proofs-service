package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Verifier runs the published verifier of zkev/1, which is not our code, over the bytes of a file. It gives the one line that the program wrote.
// An error is a crash, a timeout or an exit code that is not the one of `verified`.
type Verifier interface {
	Verify(ctx context.Context, file []byte) ([]byte, error)
}

// Verified is a leg whose file the separate verifier has called verified. Only Gate and Recheck make one, and the writer takes nothing else, so no entry can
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
			Hash      string `json:"hash"`
			Number    string `json:"number"`
			Timestamp string `json:"timestamp"`
		} `json:"block"`
	} `json:"outcome"`
	Effects *struct {
		Declaration *string `json:"declaration"`
		Verdict     string  `json:"verdict"`
		Which       []int   `json:"which"`
		Why         *string `json:"why"`
	} `json:"effects"`
	Blocks []Rests `json:"blocks"`
}

// Rests is a block that the evidence rests on, and by what the separate verifier takes it for final: "finality" is a proof in the file, and then Level is
// that proof's.
type Rests struct {
	Role   string `json:"role"`
	Number string `json:"number"`
	Hash   string `json:"hash"`
	Basis  string `json:"basis"`
	Level  uint8  `json:"level"`
}

// folded is one letter for all that encoding/json takes for the same: the least of them.
func folded(r rune) rune {
	least := r
	for q := unicode.SimpleFold(r); q != r; q = unicode.SimpleFold(q) {
		least = min(least, q)
	}
	return least
}

// read takes one JSON object in which no name stands twice, not even in another case: encoding/json would take the last of them and say nothing.
func (a *verdict) read(line []byte) error {
	d := json.NewDecoder(bytes.NewReader(line))
	var value func() error
	value = func() error {
		t, err := d.Token()
		if err != nil || t != json.Delim('{') && t != json.Delim('[') {
			return err
		}
		names := map[string]bool{}
		for d.More() {
			if t == json.Delim('{') {
				name, err := d.Token()
				if err != nil {
					return err
				}
				n := strings.Map(folded, name.(string))
				if names[n] {
					return fmt.Errorf("the name %q stands twice", name)
				}
				names[n] = true
			}
			if err := value(); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return errors.Join(value(), json.Unmarshal(line, a))
}

// crashed is the hold of a leg whose evidence got no answer. The gate may ask again at any time.
const crashed = "verifier_crashed"

// again is when the gate may ask a second time about a file that the verifier could not judge.
const again = time.Hour

var plain = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Gate runs the separate verifier over the evidence of a built leg. With any answer but `verified` for the same evidence, leg and outcome the leg
// is held, with an alarm, and there is nothing to write from. What was refused is not asked about again until worker or verifier is another one. What
// could not be judged may be asked about again after a while: what is missing, such as a certificate, may come.
func (w *Worker) Gate(ctx context.Context, v Verifier, leg store.Leg) (*Verified, error) {
	w.gate.Lock() // one verifier at a time, whoever asks
	defer w.gate.Unlock()
	s, err := w.Store.State(ctx, leg.Key)
	if err != nil {
		return nil, err
	}
	if s.Phase != store.Built && s.Phase != store.Verified && s.Hold != crashed && (s.Retry == 0 || uint64(w.now().Unix()) < s.Retry) {
		return nil, fmt.Errorf("leg %s on chain %d has no finished evidence", leg.TxHash, leg.ChainID)
	}
	file, err := w.Store.File(ctx, s.File)
	if err != nil {
		return nil, err
	}
	hash := evidence.Hash(file)
	number := w.ask(ctx, hash, leg.Key)
	name, detail := crashed, ""
	var a verdict
	ask := func() error {
		a = verdict{}
		line, err := v.Verify(ctx, bytes.Clone(file)) // what is written later must be what was read here
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			err = a.read(line)
		}
		if err == nil {
			w.approved(ctx, hash, number, leg, s, line, a)
		}
		return err
	}
	bare, named := unapproved(file)
	if err = ask(); named && ctx.Err() == nil && mayPass(err) {
		err = ask()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Who approved says nothing about the outcome, and never holds a payment: unless a file with it is taken, what the verifier says of the
	// same file without it is what counts, also when that is no answer. A file that is taken only without it goes without.
	if err != nil || a.Verdict != "verified" || !a.says(leg, s) {
		if named {
			said, e := v.Verify(ctx, bytes.Clone(bare))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var b verdict
			if e == nil {
				e = b.read(said)
			}
			if e == nil && b.Verdict == "verified" && b.says(leg, s) {
				if err := w.Store.PutFile(ctx, evidence.Hash(bare), bare); err != nil {
					return nil, err
				}
				w.tell("%s: the verifier does not take who approved it (%s), so its file names no approver", subject(leg.Key), why(a, err))
				file, s.File = bare, evidence.Hash(bare)
			}
			a, err = b, e
		}
	}
	switch {
	case err != nil:
		detail = err.Error()
	case a.Verdict == "refused" || a.Verdict == "unverifiable":
		if a.Reason != nil && plain.MatchString(*a.Reason) {
			name, detail = "evidence_"+a.Verdict+":"+*a.Reason, "the separate verifier says "+a.Verdict
		}
	case a.Verdict == "verified":
		if a.says(leg, s) {
			s.Phase, s.Hold, s.Detail, s.Refused, s.Retry = store.Verified, "", "", "", 0
			return &Verified{leg, s, file}, errors.Join(w.note(ctx, leg, s), w.Store.TroubleOver(ctx, subject(leg.Key)))
		}
		name, detail = "evidence_refused:gate_mismatch", "the separate verifier has verified something else than this leg's outcome"
	}
	h := held(name, "%s", detail)
	s.Phase, s.Hold, s.Detail = store.Held, h.name, h.detail
	if name != crashed {
		s.Refused = w.Build
	}
	if s.Retry = 0; a.Verdict == "unverifiable" && name != crashed {
		s.Retry = uint64(w.now().Add(again).Unix())
	}
	if err := errors.Join(w.note(ctx, leg, s), w.trouble(ctx, subject(leg.Key), s.Hold, s.Detail)); err != nil {
		return nil, err
	}
	return nil, h
}

// Recheck asks the separate verifier about a corrected outcome of a leg, by its own file. It changes nothing of the leg: what it was held for or written with stays.
// An error of ErrOther is an answer. When the verifier takes the file only without its approvers, that one is kept, and what is given names it.
func (w *Worker) Recheck(ctx context.Context, v Verifier, leg store.Leg, s store.State) (*Verified, error) {
	file, err := w.Store.File(ctx, s.File)
	if err != nil {
		return nil, err
	}
	file, _, against, err := Taken(ctx, file, func(file []byte) ([]Rests, error) { return w.Rests(ctx, v, file, leg, s) })
	if err != nil {
		return nil, err
	}
	if against != nil {
		if err := w.without(ctx, leg.Key, file, against); err != nil {
			return nil, err
		}
		s.File = evidence.Hash(file)
	}
	return &Verified{leg, s, file}, nil
}

// Reread has the separate verifier read the outcome of a leg out of a file, for a row that was lost. The state has no phase. It names the file that the verifier
// has taken, which is in the store: this one, or the same without its approvers.
func (w *Worker) Reread(ctx context.Context, v Verifier, leg store.Leg, file []byte) (store.State, error) {
	taken, s, against, err := Taken(ctx, file, func(file []byte) (store.State, error) { return w.reread(ctx, v, leg, file) })
	if err != nil {
		return store.State{}, err
	}
	if against != nil {
		if err := w.without(ctx, leg.Key, taken, against); err != nil {
			return store.State{}, err
		}
	}
	s.File = evidence.Hash(taken)
	return s, nil
}

func (w *Worker) reread(ctx context.Context, v Verifier, leg store.Leg, file []byte) (s store.State, err error) {
	var f struct{ Core json.RawMessage }
	if err := json.Unmarshal(file, &f); err != nil {
		return s, fmt.Errorf("%w: %v", ErrOther, err)
	}
	hash := evidence.Hash(file)
	question := w.ask(ctx, hash, leg.Key)
	line, err := v.Verify(ctx, bytes.Clone(file))
	if err != nil {
		return s, err
	}
	var a verdict
	if err := a.read(line); err != nil {
		return s, err
	}
	if o, e := a.Outcome, a.Effects; a.Verdict == "verified" && o != nil && e != nil {
		text := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		number := func(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n } // says compares
		s = store.State{Status: o.Status, Reason: text(o.Reason), Authorization: o.Authorization, Effect: e.Verdict, Block: number(o.Block.Number), Time: number(o.Block.Timestamp),
			BlockHash: o.Block.Hash, Tx: text(o.Transaction), Leaf: o.Leaf, Evidence: evidence.Hash(f.Core), Size: len(f.Core),
			Declaration: text(e.Declaration), Unmet: store.Numbers(e.Which), Why: text(e.Why)}
		if a.says(leg, s) {
			w.approved(ctx, hash, question, leg, s, line, a)
			return s, nil
		}
	}
	why := ""
	if a.Reason != nil {
		why = *a.Reason
	}
	return store.State{}, fmt.Errorf("%w: %.20q %.64q", ErrOther, a.Verdict, why)
}

// ErrOther: the separate verifier has answered, and did not call this file verified for this leg and outcome.
var ErrOther = errors.New("the separate verifier does not confirm the file")

// Rests asks the separate verifier about a file with this leg's evidence, whatever stands beside it, and gives the blocks that it rests on. It changes nothing.
func (w *Worker) Rests(ctx context.Context, v Verifier, file []byte, leg store.Leg, s store.State) ([]Rests, error) {
	return w.rests(ctx, v, file, 0, leg, s)
}

// rests is Rests. number is that of the question about the approvers, or 0 when it is still to be noted.
func (w *Worker) rests(ctx context.Context, v Verifier, file []byte, number int64, leg store.Leg, s store.State) ([]Rests, error) {
	w.gate.Lock() // one verifier at a time, whoever asks
	defer w.gate.Unlock()
	hash := evidence.Hash(file) // before a stranger has the bytes
	if number == 0 {
		number = w.ask(ctx, hash, leg.Key)
	}
	line, err := v.Verify(ctx, file)
	if err != nil {
		return nil, err
	}
	var a verdict
	if err := a.read(line); err != nil {
		return nil, err
	}
	w.approved(ctx, hash, number, leg, s, line, a)
	if a.Verdict != "verified" || !a.says(leg, s) || len(a.Blocks) == 0 {
		why := ""
		if a.Reason != nil {
			why = *a.Reason
		}
		return nil, fmt.Errorf("%w: %.20q %.64q", ErrOther, a.Verdict, why)
	}
	return a.Blocks, nil
}

// Gates takes the legs with finished evidence through the gate, one after the other, until ctx ends. What crashed, or could not be judged, is asked
// about again after a while; what was refused waits for another version, by which one judges it anew. Whether an entry is written is not its affair.
func (w *Worker) Gates(ctx context.Context, v Verifier, every time.Duration) {
	asked := map[store.Key]time.Time{}
	kept := make(chan struct{})
	keeping, stop := context.WithCancel(context.WithoutCancel(ctx))
	go func() { defer close(kept); w.keep(keeping, v, every) }()
	defer func() { stop(); <-kept }() // after the last answer of this loop
	w.Beat("gate")
	for ctx.Err() == nil {
		legs, err := w.Store.Unwritten(ctx)
		if err != nil && ctx.Err() == nil {
			w.Log("the gate: %v", err)
		}
		for _, l := range legs {
			if ctx.Err() != nil {
				return
			}
			s, err := w.Store.State(ctx, l.Key)
			if err != nil {
				w.Log("the gate: %v", err)
				break
			}
			now := w.now()
			if s.Phase == store.Held && s.Evidence == "" && now.Sub(asked[l.Key]) >= pause {
				asked[l.Key] = now
				if err := w.safely(func() error { return w.recall(ctx, v, l, s) }); err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrDecided) {
					w.Log("%s: %v", subject(l.Key), err)
				}
				w.Beat("gate")
				continue
			}
			waits := s.Hold == crashed || !store.OfWriter(s.Hold) && s.Retry != 0 && uint64(now.Unix()) >= s.Retry && s.Hold != store.Checking
			if s.Phase != store.Built && !(s.Phase == store.Held && waits) || now.Sub(asked[l.Key]) < pause {
				continue
			}
			asked[l.Key] = now
			err = w.safely(func() error { _, err := w.Gate(ctx, v, l); return err })
			var h *hold
			switch {
			case err == nil:
				w.Log("%s: verified", subject(l.Key))
			case errors.Is(err, errPanic):
				_ = w.trouble(ctx, subject(l.Key), panicked, err.Error())
			case ctx.Err() == nil && !errors.Is(err, store.ErrDecided): // else the writer was faster
				w.Log("%s: the gate: %v", subject(l.Key), err)
			}
			if err == nil || errors.As(err, &h) && h.name != crashed {
				delete(asked, l.Key)
			}
			w.Beat("gate")
		}
		w.Beat("gate")
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// pause is how long the gate leaves a leg alone about which it got no answer.
const pause = 10 * time.Minute

// says is whether the answer is about this leg, this evidence and this outcome.
func (a *verdict) says(leg store.Leg, s store.State) bool {
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	same := func(p *string, s string) bool { return p == nil && s == "" || p != nil && s != "" && *p == s } // an empty text is not "none"
	k, o, e := a.ActionKey, a.Outcome, a.Effects
	return a.Reason == nil && o != nil && e != nil && a.EvidenceHash == s.Evidence &&
		k.ChainID == strconv.FormatUint(leg.ChainID, 10) && k.Kernel == leg.Kernel && k.Kind == leg.Kind && k.LegIndex == leg.Index && k.TxHash == leg.TxHash &&
		o.Status == s.Status && text(o.Reason) == s.Reason && o.Leaf == s.Leaf && o.Authorization == s.Authorization && text(o.Transaction) == s.Tx &&
		o.Block.Hash == s.BlockHash && o.Block.Number == strconv.FormatUint(s.Block, 10) && o.Block.Timestamp == strconv.FormatUint(s.Time, 10) &&
		e.Verdict == s.Effect && store.Numbers(e.Which) == s.Unmet && same(e.Declaration, s.Declaration) && same(e.Why, s.Why)
}

// note writes a state down together with what the gateway is to hear of it.
func (w *Worker) note(ctx context.Context, leg store.Leg, s store.State) error {
	news, err := News(ctx, w.Store, leg, s)
	if err != nil {
		return err
	}
	return w.Store.SetState(ctx, leg.Key, s, news...)
}

// News is what the gateway is to hear of a state, to be written together with it.
func News(ctx context.Context, from store.Store, leg store.Leg, s store.State) ([][]byte, error) {
	in, err := accumulate.Open(leg.Record.Transaction)
	if err != nil {
		return nil, err
	}
	before, err := from.Pushes(ctx, leg.Key)
	if err != nil {
		return nil, err
	}
	return status.News(leg, in.Legs, s, before)
}

// Correction is what the gateway is to hear when the number-th change of a leg's outcome holds. entryTx: see status.Correction.
func Correction(leg store.Leg, was store.State, now store.Change, number int, entryTx string) ([][]byte, error) {
	in, err := accumulate.Open(leg.Record.Transaction)
	if err != nil {
		return nil, err
	}
	return status.Correction(leg, in.Legs, was, now, number, entryTx), nil
}

// Upheld is what a gateway is to hear that has refused the first outcome of a leg, when a person says that it holds: see status.Upheld. None when it has not refused it.
func Upheld(ctx context.Context, from store.Store, leg store.Leg, is store.State, entryTx string) ([][]byte, error) {
	said, err := from.Pushes(ctx, leg.Key)
	if err != nil || !status.Denied(said) {
		return nil, err
	}
	in, err := accumulate.Open(leg.Record.Transaction)
	if err != nil {
		return nil, err
	}
	return status.Upheld(leg, in.Legs, is, entryTx), nil
}

// SaysTheSame is whether the separate verifier has called a file with this evidence verified, for this leg and with this outcome. It is for an entry
// whose evidence is not ours: s is our outcome, with the hash that the entry names (DESIGN 4). An error of ErrOther is an answer.
func SaysTheSame(line []byte, leg store.Leg, s store.State) error {
	var a verdict
	if err := a.read(line); err != nil {
		return err
	}
	if a.Verdict != "verified" || !a.says(leg, s) {
		return fmt.Errorf("%w: it says %.20q, and not our outcome of that evidence", ErrOther, a.Verdict)
	}
	return nil
}
