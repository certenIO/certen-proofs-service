package entry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// correction is the format of an entry that corrects another one (C07 WP9). The chain has replaced a block on which the outcome of a leg rested, and gives
// another outcome now, or a person has ruled that another one holds. Nothing on the account goes away: the entry of the leg stays, and this one names it by its hash. It is a format of its own, so a reader that
// knows certen-exec-result/1 only passes it over, as every entry that is not his, and reads the first entry as before.
const correction = "certen-exec-correction/1"

// Correction is a correction that was read. Its Said is the outcome that holds now, and its Hash that of the correction itself.
type Correction struct {
	Said
	Corrects string      // the hash of the entry before: that of the leg, or its last correction
	Was      store.State // what that entry says
	// The block that Was rested on and that the chain does not have any more, and the one that it has there. Both are the same when no block was replaced: then two
	// judgements contradicted each other, and a person ruled.
	Number      uint64
	Gone, Found string
}

// Correct makes the correction of an entry from a leg whose new outcome has been through the separate verifier.
func Correct(v *worker.Verified, before Said, gone store.Change) (*Entry, error) {
	leg, s, err := shown(v)
	if err != nil {
		return nil, err
	}
	if before.Key != leg.Key || before.Index != leg.Index {
		return nil, errors.New("a correction of an entry of another leg")
	}
	c := Correction{Said: Said{Key: leg.Key, Index: leg.Index, State: s}, Corrects: before.Hash, Was: before.State, Number: gone.Number, Gone: gone.Hash, Found: gone.Found}
	b, err := c.encode()
	if err != nil {
		return nil, err
	}
	if said, err := ReadCorrection(b); err != nil || !said.Follows(before) { // what no reader would take is not written
		return nil, fmt.Errorf("a correction that its own reader refuses: %w", err)
	}
	return &Entry{leg.Key, b}, nil
}

func (c Correction) encode() ([]byte, error) {
	if !hash.MatchString(c.Corrects) || !hash.MatchString(c.Gone) || !hash.MatchString(c.Found) {
		return nil, errors.New("a correction cannot say this: the entry before, or the block that was replaced")
	}
	if c.Gone == c.Found && (c.Gone != c.Was.BlockHash || c.Number != c.Was.Block) {
		return nil, errors.New("a correction cannot say this: no block was replaced, and it names another one than the block that decided the outcome before")
	}
	if c.State.Evidence == c.Was.Evidence {
		return nil, errors.New("a correction cannot say this: the same evidence as before")
	}
	was, err := outcome(ofState(c.Key, c.Index, c.Was))
	if err != nil {
		return nil, fmt.Errorf("the outcome before: %w", err)
	}
	core, err := outcome(ofState(c.Key, c.Index, c.State))
	if err != nil {
		return nil, err
	}
	core["actionKey"], core["outcomeProof"], core["was"] = actionKey(c.Key, c.Index), canon.Null(), canon.Obj(was)
	core["corrects"], core["replacedBlock"] = canon.Str(c.Corrects), obj("found", c.Found, "hash", c.Gone, "number", c.Number)
	return whole(correction, core)
}

// ReadCorrection takes the bytes of a correction, by the rules of Read: its one form, and nothing that contradicts itself.
func ReadCorrection(b []byte) (Correction, error) {
	var of struct{ Format, Module string }
	if err := json.Unmarshal(b, &of); err != nil || of.Format != correction || of.Module != module {
		return Correction{}, ErrOther
	}
	var t struct {
		Core struct {
			ActionKey textKey
			textOutcome
			Corrects      string
			ReplacedBlock struct{ Found, Hash, Number string }
			Was           textOutcome
		}
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return Correction{}, err
	}
	now, _ := t.Core.state()
	was, _ := t.Core.Was.state()
	c := Correction{Said: Said{Key: t.Core.ActionKey.key(), Index: t.Core.ActionKey.LegIndex, Hash: Hash(b), Bytes: bytes.Clone(b), State: now}, Corrects: t.Core.Corrects, Was: was,
		Number: number(t.Core.ReplacedBlock.Number), Gone: t.Core.ReplacedBlock.Hash, Found: t.Core.ReplacedBlock.Found}
	again, err := c.encode()
	if err != nil {
		return Correction{}, err
	}
	if !bytes.Equal(again, b) {
		return Correction{}, errors.New("a correction that is not in its one form")
	}
	return c, nil
}

// Follows says whether this corrects that entry: it names it, and says of it what it says.
func (c Correction) Follows(before Said) bool {
	return c.Key == before.Key && c.Corrects == before.Hash && before.State.Evidence == c.Was.Evidence && before.State.Size == c.Was.Size && before.Same(c.Index, c.Was)
}

// Chain gives the corrections that count, by the entry of a leg and all corrections of it in the order in which they stand on the account. The first one counts that
// follows the entry, then the first after it that follows that one, and so on. So each entry is corrected once: of two that correct the same one, as two workers may
// write them, the one that stands first on the account counts, and what follows the other one does not. An outcome may come back, and the chain never runs in a
// circle, for each names the hash of the one before.
func Chain(first Said, corrections []Correction) (out []Correction) {
	for _, c := range corrections {
		if c.Follows(first) {
			first, out = c.Said, append(out, c)
		}
	}
	return out
}

// Newest gives what holds of a leg: the end of the chain, or the entry itself.
func Newest(first Said, corrections []Correction) Said {
	if c := Chain(first, corrections); len(c) > 0 {
		return c[len(c)-1].Said
	}
	return first
}
