package finality

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// proof is the finality of one block at one level.
type proof struct {
	block string
	level uint8
	raw   []byte
}

// most is the size of a file that the separate verifier still reads, with some room.
const most = 60 << 20

var errLarge = errors.New("the file with its finality is larger than the verifier takes")

// with puts proofs beside an unchanged core. The additions stand in the order of ZKEV1: by kind, and those of finality by block and level.
func with(file []byte, core string, proofs []proof) ([]byte, error) {
	f, others, _, err := open(file, core)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(proofs, func(a, b proof) int { return cmp.Or(cmp.Compare(a.block, b.block), cmp.Compare(a.level, b.level)) })
	size := len(file)
	for _, p := range proofs {
		size += 2*len(p.raw) + 300
	}
	if size > most {
		return nil, errLarge
	}
	f.Additions = []json.RawMessage{}
	put := func(kind func(string) bool) {
		for _, a := range others {
			if kind(a.kind) {
				f.Additions = append(f.Additions, a.raw)
			}
		}
	}
	put(func(k string) bool { return k < "finality" })
	for _, p := range proofs {
		raw, err := evidence.Bytes(&evidence.Final{Block: p.block, Core: core, Evidence: evidence.Hex(p.raw), Level: p.level})
		if err != nil {
			return nil, err
		}
		f.Additions = append(f.Additions, raw)
	}
	put(func(k string) bool { return k > "finality" })
	out, err := evidence.Bytes(f)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := open(out, core); err != nil { // the core is what it was, to the byte
		return nil, err
	}
	return out, nil
}

type other struct {
	kind string
	raw  json.RawMessage
}

// open takes a file apart: the additions that are not of finality, and those that are.
func open(file []byte, core string) (*evidence.File, []other, []evidence.Final, error) {
	var f evidence.File
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, nil, nil, err
	}
	if evidence.Hash(f.Core) != core {
		return nil, nil, nil, errors.New("the file holds another core")
	}
	var others []other
	var final []evidence.Final
	for _, raw := range f.Additions {
		var a evidence.Final
		var kind struct{ Kind string }
		if err := json.Unmarshal(raw, &kind); err != nil {
			return nil, nil, nil, err
		}
		if kind.Kind != "finality" {
			others = append(others, other{kind.Kind, raw})
			continue
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, nil, nil, err
		}
		final = append(final, a)
	}
	return &f, others, final, nil
}

// without is a file without its additions of a kind, when it has any.
func without(file []byte, kind string) ([]byte, bool) {
	var f evidence.File
	if json.Unmarshal(file, &f) != nil {
		return nil, false
	}
	had := len(f.Additions)
	f.Additions = slices.DeleteFunc(f.Additions, func(a json.RawMessage) bool {
		var x struct{ Kind string }
		return json.Unmarshal(a, &x) == nil && x.Kind == kind
	})
	if len(f.Additions) == had {
		return nil, false
	}
	out, err := evidence.Bytes(&f)
	return out, err == nil
}

// approvedAs is a file with who approved it as another file of the same core says it, or nil when it says so itself or the other one does not say it.
func approvedAs(file, own []byte, core string) ([]byte, error) {
	f, others, _, err := open(file, core)
	if err != nil {
		return nil, err
	}
	_, ours, _, err := open(own, core)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(others, func(a other) bool { return a.kind == "authority" }) {
		return nil, nil
	}
	var who []json.RawMessage
	for _, a := range ours {
		if a.kind == "authority" {
			who = append(who, a.raw)
		}
	}
	if len(who) == 0 {
		return nil, nil
	}
	f.Additions = append(who, f.Additions...) // by kind they are the first
	out, err := evidence.Bytes(f)
	if err == nil && len(out) > most {
		err = errLarge
	}
	return out, err
}
