// Package entry is the permanent entry of a leg on Accumulate: certen-exec-result/1, module evm (C07 DESIGN.md 1.1). Its bytes say what the leg, its
// state and its evidence say, and nothing of who writes, when and where. An Entry comes from a leg that the separate verifier has called verified, and
// from nothing else. What is read from the account is Said, which nobody can write.
package entry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	dec "github.com/certen/proofs-service/pkg/outcome/effects"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	format = "certen-exec-result/1"
	module = "evm"
	source = "zkev/1"
	most   = 15 // the last leg number of an index
)

// Entry is what is to be written for one leg.
type Entry struct {
	key   store.Key
	bytes []byte
}

// Key names its leg.
func (e *Entry) Key() store.Key { return e.key }

// Bytes are the data of the entry.
func (e *Entry) Bytes() []byte { return bytes.Clone(e.bytes) }

// Hash is Accumulate's hash of an entry with these bytes as its one item, sha256(sha256(bytes)), as the store and the API show it.
func Hash(b []byte) string {
	h := derivation.EntryHash([][]byte{b})
	return fmt.Sprintf("0x%x", h[:])
}

// Of makes the entry of a leg that has been through the gate.
func Of(v *worker.Verified) (*Entry, error) {
	leg, s, err := shown(v)
	if err != nil {
		return nil, err
	}
	b, err := encode(ofState(leg.Key, leg.Index, s))
	if err != nil {
		return nil, err
	}
	if said, err := Read(b); err != nil || said.Key != leg.Key { // what no reader would take is not written
		return nil, fmt.Errorf("an entry that its own reader refuses: %w", err)
	}
	return &Entry{leg.Key, b}, nil
}

// shown gives the leg and the outcome that the judged file shows.
func shown(v *worker.Verified) (leg store.Leg, s store.State, err error) {
	leg, s, file, err := v.Open()
	if err != nil {
		return leg, s, err
	}
	var f struct {
		Core      json.RawMessage
		Additions []struct{ Kind, Core string }
	}
	if err := json.Unmarshal(file, &f); err != nil {
		return leg, s, err
	}
	if s.Evidence != evidence.Hash(f.Core) || s.Size != len(f.Core) {
		return leg, s, errors.New("the file that was judged holds another core than the state names")
	}
	// Only the state of the kernel at a later block shows that no run was left out (DESIGN 4).
	if s.Status == rules.NotExecuted && !slices.ContainsFunc(f.Additions, func(a struct{ Kind, Core string }) bool { return a.Kind == "state" && a.Core == s.Evidence }) {
		return leg, s, errors.New("a leg that did not run, and no later state of its kernel was judged with it")
	}
	return leg, s, nil
}

// Said is an entry that was read.
type Said struct {
	Key   store.Key
	Index int
	Hash  string // of the entry
	Bytes []byte
	State store.State // status, reason, block, evidence and what else an entry says; no phase
}

// ErrOther: the bytes are not an entry of this format and module. The account holds others as well.
var ErrOther = errors.New("not an entry of this module")

// text is the form of the entry for encoding/json. It only takes the values out: encode makes the bytes, and Read compares.
type text struct {
	Core struct {
		ActionKey textKey
		textOutcome
	}
}

type textKey struct {
	ChainID, Kernel, TxHash string
	Kind                    uint8
	LegIndex                int
}

type textOutcome struct {
	Effects struct {
		Declaration, Why *string
		Verdict          string
		Which            []uint32
	}
	Evidence struct{ Format, Location, SHA256, Size string }
	Outcome  struct {
		Authorization, Leaf, Status string
		Block                       struct{ Hash, Number, Timestamp string }
		Reason, Transaction         *string
	}
}

// number reads a decimal number. Another form of it gives other bytes when it is encoded again, and every reader here compares.
func number(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

func (k textKey) key() store.Key {
	return store.Key{ChainID: number(k.ChainID), Kernel: k.Kernel, Kind: k.Kind, TxHash: k.TxHash}
}

func (c textOutcome) state() (store.State, effects) {
	or := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return store.State{Status: c.Outcome.Status, Reason: or(c.Outcome.Reason), Authorization: c.Outcome.Authorization, Effect: c.Effects.Verdict,
		Block: number(c.Outcome.Block.Number), Time: number(c.Outcome.Block.Timestamp), BlockHash: c.Outcome.Block.Hash, Tx: or(c.Outcome.Transaction),
		Leaf: c.Outcome.Leaf, Evidence: c.Evidence.SHA256, Size: int(number(c.Evidence.Size)),
		Declaration: or(c.Effects.Declaration), Unmet: store.Numbers(c.Effects.Which), Why: or(c.Effects.Why)}, effects{c.Effects.Declaration, c.Effects.Which, c.Effects.Why}
}

// Read takes the bytes of an entry, and only those that this package could have written: every key there and no other, every value in its form, no value
// that contradicts another.
func Read(b []byte) (Said, error) {
	var of struct{ Format, Module string }
	if err := json.Unmarshal(b, &of); err != nil || of.Format != format || of.Module != module {
		return Said{}, ErrOther
	}
	var t text
	if err := json.Unmarshal(b, &t); err != nil {
		return Said{}, err
	}
	is, e := t.Core.state()
	o := Said{Key: t.Core.ActionKey.key(), Index: t.Core.ActionKey.LegIndex, Hash: Hash(b), Bytes: bytes.Clone(b), State: is}
	again, err := encode(o.Key, o.Index, o.State, e)
	if err != nil {
		return Said{}, err
	}
	if !bytes.Equal(again, b) {
		return Said{}, errors.New("an entry that is not in its one form")
	}
	return o, nil
}

// effects are what an entry says of declared effects beside the verdict. A state has them only where the worker's config takes the draft
// certen-effects/1 and the release names an asserter; a reader takes them always.
type effects struct {
	declaration *string
	which       []uint32
	why         *string
}

func ofState(k store.Key, index int, s store.State) (store.Key, int, store.State, effects) {
	e := effects{}
	if s.Declaration != "" {
		e.declaration = &s.Declaration
	}
	if s.Why != "" {
		e.why = &s.Why
	}
	if s.Unmet != "" {
		for _, x := range strings.Split(s.Unmet, ",") {
			n, _ := strconv.ParseUint(x, 10, 32) // encode compares
			e.which = append(e.which, uint32(n))
		}
	}
	return k, index, s, e
}

var (
	hash    = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	address = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
)

// encode checks the values against DESIGN 1.1 and gives the one form of them.
func encode(k store.Key, index int, s store.State, e effects) ([]byte, error) {
	core, err := outcome(k, index, s, e)
	if err != nil {
		return nil, err
	}
	core["actionKey"], core["outcomeProof"] = actionKey(k, index), canon.Null()
	return whole(format, core)
}

func whole(format string, core map[string]canon.Value) ([]byte, error) {
	return canon.Encode(obj("core", canon.Obj(core), "format", format, "module", module, "signatures", canon.Arr()))
}

func actionKey(k store.Key, index int) canon.Value {
	return obj("chainId", k.ChainID, "kernel", k.Kernel, "kind", canon.Num(uint32(k.Kind)), "legIndex", canon.Num(uint32(index)), "txHash", k.TxHash)
}

// obj is an object of names and values.
func obj(kv ...any) canon.Value {
	m := map[string]canon.Value{}
	for i := 0; i < len(kv); i += 2 {
		switch v := kv[i+1].(type) {
		case canon.Value:
			m[kv[i].(string)] = v
		case string:
			m[kv[i].(string)] = canon.Str(v)
		case uint64:
			m[kv[i].(string)] = canon.Dec(v)
		case *string:
			if m[kv[i].(string)] = canon.Null(); v != nil {
				m[kv[i].(string)] = canon.Str(*v)
			}
		}
	}
	return canon.Obj(m)
}

// outcome is what an entry says of an outcome: its effects, evidence and outcome.
func outcome(k store.Key, index int, s store.State, e effects) (map[string]canon.Value, error) {
	ran := s.Status == rules.Executed
	declared := s.Effect == "met" || s.Effect == "unmet" || s.Effect == "unprovable" || s.Effect == "only_slots_declared"
	unread := e.why != nil && *e.why == dec.InvalidDeclaration // of these the entry names no declaration
	for _, x := range []struct {
		ok   bool
		what string
	}{
		{k.ChainID > 0 && address.MatchString(k.Kernel) && (k.Kind == 1 || k.Kind == 2) && hash.MatchString(k.TxHash) && index >= 0 && index <= most, "its action key"},
		{ran || s.Status == rules.NotExecuted, "its status"},
		{ran == (s.Reason == "") && (ran || slices.Contains([]string{"epoch_moved", "after_tx_unused", "window_passed"}, s.Reason)), "its reason"},
		{ran == (s.Tx != "") && (!ran || hash.MatchString(s.Tx)), "its EVM transaction"},
		{slices.Contains([]string{"proven_on_chain", "not_proven_on_chain", "verifier_not_in_release"}, s.Authorization), "its authorization"},
		{hash.MatchString(s.BlockHash) && hash.MatchString(s.Leaf), "its block or its leaf"},
		{hash.MatchString(s.Evidence) && s.Size > 0, "its evidence"},
		{ran && (declared || s.Effect == rules.NoEffectDeclared) || !ran && s.Effect == rules.EffectNotExecuted, "the verdict on its effects"},
		{(declared && !unread) == (e.declaration != nil) && (e.declaration == nil || hash.MatchString(*e.declaration)), "the declaration of its effects"},
		{(s.Effect == "unmet") == (len(e.which) > 0) && s.Unmet == store.Numbers(e.which), "which effects are unmet"},
		{(s.Effect == "unprovable") == (e.why != nil) && (e.why == nil || unread || *e.why == dec.WrappedExecution), "why its effects cannot be proven"},
	} {
		if !x.ok {
			return nil, fmt.Errorf("an entry cannot say this: %s", x.what)
		}
	}
	which := []canon.Value{}
	for i, n := range e.which {
		if i > 0 && n <= e.which[i-1] {
			return nil, errors.New("an entry cannot say this: unmet effects out of order")
		}
		which = append(which, canon.Num(n))
	}
	some := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	return map[string]canon.Value{
		"effects":  obj("declaration", e.declaration, "verdict", s.Effect, "which", canon.Arr(which...), "why", e.why),
		"evidence": obj("format", source, "location", source+"/"+strings.TrimPrefix(s.Evidence, "0x"), "sha256", s.Evidence, "size", uint64(s.Size)),
		"outcome": obj("authorization", s.Authorization, "block", obj("hash", s.BlockHash, "number", s.Block, "timestamp", s.Time), "leaf", s.Leaf,
			"reason", some(s.Reason), "status", s.Status, "transaction", some(s.Tx)),
	}, nil
}

// Broken gives the leg that bytes speak of which claim to be an entry of this module, and which Read refuses. ok is false when they name none.
func Broken(b []byte) (k store.Key, ok bool) {
	var t struct {
		Core struct {
			ActionKey struct{ ChainID, Kernel, TxHash, Kind any }
		}
	}
	if json.Unmarshal(b, &t) != nil {
		return k, false
	}
	a := t.Core.ActionKey
	said := func(v any) string { return strings.ToLower(fmt.Sprint(v)) }
	id, err := strconv.ParseUint(said(a.ChainID), 10, 64)
	kind, err2 := strconv.ParseUint(said(a.Kind), 10, 8)
	k = store.Key{ChainID: id, Kernel: said(a.Kernel), Kind: uint8(kind), TxHash: said(a.TxHash)}
	return k, err == nil && err2 == nil && address.MatchString(k.Kernel) && hash.MatchString(k.TxHash)
}

// Same is whether an entry says of the leg what the worker says. The evidence may be another one: two files can show the same outcome.
func (o Said) Same(index int, s store.State) bool {
	x := o.State
	return o.Index == index && x.Status == s.Status && x.Reason == s.Reason && x.Authorization == s.Authorization && x.Effect == s.Effect && x.Block == s.Block &&
		x.Declaration == s.Declaration && x.Unmet == s.Unmet && x.Why == s.Why && x.Time == s.Time && x.BlockHash == s.BlockHash && x.Tx == s.Tx && x.Leaf == s.Leaf
}
