// Package effects judges what the signers of a batch said that it must do (C07 WP5, DESIGN section 7 and C11).
//
// What can be asked on chain is asked there: the batch ends with calls to the EffectAsserter (contract/), and a wrong value undoes the batch, so
// a leg that ran has passed them. Events and storage slots without a getter cannot be asked there. They are declared: one call
// `declare(bytes)` to the asserter carries a certen-effects/1 document, which the signers so signed, and it is checked here against the
// receipt and the state.
//
// certen-effects/1 is a DRAFT until it is reviewed and frozen (C07 DESIGN C11). No verdict of this package may stand in an entry before that: the outcome
// worker asks for one only when its config says so (draftEffects), and else rules.EntryEffects keeps such a leg back as effects_format_unfrozen.
package effects

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/strictjson"
)

// Format names the declaration.
const Format = "certen-effects/1"

// Max is how many effects one declaration may name.
const Max = 16

// Kinds of an effect.
const (
	Event = "event" // a log of Contract with Topic0 first and, unless DataHash is null, data with that keccak256
	Slot  = "slot"  // the storage slot Slot of Contract holds Value after the deciding block
)

// The reasons of `unprovable`. The second is that of every declaration which Find refuses. Such a verdict names no declaration, for there is none that
// can be read in one way only.
const (
	WrappedExecution   = "wrapped_execution"
	InvalidDeclaration = "invalid_declaration"
)

// ErrDeclaration is every batch whose declaration cannot be read in one way only.
var ErrDeclaration = errors.New("no certen-effects/1 declaration")

func bad(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrDeclaration, fmt.Sprintf(format, args...))
}

// Effect is one declared effect. Every key is always there; those of the other kind are null.
type Effect struct {
	Contract string  `json:"contract"`
	DataHash *string `json:"dataHash"`
	Kind     string  `json:"kind"`
	Slot     *string `json:"slot"`
	Topic0   *string `json:"topic0"`
	Value    *string `json:"value"`
}

type document struct {
	Effects []Effect `json:"effects"`
	Format  string   `json:"format"`
}

// Declaration is a document with the SHA-256 of its bytes (core.effects.declaration). An effect's number is its place in Effects.
type Declaration struct {
	Hash    [32]byte
	Effects []Effect
}

var (
	address20 = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	word32    = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	zero32    = common.Hash{}.Hex()
)

// Parse reads the bytes of a declaration. It takes only what Encode would write: keys in order, no white space, lowercase hex.
func Parse(raw []byte) (*Declaration, error) {
	var d document
	if err := strictjson.Unmarshal(raw, &d); err != nil {
		return nil, bad("%v", err)
	}
	if err := check(d); err != nil {
		return nil, err
	}
	if again, err := json.Marshal(d); err != nil || !bytes.Equal(again, raw) {
		return nil, bad("the bytes are not the canonical ones")
	}
	return &Declaration{sha256.Sum256(raw), d.Effects}, nil
}

// Encode gives the bytes of a declaration.
func Encode(effects []Effect) ([]byte, error) {
	d := document{effects, Format}
	if err := check(d); err != nil {
		return nil, err
	}
	return json.Marshal(d)
}

func check(d document) error {
	if d.Format != Format {
		return bad("the format is %.40q", d.Format)
	}
	if len(d.Effects) == 0 || len(d.Effects) > Max {
		return bad("%d effects, and there may be 1 to %d", len(d.Effects), Max)
	}
	is := func(s *string) bool { return s != nil && word32.MatchString(*s) }
	slots := map[string]bool{}
	for i, e := range d.Effects {
		if !address20.MatchString(e.Contract) {
			return bad("effect %d names no contract", i)
		}
		switch e.Kind {
		case Event:
			// Zeros as a hash of data would be a hash that nothing has, or a word for "any data" which nobody can tell apart from it.
			if !is(e.Topic0) || e.Slot != nil || e.Value != nil || e.DataHash != nil && (!is(e.DataHash) || *e.DataHash == zero32) {
				return bad("effect %d is no event", i)
			}
		case Slot:
			if !is(e.Slot) || !is(e.Value) || e.Topic0 != nil || e.DataHash != nil {
				return bad("effect %d is no slot", i)
			}
			if at := e.Contract + *e.Slot; slots[at] {
				return bad("effect %d names a slot for the second time", i)
			} else {
				slots[at] = true
			}
		default:
			return bad("effect %d is of the kind %.40q", i, e.Kind)
		}
	}
	return nil
}

const abis = `[
 {"type":"function","name":"declare","inputs":[{"name":"declaration","type":"bytes"}]},
 {"type":"function","name":"nativeBalance","inputs":[{"name":"who","type":"address"},{"name":"min","type":"uint256"},{"name":"max","type":"uint256"}]},
 {"type":"function","name":"tokenBalance","inputs":[{"name":"token","type":"address"},{"name":"who","type":"address"},{"name":"min","type":"uint256"},{"name":"max","type":"uint256"}]},
 {"type":"function","name":"answers","inputs":[{"name":"target","type":"address"},{"name":"question","type":"bytes"},{"name":"answerHash","type":"bytes32"}]},
 {"type":"function","name":"execute","inputs":[
  {"name":"f","type":"tuple","components":[{"name":"derivationVersion","type":"uint32"},{"name":"txHash","type":"bytes32"},{"name":"epoch","type":"bytes32"},{"name":"notBefore","type":"uint64"},{"name":"notAfter","type":"uint64"},{"name":"afterTx","type":"bytes32"}]},
  {"name":"calls","type":"tuple[]","components":[{"name":"target","type":"address"},{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},{"name":"minGas","type":"uint256"},{"name":"checkReturn","type":"bool"}]},
  {"name":"verifier","type":"address"},{"name":"evidence","type":"bytes"}]}]`

// ABI is the asserter's functions and the kernel's `execute`.
var ABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(abis))
	if err != nil {
		panic(err) // a constant of this file
	}
	return a
}()

// Call is a call of a kernel's batch, and Fields what stands beside the batch in `execute`.
type (
	Call struct {
		Target      common.Address
		Value       *big.Int
		Data        []byte
		MinGas      *big.Int
		CheckReturn bool
	}
	Fields struct {
		DerivationVersion uint32
		TxHash            [32]byte
		Epoch             [32]byte
		NotBefore         uint64
		NotAfter          uint64
		AfterTx           [32]byte
	}
)

// Calls reads the payload of an EXECUTE leg, the abi.encode of its calls, as the signers signed it.
func Calls(payload []byte) ([]Call, error) {
	list := abi.Arguments{ABI.Methods["execute"].Inputs[1]}
	v, err := list.Unpack(payload)
	if err != nil {
		return nil, bad("the payload is no list of calls: %v", err)
	}
	if again, err := list.Pack(v...); err != nil || !bytes.Equal(again, payload) {
		return nil, bad("the payload is not the canonical encoding of its calls")
	}
	return *abi.ConvertType(v[0], new([]Call)).(*[]Call), nil
}

// Find gives the declaration in a batch, or nil when it has none. asserter is the one that the release in force names; the zero address: none.
// The payload is the signed one, so a stranger who wraps the execution cannot give another declaration.
func Find(payload []byte, asserter common.Address) (*Declaration, error) {
	if asserter == (common.Address{}) {
		return nil, nil
	}
	calls, err := Calls(payload)
	if err != nil {
		return nil, err
	}
	var found *Declaration
	declare := ABI.Methods["declare"]
	for _, c := range calls {
		if c.Target != asserter || len(c.Data) < 4 || !bytes.Equal(c.Data[:4], declare.ID) {
			continue
		}
		if found != nil {
			return nil, bad("the batch declares its effects twice")
		}
		v, err := declare.Inputs.Unpack(c.Data[4:])
		if err != nil {
			return nil, bad("the call of declare: %v", err)
		}
		if again, err := declare.Inputs.Pack(v...); err != nil || !bytes.Equal(again, c.Data[4:]) {
			return nil, bad("the call of declare is not canonical")
		}
		if found, err = Parse(v[0].([]byte)); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// Direct says that a transaction, as its signed bytes, is the call of this leg and nothing else: legacy or of type 1, 2 or 4, to the kernel, its
// input byte for byte the canonical encoding of its own `execute` arguments, and those of this Accumulate transaction. In every other
// transaction code of somebody else ran as well, or another execution, and could have emitted what was declared.
func Direct(raw []byte, kernel common.Address, txHash common.Hash) bool {
	if len(raw) == 0 || raw[0] < 0xc0 && raw[0] != 1 && raw[0] != 2 && raw[0] != 4 {
		return false
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return false
	}
	execute, in := ABI.Methods["execute"], tx.Data()
	if tx.To() == nil || *tx.To() != kernel || len(in) < 4 || !bytes.Equal(in[:4], execute.ID) {
		return false
	}
	v, err := execute.Inputs.Unpack(in[4:])
	if err != nil {
		return false
	}
	if again, err := execute.Inputs.Pack(v...); err != nil || !bytes.Equal(again, in[4:]) {
		return false
	}
	return abi.ConvertType(v[0], new(Fields)).(*Fields).TxHash == [32]byte(txHash)
}

// Verdict is core.effects of an executed leg.
type Verdict struct {
	Declaration string // 0x and 64 digits, or empty
	rules.EffectResult
	Why string
}

// Judge gives the verdict on the events that an executed leg declared. d is Find's; raw is the transaction that ran the leg, logs those of its
// receipt; the caller has both by proof. Each declared event needs a log of its own; one that names its data chooses first, as it can take no
// other.
func Judge(d *Declaration, raw []byte, logs []*types.Log, kernel common.Address, txHash common.Hash) Verdict {
	if d == nil {
		return Verdict{EffectResult: rules.Effects(true, true, nil)}
	}
	seen, used := make([]rules.Effect, len(d.Effects)), map[int]bool{}
	for _, withData := range []bool{true, false} {
		for i, e := range d.Effects {
			seen[i].Slot = e.Kind == Slot
			if e.Kind != Event || (e.DataHash != nil) != withData {
				continue
			}
			for n, l := range logs {
				if !used[n] && l != nil && !l.Removed && l.Address == common.HexToAddress(e.Contract) && len(l.Topics) > 0 && l.Topics[0].Hex() == *e.Topic0 &&
					(e.DataHash == nil || crypto.Keccak256Hash(l.Data).Hex() == *e.DataHash) {
					seen[i].Seen, used[n] = true, true
					break
				}
			}
		}
	}
	v := Verdict{Declaration: common.Hash(d.Hash).Hex(), EffectResult: rules.Effects(true, Direct(raw, kernel, txHash), seen)}
	if v.Verdict == rules.Unprovable {
		v.Why = WrappedExecution
	}
	return v
}

// Of is the verdict of an executed leg. signed is the hash of the payload that its signers signed. The error says what is wrong with a declaration that
// cannot be read, for the log; the verdict stands beside it.
func Of(payload []byte, signed common.Hash, asserter common.Address, raw []byte, logs []*types.Log, kernel common.Address, txHash common.Hash) (Verdict, error) {
	d, err := (*Declaration)(nil), error(nil)
	if asserter != (common.Address{}) && crypto.Keccak256Hash(payload) != signed {
		err = bad("the payload on Accumulate is not the one that ran")
	} else {
		d, err = Find(payload, asserter)
	}
	if err != nil {
		return Verdict{EffectResult: rules.EffectResult{Verdict: rules.Unprovable, Which: []int{}}, Why: InvalidDeclaration}, err
	}
	return Judge(d, raw, logs, kernel, txHash), nil
}

// Targets says whether a call of the batch goes to the asserter. It says so too of a payload that cannot be read, of which nobody knows.
func Targets(payload []byte, signed common.Hash, asserter common.Address) bool {
	calls, err := Calls(payload)
	return err != nil || crypto.Keccak256Hash(payload) != signed || slices.ContainsFunc(calls, func(c Call) bool { return c.Target == asserter })
}

// SlotProof is what the state after a block shows of one declared slot.
type SlotProof struct {
	Effect int // its number in the declaration
	Value  common.Hash
	Met    bool
}

// want is the declared slots, by contract.
func (d *Declaration) want() map[common.Address][]common.Hash {
	out := map[common.Address][]common.Hash{}
	for _, e := range d.Effects {
		if e.Kind == Slot {
			a := common.HexToAddress(e.Contract)
			out[a] = append(out[a], common.HexToHash(*e.Slot))
		}
	}
	return out
}

// Slots proves every declared slot in the state after the block h: Merkle proofs from its state root, whichever node gave them, and never the
// answer of a contract. It is a fact of the block and not of the leg alone, since another transaction of the block may have written the slot (C11),
// so it stands beside an entry and not in it. The State can be kept and read again by anybody with ReadSlots.
func Slots(ctx context.Context, c *chain.Chain, h *types.Header, d *Declaration) (chain.State, []SlotProof, error) {
	want := d.want()
	if len(want) == 0 {
		return chain.State{Header: h}, nil, nil
	}
	s, err := c.StateAt(ctx, h, want)
	if err != nil {
		return s, nil, err
	}
	proofs, err := ReadSlots(s, d)
	return s, proofs, err
}

// ReadSlots reads the declared slots out of a state proof.
func ReadSlots(s chain.State, d *Declaration) ([]SlotProof, error) {
	got, _, err := s.Read(d.want())
	if err != nil {
		return nil, err
	}
	out := []SlotProof{}
	for i, e := range d.Effects {
		if e.Kind == Slot {
			v := got[common.HexToAddress(e.Contract)].Slots[common.HexToHash(*e.Slot)]
			out = append(out, SlotProof{i, v, v == common.HexToHash(*e.Value)})
		}
	}
	return out, nil
}
