package lights

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

var (
	selUpdate   = []byte{0x98, 0x40, 0x77, 0x75} // update(bytes,bytes,bytes)
	selBackfill = []byte{0x17, 0x45, 0x88, 0xfa} // backfill(bytes,bytes,bytes)
)

const (
	sizeA    = 356
	sizeB    = 260
	sizeStep = 512
	sizeAgg  = 480
)

func typ(name string) abi.Argument {
	t, err := abi.NewType(name, "", nil)
	if err != nil {
		panic(err)
	}
	return abi.Argument{Type: t}
}

var (
	threeBytes = abi.Arguments{typ("bytes"), typ("bytes"), typ("bytes")}
	askA       = abi.Arguments{typ("bytes32"), typ("bytes"), typ("bytes")}
	askB       = abi.Arguments{typ("bytes"), typ("bytes32"), typ("bytes32")}
)

func hx(b []byte) string { return "0x" + hex.EncodeToString(b) }

// Address is an address as files and rules write it.
func Address(a common.Address) string { return hx(a[:]) }

// Event is what a log of a light client says, with the transaction that made it. ok is false for a log that moves nothing.
func Event(l types.Log, raw []byte) (e rules.HeaderEvent, ok bool, err error) {
	switch {
	case len(l.Topics) == 3 && l.Topics[0] == headerBackfilled:
		e.Backfill, e.From = true, l.Topics[2].Big().Uint64()
	case len(l.Topics) >= 2 && l.Topics[0] == headUpdated:
	default:
		return e, false, nil
	}
	if len(l.Data) < 128 {
		return e, false, errors.New("a light client's log with too little data")
	}
	word := func(i int) []byte { return l.Data[32*i : 32*i+32] }
	e.To = rules.Header{Height: l.Topics[1].Big().Uint64(), Hash: hx(word(0)), NextVals: hx(word(1)), Seconds: binary.BigEndian.Uint64(word(2)[24:]),
		Nanos: binary.BigEndian.Uint32(word(3)[28:])}
	e.Call, err = directCall(l.Address, raw)
	return e, true, err
}

// directCall gives the arguments of a transaction that calls the light client itself (C6): its input is exactly their canonical encoding.
// The rules judge their lengths.
func directCall(client common.Address, raw []byte) (*rules.Call, error) {
	if len(raw) == 0 || raw[0] < 0xc0 && raw[0] != 1 && raw[0] != 2 && raw[0] != 4 {
		return nil, nil // another kind of envelope
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return nil, err
	}
	in := tx.Data()
	if tx.To() == nil || *tx.To() != client || len(in) < 4 || !bytes.Equal(in[:4], selUpdate) && !bytes.Equal(in[:4], selBackfill) {
		return nil, nil
	}
	v, err := threeBytes.Unpack(in[4:])
	if err != nil {
		return nil, nil
	}
	if again, err := threeBytes.Pack(v...); err != nil || !bytes.Equal(again, in[4:]) {
		return nil, nil
	}
	return &rules.Call{PublicValues: hx(v[0].([]byte)), ProofA: hx(v[1].([]byte)), ProofB: hx(v[2].([]byte))}, nil
}

// Hop is the direct steps behind a wrapped step.
type Hop struct {
	From, To uint64
	Steps    []rules.Step
}

// HopOf finds the proof that the light client took for the step in log l, whose transaction came through another contract: in the call data
// of the transaction, else in its trace. Nothing there is believed. A candidate counts only when it leads by the rule of a hop from the
// header `from` to the one in the log, and both proof verifiers of the release accept it. nil when none does.
func HopOf(ctx context.Context, c *chain.Chain, row release.Row, from rules.Header, e rules.HeaderEvent, tx common.Hash, raw []byte) (*Hop, error) {
	try := func(v [3][]byte) (*Hop, error) { return hopFrom(ctx, c, row, from, e.To, v) }
	var t types.Transaction
	if t.UnmarshalBinary(raw) == nil {
		in := t.Data()
		for i := 0; i+4 <= len(in); i++ {
			if !bytes.Equal(in[i:i+4], selUpdate) && !bytes.Equal(in[i:i+4], selBackfill) {
				continue
			}
			if v, ok := arguments(in[i+4:]); ok {
				if h, err := try(v); h != nil || err != nil {
					return h, err
				}
			}
		}
	}
	client := common.HexToAddress(row.LightClient)
	var walk func(chain.Frame) (*Hop, error)
	walk = func(f chain.Frame) (*Hop, error) {
		if f.To == client && len(f.Input) > 4 && (bytes.Equal(f.Input[:4], selUpdate) || bytes.Equal(f.Input[:4], selBackfill)) {
			if v, ok := arguments(f.Input[4:]); ok {
				if h, err := try(v); h != nil || err != nil {
					return h, err
				}
			}
		}
		for _, x := range f.Calls {
			if h, err := walk(x); h != nil || err != nil {
				return h, err
			}
		}
		return nil, nil
	}
	var found *Hop
	var asked error
	judged := false
	err := c.Trace(ctx, tx, func(top chain.Frame) error {
		h, err := walk(top)
		switch {
		case err != nil:
			asked = err
		case h == nil:
			judged, err = true, errors.New("no proof in it")
		default:
			found = h
		}
		return err
	})
	switch {
	case found != nil:
		return found, nil
	case asked != nil:
		return nil, asked
	case judged:
		return nil, nil
	}
	return nil, err
}

// arguments reads (bytes,bytes,bytes) by the rules of the ABI, whatever else the data holds.
func arguments(b []byte) (v [3][]byte, ok bool) {
	number := func(at uint64) (uint64, bool) {
		if at > uint64(len(b)) || uint64(len(b))-at < 32 || !bytes.Equal(b[at:at+24], make([]byte, 24)) {
			return 0, false
		}
		return binary.BigEndian.Uint64(b[at+24:]), true
	}
	for i := range v {
		off, ok1 := number(uint64(32 * i))
		if !ok1 {
			return v, false
		}
		size, ok2 := number(off)
		if !ok2 || size > uint64(len(b))-off-32 {
			return v, false
		}
		v[i] = b[off+32 : off+32+size]
	}
	return v, true
}

func hopFrom(ctx context.Context, c *chain.Chain, row release.Row, from, to rules.Header, v [3][]byte) (*Hop, error) {
	lc, err := row.Light()
	if err != nil {
		return nil, err
	}
	// The contracts ignore what follows a proof.
	if len(v[0]) != sizeStep && len(v[0]) != sizeAgg || len(v[1]) < sizeA || len(v[2]) < sizeB {
		return nil, nil
	}
	dec := func(n uint64) string { return strconv.FormatUint(n, 10) }
	s := rules.Step{From: dec(from.Height), To: dec(to.Height), Kind: "direct", ProgramA: lc.StepA, ProgramB: lc.StepB, PublicValues: hx(v[0]),
		ProofA: hx(v[1][:sizeA]), ProofB: hx(v[2][:sizeB])}
	if len(v[0]) == sizeAgg {
		s.ProgramA, s.ProgramB = lc.AggA, lc.AggB
	}
	// The rule of a hop is the one of CheckSteps for a path of one wrapped step that begins at this header.
	lc.Checkpoint = from
	wrapped := rules.Step{From: s.From, To: s.To, Kind: "wrapped", HeaderHash: to.Hash, NextValidatorsHash: to.NextVals, Seconds: dec(to.Seconds), Nanos: &to.Nanos}
	var asked error
	bad := rules.CheckSteps(lc, rules.Steps{Backfills: []rules.StepList{}, Updates: rules.StepList{Rest: []rules.Step{wrapped}, Segments: []string{}, To: s.To}},
		map[uint64]string{to.Height: to.Hash}, rules.StepSources{
			Record: func(uint64) (rules.Header, bool) { return to, true },
			Hop:    func(string, string) []rules.Step { return []rules.Step{s} },
			Prove: func(s rules.Step) bool {
				ok, err := Accepted(ctx, c, row, s)
				asked = err
				return ok
			},
		})
	if asked != nil || bad != "" {
		return nil, asked
	}
	return &Hop{from.Height, to.Height, []rules.Step{s}}, nil
}

// Accepted asks the release's two proof verifiers on the chain about a direct step, as the light client does.
func Accepted(ctx context.Context, c *chain.Chain, row release.Row, s rules.Step) (bool, error) {
	values, proofA, proofB := common.FromHex(s.PublicValues), common.FromHex(s.ProofA), common.FromHex(s.ProofB)
	a, err := askA.Pack(common.HexToHash(s.ProgramA), values, proofA)
	if err != nil {
		return false, err
	}
	b, err := askB.Pack(proofB, common.HexToHash(s.ProgramB), sha256.Sum256(values))
	if err != nil {
		return false, err
	}
	for _, q := range []struct {
		to, signature string
		input         []byte
	}{{row.VerifierA, "verifyProof(bytes32,bytes,bytes)", a}, {row.VerifierB, "verify(bytes,bytes32,bytes32)", b}} {
		ok, err := c.Accepts(ctx, common.HexToAddress(q.to), append(crypto.Keccak256([]byte(q.signature))[:4], q.input...))
		if !ok || err != nil {
			return false, err
		}
	}
	return true, nil
}
