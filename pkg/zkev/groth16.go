package zkev

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// The two Groth16 verifiers (ZKEV1.md 6.3, public-inputs.md).

//go:embed verifying-keys.json
var keysFile []byte

type verifyingKey struct {
	alpha              bn254.G1Affine
	beta, gamma, delta bn254.G2Affine
	ic                 [6]bn254.G1Affine
}

const (
	lengthProofA = 356
	lengthProofB = 260
)

var (
	keyA, keyB               *verifyingKey
	sp1VerifierHash, sp1Root word
	riscKeyDigest            word
	riscControlRoot, riscBN  word
	riscPostState            word
	riscSelector             []byte
	tagOutput, tagClaim      = sha([]byte("risc0.Output")), sha([]byte("risc0.ReceiptClaim"))
	scalarField              = fr.Modulus()
)

type keyJSON struct {
	Alpha, Beta, Gamma, Delta []string
	IC                        [][]string
	VerifierHash, VkRoot      string
	ControlRoot               string
	Bn254ControlID            string `json:"bn254ControlId"`
	PostState                 string
}

func init() {
	var f struct{ Sp1, Risc0 keyJSON }
	if err := json.Unmarshal(keysFile, &f); err != nil {
		panic("the verifying keys built into this program cannot be read: " + err.Error())
	}
	keyA, keyB = f.Sp1.key(), f.Risc0.key()
	sp1VerifierHash, sp1Root = unhexWord(f.Sp1.VerifierHash), unhexWord(f.Sp1.VkRoot)
	riscControlRoot, riscBN = unhexWord(f.Risc0.ControlRoot), unhexWord(f.Risc0.Bn254ControlID)
	riscPostState = unhexWord(f.Risc0.PostState)
	riscKeyDigest = keyB.riscDigest()
	tag, controlID := sha([]byte("risc0.Groth16ReceiptVerifierParameters")), reversed(riscBN)
	parameters := sha(tag[:], riscControlRoot[:], controlID[:], riscKeyDigest[:], []byte{3, 0})
	riscSelector = parameters[:4]
}

func (k keyJSON) key() *verifyingKey {
	element := func(s string) (e fp.Element) {
		if _, err := e.SetString(s); err != nil {
			panic("a verifying key built into this program has no number: " + s)
		}
		return e
	}
	g1 := func(c []string) (p bn254.G1Affine) {
		p.X, p.Y = element(c[0]), element(c[1])
		return p
	}
	g2 := func(c []string) (p bn254.G2Affine) { // real part first in this file
		p.X.A0, p.X.A1, p.Y.A0, p.Y.A1 = element(c[0]), element(c[1]), element(c[2]), element(c[3])
		return p
	}
	v := &verifyingKey{alpha: g1(k.Alpha), beta: g2(k.Beta), gamma: g2(k.Gamma), delta: g2(k.Delta)}
	for i := range v.ic {
		v.ic[i] = g1(k.IC[i])
	}
	return v
}

// riscDigest is the digest by which RISC Zero names a verifying key.
func (v *verifyingKey) riscDigest() word {
	g1 := func(p bn254.G1Affine) word {
		x, y := p.X.Bytes(), p.Y.Bytes()
		return sha(x[:], y[:])
	}
	g2 := func(p bn254.G2Affine) word {
		a, b, c, d := p.X.A1.Bytes(), p.X.A0.Bytes(), p.Y.A1.Bytes(), p.Y.A0.Bytes()
		return sha(a[:], b[:], c[:], d[:])
	}
	tagIC := sha([]byte("risc0_groth16.VerifyingKey.IC"))
	var list word
	for i := len(v.ic) - 1; i >= 0; i-- {
		h := g1(v.ic[i])
		list = sha(tagIC[:], h[:], list[:], []byte{2, 0})
	}
	tag := sha([]byte("risc0_groth16.VerifyingKey"))
	a, b, c, d := g1(v.alpha), g2(v.beta), g2(v.gamma), g2(v.delta)
	return sha(tag[:], a[:], b[:], c[:], d[:], list[:], []byte{5, 0})
}

func reversed(w word) word {
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		w[i], w[j] = w[j], w[i]
	}
	return w
}

// split gives the two public inputs of RISC Zero for a digest: its first and its last 16 bytes, each read little-endian.
func split(d word) (low, high word) {
	r := reversed(d)
	copy(low[16:], r[16:])
	copy(high[16:], r[:16])
	return low, high
}

// holds checks one proof of 8 words: A, B with the imaginary part first, C. Anything that the precompiles of the target
// chain would refuse is false.
func (v *verifyingKey) holds(proof []byte, inputs [5]word) bool {
	if len(proof) != 256 {
		return false
	}
	var c [8]fp.Element
	for i := range c {
		if c[i].SetBytesCanonical(proof[32*i:32*i+32]) != nil {
			return false
		}
	}
	a := bn254.G1Affine{X: c[0], Y: c[1]}
	var b bn254.G2Affine
	b.X.A1, b.X.A0, b.Y.A1, b.Y.A0 = c[2], c[3], c[4], c[5]
	last := bn254.G1Affine{X: c[6], Y: c[7]}
	if !a.IsOnCurve() || !last.IsOnCurve() || !b.IsOnCurve() || !b.IsInSubGroup() {
		return false
	}
	var sum bn254.G1Jac
	sum.FromAffine(&v.ic[0])
	for i := range inputs {
		n := new(big.Int).SetBytes(inputs[i][:])
		if n.Cmp(scalarField) >= 0 {
			return false
		}
		var term bn254.G1Affine
		term.ScalarMultiplication(&v.ic[i+1], n)
		sum.AddMixed(&term)
	}
	var l, minusA bn254.G1Affine
	l.FromJacobian(&sum)
	minusA.Neg(&a)
	ok, err := bn254.PairingCheck(
		[]bn254.G1Affine{minusA, v.alpha, l, last},
		[]bn254.G2Affine{b, v.beta, v.gamma, v.delta})
	return err == nil && ok
}

// proofPair is one statement with a proof of each stack.
type proofPair struct {
	publicValues       []byte
	programA, programB word
	proofA, proofB     []byte // nil: missing
}

// verify runs the checks in the order of 6.3, from the length on. The caller has judged the programs.
func (p *proofPair) verify() error {
	if p.proofA == nil || p.proofB == nil {
		return fail("stack_missing", "a proof of one of the two stacks is missing")
	}
	if err := p.lengths(); err != nil {
		return err
	}
	if !bytes.Equal(p.proofA[:4], sp1VerifierHash[:4]) {
		return fail("selector", "proof A is for another verifier")
	}
	if !bytes.Equal(p.proofB[:4], riscSelector) {
		return fail("selector", "proof B is for another verifier")
	}
	at := func(i int) word { return word(p.proofA[4+32*i : 36+32*i]) }
	exit, root, nonce := at(0), at(1), at(2)
	if !isZero(exit) {
		return fail("exit_code", "the program behind proof A did not end well")
	}
	if root != sp1Root {
		return fail("vk_root", "proof A names another recursion key")
	}
	digest := sha(p.publicValues)
	journal := digest
	digest[0] &= 0x1f
	if !keyA.holds(p.proofA[100:], [5]word{p.programA, digest, exit, root, nonce}) {
		return fail("groth16_a", "the proof of SP1 does not hold")
	}
	zero := word{}
	output := sha(tagOutput[:], journal[:], zero[:], []byte{2, 0})
	claim := sha(tagClaim[:], zero[:], p.programB[:], riscPostState[:], output[:], make([]byte, 8), []byte{4, 0})
	rootLow, rootHigh := split(riscControlRoot)
	claimLow, claimHigh := split(claim)
	if !keyB.holds(p.proofB[4:], [5]word{rootLow, rootHigh, claimLow, claimHigh, riscBN}) {
		return fail("groth16_b", "the proof of RISC Zero does not hold")
	}
	return nil
}

func (p *proofPair) lengths() error {
	for _, x := range []struct {
		proof []byte
		want  int
		name  string
	}{{p.proofA, lengthProofA, "A"}, {p.proofB, lengthProofB, "B"}} {
		if len(x.proof) > x.want {
			return fail("trailing_bytes", "proof "+x.name+" has bytes after its end")
		}
		if len(x.proof) < x.want {
			return fail("proof_length", "proof "+x.name+" is too short")
		}
	}
	return nil
}

// ProofPair is a pair of exported proof files: one statement, proven by both stacks.
type ProofPair struct {
	ProgramA, ProgramB           *[32]byte
	PublicValuesA, PublicValuesB []byte
	ProofA, ProofB               []byte
}

// VerifyPair checks a pair of proof files. programs holds the pairs of program ids that a release names. The result is nil,
// or a refusal; Reason gives its name.
func VerifyPair(p ProofPair, programs [][2][32]byte) error {
	if p.ProofA == nil || p.ProofB == nil || p.ProgramA == nil || p.ProgramB == nil {
		return fail("stack_missing", "a proof of one of the two stacks is missing")
	}
	if !bytes.Equal(p.PublicValuesA, p.PublicValuesB) {
		return fail("public_values_mismatch_between_stacks", "the two proofs have different public values")
	}
	known := false
	for _, k := range programs {
		known = known || (k[0] == *p.ProgramA && k[1] == *p.ProgramB)
	}
	if !known {
		return fail("program_id", "no release names this pair of programs")
	}
	return (&proofPair{publicValues: p.PublicValuesA, programA: *p.ProgramA, programB: *p.ProgramB,
		proofA: p.ProofA, proofB: p.ProofB}).verify()
}
