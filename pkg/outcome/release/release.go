// Package release reads the release list (certen-release-list/1) for the rules of pkg/outcome/rules.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/rules"
)

const format = "certen-release-list/1"

// Row is a deployment on one chain.
type Row struct {
	ChainID             string  `json:"chainId"`
	ChainIDHash         string  `json:"chainIdHash"`
	Adapter             string  `json:"adapter"`
	AdapterCodeHash     string  `json:"adapterCodeHash"`
	Anchor              string  `json:"anchor"`
	AnchorCodeHash      string  `json:"anchorCodeHash"`
	LightClient         string  `json:"lightClient"`
	LightClientCodeHash string  `json:"lightClientCodeHash"`
	StepProgramA        string  `json:"stepProgramA"`
	StepProgramB        string  `json:"stepProgramB"`
	AggProgramA         *string `json:"aggProgramA"`
	AggProgramB         *string `json:"aggProgramB"`
	VerifierA           string  `json:"verifierA"`
	VerifierB           string  `json:"verifierB"`
	Checkpoint          struct {
		Height       string `json:"height"`
		HeaderHash   string `json:"headerHash"`
		NextValsHash string `json:"nextValsHash"`
		TimeSeconds  string `json:"timeSeconds"`
		TimeNanos    string `json:"timeNanos"`
	} `json:"checkpoint"`
}

// Build is a kernel's creation code and where it is deployed from. The salt is each kernel's own (zkev/1 draft 9): a list that names one is older.
type Build struct {
	CreationCode string          `json:"creationCode"`
	CreationHash string          `json:"creationHash"`
	Deployer     string          `json:"deployer"`
	Salt         json.RawMessage `json:"salt"`
	// The code that the creation leaves, with zeros where it puts the hashes of the two account URLs.
	RuntimeCode          string `json:"runtimeCode"`
	PrincipalHashOffsets []int  `json:"principalHashOffsets"`
	ControlHashOffsets   []int  `json:"controlHashOffsets"`
}

// Release is one release. SHA256 is the hash of its canonical bytes, by which evidence names it.
type Release struct {
	ID             string          `json:"id"`
	ValidFrom      string          `json:"validFrom"`
	Deployments    []Row           `json:"deployments"`
	Kernels        []Build         `json:"kernels"`
	EffectAsserter json.RawMessage `json:"effectAsserter"`
	SHA256         string          `json:"-"`
}

// List is the releases in the order of the list.
type List []Release

// Parse reads a list file. The file's word is taken for which releases count: rules.ValidReleases needs the list's account.
func Parse(raw []byte) (List, error) {
	var file struct {
		Format   string            `json:"format"`
		Releases []json.RawMessage `json:"releases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	if file.Format != format || len(file.Releases) == 0 {
		return nil, fmt.Errorf("not a %s with a release", format)
	}
	var out List
	seen := map[uint64]bool{}
	for _, x := range file.Releases {
		var r Release
		if err := json.Unmarshal(x, &r); err != nil {
			return nil, err
		}
		from, err := strconv.ParseUint(r.ValidFrom, 10, 64)
		if err != nil || seen[from] || len(r.Deployments) == 0 || len(r.Kernels) == 0 {
			return nil, fmt.Errorf("release %q: no validFrom of its own, no deployment or no kernel", r.ID)
		}
		if string(r.EffectAsserter) != "null" {
			return nil, fmt.Errorf("release %q names an effect asserter, which %s does not have", r.ID, format)
		}
		seen[from] = true
		builds := map[string]bool{}
		for _, b := range r.Kernels {
			if b.Salt != nil || builds[b.CreationHash] {
				return nil, fmt.Errorf("release %q: a kernel build has a salt, or stands there twice", r.ID)
			}
			if _, err := b.code("acc://", "acc://"); err != nil {
				return nil, fmt.Errorf("release %q: %w", r.ID, err)
			}
			builds[b.CreationHash] = true
		}
		bytes, err := canonical(x)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(bytes)
		r.SHA256 = "0x" + hex.EncodeToString(sum[:])
		for _, d := range r.Deployments {
			if _, err := d.Light(); err != nil {
				return nil, fmt.Errorf("release %q: %w", r.ID, err)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// canonical: keys in order, no white space. Go writes the keys of a map in order.
func canonical(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

func (r Release) from() uint64 {
	n, _ := strconv.ParseUint(r.ValidFrom, 10, 64) // Parse has read it
	return n
}

// On gives a release's rows of one chain, in its order.
func (r Release) On(chainID uint64) []Row {
	var out []Row
	for _, d := range r.Deployments {
		if d.ChainID == strconv.FormatUint(chainID, 10) {
			out = append(out, d)
		}
	}
	return out
}

// Rules is the list as the rules want it, for one chain.
func (l List) Rules(chainID uint64) []rules.Release {
	var out []rules.Release
	for _, r := range l {
		x := rules.Release{ValidFrom: r.from()}
		for _, d := range r.On(chainID) {
			x.Rows = append(x.Rows, rules.Row{Adapter: d.Adapter, CodeHash: d.AdapterCodeHash, Anchor: d.Anchor})
		}
		out = append(out, x)
	}
	return out
}

// code is the hash of the code that a kernel of the build has, made for these two accounts.
func (b Build) code(principal, control string) (common.Hash, error) {
	code, err := hexutil.Decode(b.RuntimeCode)
	if err != nil || len(code) == 0 {
		return common.Hash{}, fmt.Errorf("kernel build %s: no runtime code", b.CreationHash)
	}
	for _, x := range []struct {
		url     string
		offsets []int
	}{{principal, b.PrincipalHashOffsets}, {control, b.ControlHashOffsets}} {
		if len(x.url) < 6 || len(x.offsets) == 0 {
			return common.Hash{}, fmt.Errorf("kernel build %s: no place for the account %q", b.CreationHash, x.url)
		}
		id := sha256.Sum256([]byte(x.url[6:])) // without acc://
		for _, o := range x.offsets {
			if o < 0 || o+32 > len(code) {
				return common.Hash{}, fmt.Errorf("kernel build %s: an offset outside its code", b.CreationHash)
			}
			copy(code[o:], id[:])
		}
	}
	return crypto.Keccak256Hash(code), nil
}

// KernelCode is the hash of the code of a kernel, by the build that its creation names.
func (l List) KernelCode(creationHash, principal, control string) (common.Hash, error) {
	for _, r := range l {
		for _, b := range r.Kernels {
			if b.CreationHash == creationHash {
				return b.code(principal, control)
			}
		}
	}
	return common.Hash{}, fmt.Errorf("no kernel build %s in the releases", creationHash)
}

// InForce is the release that judges a block with time t (C9).
func (l List) InForce(chainID, t uint64) Release {
	x := rules.InForce(l.Rules(chainID), t)
	for _, r := range l {
		if r.from() == x.ValidFrom {
			return r
		}
	}
	panic("release: the rules chose a release that is not in the list")
}

// Light is the row's light client.
func (d Row) Light() (rules.LightClient, error) {
	height, err1 := strconv.ParseUint(d.Checkpoint.Height, 10, 64)
	seconds, err2 := strconv.ParseUint(d.Checkpoint.TimeSeconds, 10, 64)
	nanos, err3 := strconv.ParseUint(d.Checkpoint.TimeNanos, 10, 32)
	if errors.Join(err1, err2, err3) != nil {
		return rules.LightClient{}, fmt.Errorf("the checkpoint of %s is not a header", d.LightClient)
	}
	lc := rules.LightClient{ChainID: d.ChainID, Address: d.LightClient, ChainIDHash: d.ChainIDHash, StepA: d.StepProgramA, StepB: d.StepProgramB,
		Checkpoint: rules.Header{Height: height, Hash: d.Checkpoint.HeaderHash, NextVals: d.Checkpoint.NextValsHash, Seconds: seconds, Nanos: uint32(nanos)}}
	if d.AggProgramA != nil && d.AggProgramB != nil {
		lc.AggA, lc.AggB = *d.AggProgramA, *d.AggProgramB
	}
	return lc, nil
}
