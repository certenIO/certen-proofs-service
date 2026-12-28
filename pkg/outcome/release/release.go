// Package release reads the release list (certen-release-list/1) for the rules of pkg/outcome/rules. ParseDraft reads certen-release-list/2 as well,
// whose releases may name effect asserters.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"strconv"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/strictjson"
)

const (
	format      = "certen-release-list/1"
	formatDraft = "certen-release-list/2" // a DRAFT, as certen-effects/1 is (C07 DESIGN C9, C11)
)

// Row is a deployment on one chain.
type Row struct {
	ChainID             string  `json:"chainId"`
	ChainIDHash         string  `json:"chainIdHash"`
	Partition           string  `json:"partition,omitempty"`       // the name of the Accumulate network that the row is for: ChainIDHash is its hash
	MinHeaderHeight     string  `json:"minHeaderHeight,omitempty"` // the lowest header whose proofs the adapter takes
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
	// Of a deployment for P_intent version 5 (zkev/1, 5.1), and empty in any other.
	// The programs that prove a payment alone, and those that prove a batch of them (version 5 only; zkev/1, 6.1b).
	IntentProgramA   string  `json:"intentProgramA"`
	IntentProgramB   string  `json:"intentProgramB"`
	BatchProgramA    string  `json:"batchProgramA,omitempty"`
	BatchProgramB    string  `json:"batchProgramB,omitempty"`
	StatementVersion int     `json:"statementVersion,omitempty"`
	Role             string  `json:"role,omitempty"`
	Examined         []Rules `json:"rules,omitempty"`
	// Of version 4. Only their absence in version 5 matters here; the separate verifier reads them.
	Executors json.RawMessage `json:"allowedExecutorVersions,omitempty"`
	Flags     json.RawMessage `json:"requiredFlags,omitempty"`
}

// Rules is a version of Accumulate's executor with its KourouPatch level.
type Rules struct {
	Version uint32 `json:"version"`
	Level   uint32 `json:"level"`
}

// The adapters for version 5: Payments answers under examined rules only, ControlOnly where the other one does not, and for a CONTROL only.
const (
	Payments    = "payments"
	ControlOnly = "control"
)

// V5 says whether the row's anchor takes P_intent version 5.
func (d Row) V5() bool { return d.StatementVersion == 5 }

// Listed says whether the pair, version + 65536 * level, is one that the row's anchor lists as examined.
func (d Row) Listed(pair uint32) bool {
	for _, r := range d.Examined {
		if r.Version+65536*r.Level == pair {
			return true
		}
	}
	return false
}

// checkVersion holds a row to its version: what the constructor of the anchor for version 5 takes, a partition that is the one of its id and a lowest height, and
// nothing of version 5 in a row for version 4.
func (d Row) checkVersion() error {
	if d.StatementVersion == 0 && d.Role == "" && d.Examined == nil {
		return nil
	}
	if !d.V5() || d.Role != Payments && d.Role != ControlOnly || len(d.Examined) == 0 || len(d.Examined) > 4 || d.Executors != nil || d.Flags != nil {
		return fmt.Errorf("adapter %s: its statement version, role, rules or fields of another version do not go together", d.Adapter)
	}
	programs := map[string]bool{}
	for _, p := range []string{d.IntentProgramA, d.IntentProgramB, d.BatchProgramA, d.BatchProgramB} {
		if !hash.MatchString(p) || programs[p] {
			return fmt.Errorf("adapter %s: %.70q is no program id, or stands for two programs", d.Adapter, p)
		}
		programs[p] = true
	}
	last := uint64(9)<<32 | 1 // the tagged state tree begins with version 9 at level 2
	for _, r := range d.Examined {
		at := uint64(r.Version)<<32 | uint64(r.Level)
		if at <= last || r.Version >= 65535 || r.Level >= 65535 {
			return fmt.Errorf("adapter %s: its rules do not rise from version 9 at level 2, or name 65535", d.Adapter)
		}
		last = at
	}
	if sum := sha256.Sum256([]byte(d.Partition)); !partition.MatchString(d.Partition) || d.ChainIDHash != "0x"+hex.EncodeToString(sum[:]) {
		return fmt.Errorf("adapter %s: its partition %.40q is none, or not the one of its chainIdHash %.70q", d.Adapter, d.Partition, d.ChainIDHash)
	}
	if n, err := strconv.ParseUint(d.MinHeaderHeight, 10, 64); err != nil || n == 0 || strconv.FormatUint(n, 10) != d.MinHeaderHeight {
		return fmt.Errorf("adapter %s: its minHeaderHeight %.40q is no height above 0", d.Adapter, d.MinHeaderHeight)
	}
	return nil
}

// checkPairs compares the rows of a release as they are written, with the keys that Row does not read: what two rows with one adapter or one anchor may
// say (zkev/1, 5.1).
func checkPairs(release json.RawMessage) error {
	var r struct {
		Deployments []map[string]any `json:"deployments"`
	}
	d := json.NewDecoder(bytes.NewReader(release))
	d.UseNumber()
	if err := d.Decode(&r); err != nil {
		return err
	}
	for i, a := range r.Deployments {
		_, five := a["statementVersion"]
		for _, k := range []string{"role", "rules", "batchProgramA", "batchProgramB"} {
			if _, ok := a[k]; ok != five {
				return fmt.Errorf("adapter %v: %s and statementVersion do not go together", a["adapter"], k)
			}
		}
		if five && fmt.Sprint(a["statementVersion"]) != "5" {
			return fmt.Errorf("adapter %v: its statementVersion is not 5", a["adapter"])
		}
		for _, b := range r.Deployments[:i] {
			if a["chainId"] != b["chainId"] {
				continue
			}
			_, too := b["statementVersion"]
			if a["adapter"] == b["adapter"] && (five || too) {
				return fmt.Errorf("adapter %v stands there twice", a["adapter"])
			}
			if a["anchor"] != b["anchor"] {
				continue
			}
			if !five || !too { // of version 4 each adapter has an anchor of its own, and the rules for later proofs differ there
				return fmt.Errorf("anchor %v has two rows that are not both for version 5", a["anchor"])
			}
			x, y := maps.Clone(a), maps.Clone(b)
			for _, k := range []string{"adapter", "adapterCodeHash", "role", "minHeaderHeight"} {
				delete(x, k)
				delete(y, k)
			}
			if !reflect.DeepEqual(x, y) {
				return fmt.Errorf("anchor %v: its rows differ in more than the adapter", a["anchor"])
			}
		}
	}
	return nil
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

	asserters []Asserter
}

// Asserter is the contract of one chain to which a batch declares its effects. In a list of the second format effectAsserter is null, or a list of these,
// one for a chain.
type Asserter struct {
	ChainID  string `json:"chainId"`
	Address  string `json:"address"`
	CodeHash string `json:"codeHash"`
}

// List is the releases in the order of the list.
type List []Release

// Parse reads a list file. The file's word is taken for which releases count: rules.ValidReleases needs the list's account.
func Parse(raw []byte) (List, error) { return parse(raw, false) }

// ParseDraft reads a list of the first format as Parse does, and one of the second format too.
func ParseDraft(raw []byte) (List, error) { return parse(raw, true) }

func parse(raw []byte, draft bool) (List, error) {
	var file struct {
		Format   string            `json:"format"`
		Releases []json.RawMessage `json:"releases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	second := draft && file.Format == formatDraft
	if file.Format != format && !second || len(file.Releases) == 0 {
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
		if second {
			if r.asserters, err = r.readAsserters(); err != nil {
				return nil, fmt.Errorf("release %q: its effect asserters: %w", r.ID, err)
			}
		} else if string(r.EffectAsserter) != "null" {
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
		if err := checkPairs(x); err != nil {
			return nil, fmt.Errorf("release %q: %w", r.ID, err)
		}
		for _, d := range r.Deployments {
			if _, err := d.Light(); err != nil {
				return nil, fmt.Errorf("release %q: %w", r.ID, err)
			}
			if err := d.checkVersion(); err != nil {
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

var (
	address = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	hash    = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	// The id of a partition with accounts, as its CometBFT headers have it.
	partition = regexp.MustCompile(`^[0-9A-Za-z-]+\.BVN[1-9][0-9]*$`)
)

func (r Release) readAsserters() ([]Asserter, error) {
	if len(r.EffectAsserter) == 0 {
		return nil, errors.New("the key is missing")
	}
	if string(r.EffectAsserter) == "null" {
		return nil, nil
	}
	var out []Asserter
	if err := strictjson.Unmarshal(r.EffectAsserter, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("an empty list, where null is the word for none")
	}
	chains := map[string]bool{}
	for _, a := range out {
		switch n, err := strconv.ParseUint(a.ChainID, 10, 64); {
		case err != nil || n == 0 || strconv.FormatUint(n, 10) != a.ChainID || len(r.On(n)) == 0:
			return nil, fmt.Errorf("chain %.40q is none of the release's", a.ChainID)
		case chains[a.ChainID]:
			return nil, fmt.Errorf("chain %s has two", a.ChainID)
		case !address.MatchString(a.Address) || common.HexToAddress(a.Address) == (common.Address{}):
			return nil, fmt.Errorf("chain %s: %.60q is no address", a.ChainID, a.Address)
		case !hash.MatchString(a.CodeHash) || common.HexToHash(a.CodeHash) == (common.Hash{}) || common.HexToHash(a.CodeHash) == types.EmptyCodeHash:
			return nil, fmt.Errorf("chain %s: %.80q is the hash of no code", a.ChainID, a.CodeHash)
		}
		chains[a.ChainID] = true
		for _, d := range r.Deployments {
			if d.ChainID == a.ChainID && (a.Address == d.Adapter || a.Address == d.Anchor || a.Address == d.LightClient) {
				return nil, fmt.Errorf("chain %s: %s is another contract of the release", a.ChainID, a.Address)
			}
		}
	}
	return out, nil
}

// Asserter is the effect asserter that the release names for a chain. false: it names none.
func (r Release) Asserter(chainID uint64) (Asserter, bool) {
	for _, a := range r.asserters {
		if a.ChainID == strconv.FormatUint(chainID, 10) {
			return a, true
		}
	}
	return Asserter{}, false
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
