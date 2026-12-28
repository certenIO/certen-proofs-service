// Package served reads the list of who is served as it is written on Accumulate, certen-served-list/1 (VR T-214). It is a data account of its own: an entry is one
// version of the list, whole, and names the hash of the version before it. Who may write one is the account's key page, so nothing here looks at a signature. The
// relayer (services/intents/served_list.py of certen-zk-kernel-adapter, which also has the tool that writes the next version) and the gateway read by the same rules:
// testdata/served_list_vectors.json is a copy of theirs, and the test holds its hash.
package served

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Doc is what this package needs to know of a version.
type Doc struct {
	Account  string  `json:"account"`
	Version  uint64  `json:"version"`
	Previous *string `json:"previous"`
	From     uint64  `json:"from"`
	Chains   []struct {
		ID string `json:"chainId"`
	} `json:"chains"`
	Releases []struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
	} `json:"releases"`
	Verifiers []struct {
		Release  string   `json:"release"`
		Chains   []string `json:"chains"`
		Adapter  string   `json:"adapter"`
		CodeHash string   `json:"adapterCodeHash"`
		Programs string   `json:"programs"`
	} `json:"verifiers"`
	Programs  map[string]map[string]string `json:"programs"`
	Factories []struct {
		Chains  []string `json:"chains"`
		Address string   `json:"address"`
	} `json:"factories"`
	Midnight []struct {
		ChainID  string `json:"chainId"`
		RecordID string `json:"recordId"`
	} `json:"midnight"`
}

// Version is one that counts. Begins: `from`, or the block that executed it when that is later.
type Version struct {
	Number uint64 `json:"version"`
	SHA256 string `json:"sha256"`
	Begins uint64 `json:"begins"`
	At     uint64 `json:"at"`
	Tx     string `json:"tx"`
	Raw    string `json:"raw"`
	doc    *Doc
}

// List is the versions that count, in order.
type List []Version

// The form. A shape is a pattern, whole, a list of one shape, maybe (that shape, or null), any (every key, each value of one shape), or fields: `?` behind the name
// of one that may be missing.
type (
	fields map[string]any
	list   struct{ of any }
	maybe  struct{ of any }
	each   struct{ of any }
	number struct{}
)

var (
	text    = regexp.MustCompile(`^[ !#-\[\]-~]{1,1000}[ !#-\[\]-~]{0,1000}$`) // 1 to 2000 of printable ASCII without quote and backslash: a string has one writing
	hash    = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	address = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	sha     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	chainID = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
	account = regexp.MustCompile(`^acc://[a-z0-9][a-z0-9./-]{0,250}$`)
	digits  = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)
	whole   = number{}
	shape   = fields{
		"format": regexp.MustCompile(`^certen-served-list/1$`), "account": account, "version": whole, "previous": maybe{sha}, "from": whole, "note": text,
		"chains":   list{fields{"chainId": chainID, "name": text, "state": regexp.MustCompile(`^(on|paused|off)$`)}},
		"releases": list{fields{"id": text, "validFrom": whole, "sha256": sha, "builds": list{hash}}},
		"verifiers": list{fields{"release": text, "partition": text, "chains": list{chainID}, "role?": regexp.MustCompile(`^(payments|control)$`),
			"rules?": list{fields{"version": whole, "level": whole}}, "adapter": address, "adapterCodeHash": hash, "anchor": address, "lightClient": address, "programs": text}},
		"programs":  each{each{hash}},
		"factories": list{fields{"chains": list{chainID}, "address": address, "codeHash": hash}},
		"midnight":  list{fields{"chainId": chainID, "partition": text, "recordId": hash, "sha256": sha}},
	}
)

// Account says whether a name is one that a list can have.
func Account(name string) bool { return account.MatchString(name) }

func fits(s, v any, where string) error {
	bad := fmt.Errorf("%s has another form", where)
	switch s := s.(type) {
	case *regexp.Regexp:
		if x, ok := v.(string); !ok || !s.MatchString(x) {
			return bad
		}
	case number:
		x, ok := v.(json.Number)
		if n, err := strconv.ParseUint(x.String(), 10, 64); !ok || !digits.MatchString(x.String()) || err != nil || n >= 1<<53 {
			return bad
		}
	case maybe:
		if v != nil {
			return fits(s.of, v, where)
		}
	case list:
		x, ok := v.([]any)
		if !ok {
			return bad
		}
		for i, one := range x {
			if err := fits(s.of, one, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	case each:
		x, ok := v.(map[string]any)
		if !ok {
			return bad
		}
		for k, one := range x {
			if !text.MatchString(k) {
				return bad
			}
			if err := fits(s.of, one, where+"."+k); err != nil {
				return err
			}
		}
	case fields:
		x, ok := v.(map[string]any)
		if !ok {
			return bad
		}
		known := 0
		for name, of := range s {
			name, optional := strings.CutSuffix(name, "?")
			one, there := x[name]
			if !there {
				if !optional {
					return bad
				}
				continue
			}
			known++
			if err := fits(of, one, where+"."+name); err != nil {
				return err
			}
		}
		if known != len(x) {
			return bad
		}
	}
	return nil
}

// Parse is the version that these bytes are. An error: they are none, and why.
func Parse(raw []byte) (*Doc, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, errors.New("it is no JSON")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("it is no JSON")
	}
	var one bytes.Buffer
	e := json.NewEncoder(&one)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil || !bytes.Equal(bytes.TrimSuffix(one.Bytes(), []byte("\n")), raw) {
		return nil, errors.New("it is not written in the one way: keys sorted, no spaces")
	}
	if err := fits(shape, v, "it"); err != nil {
		return nil, err
	}
	var x Doc
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	if (x.Version == 1) != (x.Previous == nil) || x.Version < 1 {
		return nil, errors.New("the first version has the number 1 and names none before it; every other names one")
	}
	return &x, x.whole()
}

// whole says whether what the version names is in it, and once.
func (x *Doc) whole() error {
	seen, chains, releases, used := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	twice := false
	once := func(parts ...string) {
		k := strings.Join(parts, " ")
		twice = twice || seen[k]
		seen[k] = true
	}
	for _, c := range x.Chains {
		once("chain", c.ID)
		chains[c.ID] = true
	}
	for _, r := range x.Releases {
		once("release", r.ID)
		releases[r.ID] = true
	}
	missing := false
	for _, v := range x.Verifiers {
		for _, c := range v.Chains {
			once("verifier", c, v.Adapter)
			missing = missing || !chains[c]
		}
		missing = missing || !releases[v.Release]
		used[v.Programs] = true
	}
	for _, f := range x.Factories {
		for _, c := range f.Chains {
			once("factory", c, f.Address)
			missing = missing || !chains[c]
		}
	}
	for _, m := range x.Midnight {
		once("record", m.ChainID, m.RecordID)
		missing = missing || !chains[m.ChainID]
	}
	for name := range used {
		if _, ok := x.Programs[name]; !ok {
			return errors.New("its verifiers name other programs than it lists")
		}
	}
	switch {
	case twice:
		return errors.New("something stands there twice")
	case missing:
		return errors.New("it names a chain or a release that it does not list")
	case len(used) != len(x.Programs):
		return errors.New("its verifiers name other programs than it lists")
	}
	return nil
}

// Add judges the bytes of an entry, executed at a time by a transaction. An error: it changes nothing, for ever, and why.
func (l List) Add(account string, raw []byte, at uint64, tx string) (List, error) {
	x, err := Parse(raw)
	if err != nil {
		return l, err
	}
	if x.Account != account {
		return l, fmt.Errorf("it is for the account %s", x.Account)
	}
	due, before := uint64(1), ""
	if len(l) > 0 {
		due, before = l[len(l)-1].Number+1, l[len(l)-1].SHA256
	}
	if x.Version != due || (x.Previous == nil) != (before == "") || x.Previous != nil && *x.Previous != before {
		return l, fmt.Errorf("it does not follow the last version: it is version %d, and version %d after %q is due", x.Version, due, before)
	}
	sum := sha256.Sum256(raw)
	return append(slices.Clone(l), Version{Number: x.Version, SHA256: hex.EncodeToString(sum[:]), Begins: max(x.From, at), At: at, Tx: tx, Raw: string(raw), doc: x}), nil
}

// InForce is the highest version that has begun, or nil.
func (l List) InForce(t uint64) *Version {
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].Begins <= t {
			return &l[i]
		}
	}
	return nil
}

// Between are the versions that were in force at some time from first to last. A nil in it: at some time none was.
func (l List) Between(first, last uint64) []*Version {
	out := []*Version{l.InForce(first)}
	for _, v := range l {
		if first < v.Begins && v.Begins <= last {
			out = append(out, l.InForce(v.Begins))
		}
	}
	return out
}

// Lists says whether the version has this verifier on the chain: an adapter with the hash of its code, or on Midnight, without one, the id of an attestor record.
func (v *Version) Lists(chain, verifier, code string) bool {
	for _, x := range v.doc.Verifiers {
		if x.Adapter == verifier && x.CodeHash == code && slices.Contains(x.Chains, chain) {
			return true
		}
	}
	for _, x := range v.doc.Midnight {
		if x.RecordID == verifier && x.ChainID == chain {
			return true
		}
	}
	return false
}

// Release is the sha256 that the version gives to a release; "": it has none of this name.
func (v *Version) Release(id string) string {
	for _, r := range v.doc.Releases {
		if r.ID == id {
			return r.SHA256
		}
	}
	return ""
}
