// Package evidence writes the files of zkev/1 (C07 DESIGN.md 1.4 and 11): the core, which the deciding block fixes to the byte, and the
// additions beside it. The fields of each type stand in the order of their keys, and Bytes refuses anything that is not canonical.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/certen/proofs-service/lift/pkg/canon"
	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
)

const (
	coreFormat     = "zkev/1"
	additionFormat = "zkev-add/1"
	fileFormat     = "zkev-file/1"
)

// Inclusion is a log, with its transaction and receipt under the roots of the header. LogIndex counts inside the receipt.
type Inclusion struct {
	Header   string   `json:"header"`
	Index    uint32   `json:"index"`
	LogIndex uint32   `json:"logIndex"`
	Nodes    []string `json:"nodes"`
}

// Change is one change of a verifier set.
type Change struct {
	Add      string `json:"add,omitempty"`
	CodeHash string `json:"codeHash,omitempty"`
	Remove   string `json:"remove,omitempty"`
}

// Epoch is one CONTROL.
type Epoch struct {
	BlockHash   string   `json:"blockHash"`
	BlockNumber string   `json:"blockNumber"`
	Changes     []Change `json:"changes"`
	Salt        string   `json:"salt"`
	TxHash      string   `json:"txHash"`
}

// Core is the file that core.evidence.sha256 of the entry names.
type Core struct {
	Authorization Authorization `json:"authorization"`
	Format        string        `json:"format"`
	Intent        Intent        `json:"intent"`
	Kernel        Kernel        `json:"kernel"`
	Leg           Leg           `json:"leg"`
	Outcome       Outcome       `json:"outcome"`
	Release       Release       `json:"release"`
}

type Authorization struct {
	AccumulateReceipt *accumulate.Receipt `json:"accumulateReceipt"`
	Adapter           *string             `json:"adapter"`
	Anchor            *string             `json:"anchor"`
	Batch             *Inclusion          `json:"batch,omitempty"` // of a payment that was proven in a batch: the event that shows its section (zkev/1, 6.1b)
	Event             *Inclusion          `json:"event"`
	LightClient       *string             `json:"lightClient"`
	Status            string              `json:"status"`
	Steps             *rules.Steps        `json:"steps"`
}

type Intent struct {
	Transaction string `json:"transaction"`
}

type Kernel struct {
	ControlURL       string   `json:"controlUrl"`
	CreationHash     string   `json:"creationHash"`
	LaunchCodeHashes []string `json:"launchCodeHashes"`
	LaunchVerifiers  []string `json:"launchVerifiers"`
	PrincipalURL     string   `json:"principalUrl"`
	Salt             string   `json:"salt"`
}

type Leg struct {
	ChainID  string `json:"chainId"`
	Kernel   string `json:"kernel"`
	Kind     uint8  `json:"kind"`
	LegIndex int    `json:"legIndex"`
	Time     string `json:"time"`
	TxHash   string `json:"txHash"`
}

type Outcome struct {
	AfterRun *Inclusion `json:"afterRun"`
	Block    string     `json:"block"`
	Created  *Inclusion `json:"created"`
	Epochs   []Epoch    `json:"epochs"`
	Event    *Inclusion `json:"event"`
	Parent   *string    `json:"parent"`
	Reason   *string    `json:"reason"`
	Status   string     `json:"status"`
}

type Release struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// State is the addition that shows the kernel at a later block W.
type State struct {
	Block     string     `json:"block"`
	Core      string     `json:"core"`
	EpochEnds *EpochEnds `json:"epochEnds"`
	Format    string     `json:"format"`
	Kind      string     `json:"kind"`
	Later     Later      `json:"later"`
	Nodes     []string   `json:"nodes"`
}

type EpochEnds struct {
	After  []string `json:"after"`
	Before []string `json:"before"`
}

type Later struct {
	AfterRun *Inclusion   `json:"afterRun"`
	Epochs   []Epoch      `json:"epochs"`
	LegRun   *Inclusion   `json:"legRun"`
	Proofs   []LaterProof `json:"proofs"`
}

type LaterProof struct {
	Adapter string     `json:"adapter"`
	Event   *Inclusion `json:"event"`
}

// Control is the receipt of one CONTROL.
type Control struct {
	Event  *Inclusion `json:"event"`
	Format string     `json:"format"`
	Kind   string     `json:"kind"`
}

// Hop is the direct steps behind a wrapped one.
type Hop struct {
	Format string       `json:"format"`
	From   string       `json:"from"`
	Kind   string       `json:"kind"`
	Steps  []rules.Step `json:"steps"`
	To     string       `json:"to"`
}

// Final shows that a block is final, by a CFE1 container.
type Final struct {
	Block    string `json:"block"`
	Core     string `json:"core"`
	Evidence string `json:"evidence"`
	Format   string `json:"format"`
	Kind     string `json:"kind"`
	Level    uint8  `json:"level"`
}

// Records shows what the light client holds for wrapped steps.
type Records struct {
	Block  string   `json:"block"`
	Core   string   `json:"core"`
	Format string   `json:"format"`
	Kind   string   `json:"kind"`
	Nodes  []string `json:"nodes"`
}

// Authority shows who approved the leg (ZKEV1.md 9.6).
type Authority struct {
	Accounts []AuthorityAccount `json:"accounts"`
	Core     string             `json:"core"`
	Format   string             `json:"format"`
	Header   AuthorityHeader    `json:"header"`
	Kind     string             `json:"kind"`
	Roots    []AuthorityRoot    `json:"roots"`
}

// AuthorityHeader is an Accumulate header, and its app_hash with the way to it.
type AuthorityHeader struct {
	AppHash string       `json:"appHash"`
	Aunts   []string     `json:"aunts"`
	Height  string       `json:"height"`
	Steps   []rules.Step `json:"steps"`
}

// AuthorityRoot is another state root: an entry of a chain of an account that only the system writes.
type AuthorityRoot struct {
	Account int    `json:"account"`
	Chain   string `json:"chain"`
	Hash    string `json:"hash"`
}

// AuthorityAccount is an account with all its chains, under a state root: 0 is the header's, k the k-th of the roots.
type AuthorityAccount struct {
	Chains []AuthorityChain `json:"chains"`
	E1     string           `json:"e1"`
	E3     string           `json:"e3"`
	Path   []AuthorityHop   `json:"path"`
	Root   int              `json:"root"`
	State  string           `json:"state"`
}

type AuthorityHop struct {
	Hash  string `json:"hash"`
	Right bool   `json:"right"`
}

type AuthorityChain struct {
	Name  string          `json:"name"`
	Nodes []AuthorityNode `json:"nodes"`
}

// AuthorityNode is a part of a chain: 2^Height entries as one hash, or one entry that is opened, a message (Data) or a transaction.
type AuthorityNode struct {
	Hash      string
	Height    int
	Data      string
	Body      string
	Header    string
	Signature string // the one that began an updateKey
}

type closedNode struct {
	Hash   string `json:"hash"`
	Height int    `json:"height"`
}

type messageNode struct {
	Data string `json:"data"`
}

type transactionNode struct {
	Body      string  `json:"body"`
	Header    string  `json:"header"`
	Signature *string `json:"signature"`
}

func (n AuthorityNode) MarshalJSON() ([]byte, error) {
	switch {
	case n.Hash != "":
		return json.Marshal(closedNode{n.Hash, n.Height})
	case n.Data != "":
		return json.Marshal(messageNode{n.Data})
	}
	t := transactionNode{Body: n.Body, Header: n.Header}
	if n.Signature != "" {
		t.Signature = &n.Signature
	}
	return json.Marshal(t)
}

func (n *AuthorityNode) UnmarshalJSON(raw []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return err
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	switch {
	case keys["hash"] != nil:
		var c closedNode
		if len(keys) != 2 {
			return errNode
		}
		err := strict.Decode(&c)
		*n = AuthorityNode{Hash: c.Hash, Height: c.Height}
		return err
	case keys["data"] != nil:
		var m messageNode
		err := strict.Decode(&m)
		*n = AuthorityNode{Data: m.Data}
		return err
	}
	var t transactionNode
	if len(keys) != 3 {
		return errNode
	}
	err := strict.Decode(&t)
	*n = AuthorityNode{Body: t.Body, Header: t.Header}
	if t.Signature != nil {
		n.Signature = *t.Signature
	}
	return err
}

var errNode = errors.New("a node of a chain in no known form")

// SlotAccount names storage slots of one account.
type SlotAccount struct {
	Address string   `json:"address"`
	Slots   []string `json:"slots"`
}

// Slots shows what storage slots held after the deciding block of a leg that ran. It holds no value: whoever reads it computes them from the nodes and the block in the core.
type Slots struct {
	Accounts []SlotAccount `json:"accounts"`
	Core     string        `json:"core"`
	Format   string        `json:"format"`
	Kind     string        `json:"kind"`
	Nodes    []string      `json:"nodes"`
}

// File is a core with everything beside it, in one file.
type File struct {
	Additions []json.RawMessage `json:"additions"`
	Core      json.RawMessage   `json:"core"`
	Format    string            `json:"format"`
	Segments  []string          `json:"segments"`
}

// Bytes gives the canonical bytes of a file and sets its format. canon.Parse is the judge: it takes only what it would write itself.
func Bytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case *Core:
		x.Format = coreFormat
	case *State:
		x.Format, x.Kind = additionFormat, "state"
	case *Control:
		x.Format, x.Kind = additionFormat, "control"
	case *Final:
		x.Format, x.Kind = additionFormat, "finality"
	case *Hop:
		x.Format, x.Kind = additionFormat, "hop"
	case *Records:
		x.Format, x.Kind = additionFormat, "records"
	case *Authority:
		x.Format, x.Kind = additionFormat, "authority"
	case *Slots:
		x.Format, x.Kind = additionFormat, "slots"
	case *File:
		x.Format = fileFormat
	default:
		return nil, fmt.Errorf("evidence: %s is no file", reflect.TypeOf(v))
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	raw := bytes.TrimRight(out.Bytes(), "\n")
	_, err := canon.Parse(raw)
	return raw, err
}

// Hash is the name of a file.
func Hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return Hex(sum[:])
}

// Hex is how files write bytes.
func Hex(b []byte) string { return "0x" + hex.EncodeToString(b) }

// Hexes is Hex for a list.
func Hexes(b [][]byte) []string {
	out := make([]string, len(b))
	for i := range b {
		out[i] = Hex(b[i])
	}
	return out
}

// Header is a header's RLP, which hashes to the block's hash.
func Header(h *types.Header) (string, error) {
	raw, err := rlp.EncodeToBytes(h)
	if err == nil && crypto.Keccak256Hash(raw) != h.Hash() {
		err = errors.New("a header that does not hash to itself")
	}
	return Hex(raw), err
}

// ErrNoLog: the block does not hold the log that the nodes named.
var ErrNoLog = errors.New("the block has no such log")

// Receipt is the logs of one transaction of a checked block.
type Receipt struct {
	Tx    uint32
	TxRaw []byte
	Logs  []*types.Log
	At    int // the place of the log that was looked for
}

// Find opens the receipt with log l, and requires the log in it to be the same.
func Find(b *ethproof.Block, l types.Log) (Receipt, error) {
	if int(l.TxIndex) >= len(b.Receipts) || crypto.Keccak256Hash(b.Txs[l.TxIndex]) != l.TxHash {
		return Receipt{}, ErrNoLog
	}
	before := uint(0)
	for i := range b.Receipts[:l.TxIndex+1] {
		r, err := ethproof.DecodeReceiptLeaf(b.Receipts[i])
		if err != nil {
			return Receipt{}, err
		}
		if i < int(l.TxIndex) {
			before += uint(len(r.Logs))
			continue
		}
		at := int(l.Index) - int(before)
		if at < 0 || at >= len(r.Logs) || !r.Succeeded() {
			return Receipt{}, ErrNoLog
		}
		x := r.Logs[at]
		if x.Address != l.Address || !bytes.Equal(x.Data, l.Data) || !reflect.DeepEqual(append([]common.Hash{}, x.Topics...), append([]common.Hash{}, l.Topics...)) {
			return Receipt{}, ErrNoLog
		}
		return Receipt{uint32(i), b.Txs[i], r.Logs, at}, nil
	}
	return Receipt{}, ErrNoLog
}

// Include proves the log of a receipt that Find opened.
func Include(b *ethproof.Block, r Receipt) (*Inclusion, error) {
	s, err := b.Prove(crypto.Keccak256Hash(r.TxRaw), uint64(r.Tx))
	if err != nil {
		return nil, err
	}
	header, err := Header(b.Header)
	if err != nil {
		return nil, err
	}
	nodes := chain.NodeSet(append(append([][]byte{}, s.Tx.ProofNodes...), s.Receipt.ProofNodes...))
	return &Inclusion{header, r.Tx, uint32(r.At), Hexes(nodes)}, nil
}

// WithSlots gives the file with this slots addition in place of the one that it has, if any. The core and everything else stay as they are, to the byte.
func WithSlots(file, slots []byte) ([]byte, error) {
	var f File
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	var x Slots
	if err := json.Unmarshal(slots, &x); err != nil {
		return nil, err
	}
	if x.Kind != "slots" || x.Core != Hash(f.Core) {
		return nil, errors.New("these are no slots of this core")
	}
	all, at := []json.RawMessage{}, 0
	for _, a := range f.Additions {
		var is struct{ Kind string }
		if err := json.Unmarshal(a, &is); err != nil {
			return nil, err
		}
		if is.Kind == "slots" {
			continue
		}
		if all = append(all, a); is.Kind < "slots" {
			at = len(all)
		}
	}
	f.Additions = slices.Insert(all, at, json.RawMessage(slots))
	return Bytes(&f)
}
