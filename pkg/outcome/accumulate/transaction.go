// Package accumulate reads a kernel intent from Accumulate: its transaction, the time the rules count from, and the local receipt. It only
// reads, and it does not use the Accumulate client, which brings CometBFT.
package accumulate

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
)

// Intent is what a transaction's bytes say. Payloads is how many items stand behind the index: where that is not one for each leg, no evidence of
// the transaction can be verified (ZKEV1 7.1).
type Intent struct {
	TxHash    [32]byte
	Principal string
	Legs      []derivation.Leg
	Payloads  int
}

var errForm = errors.New("not a WriteData of a double hash entry in its own encoding")

// errLock: Accumulate executes such a data write like any other (only a transfer of tokens reads the lock), so it is no answer to whether there is a payment.
var errLock = errors.New("a data write whose header has a hash lock, and no proof is made of such a one")

// Open reads the bytes of an intent.
func Open(raw []byte) (Intent, error) {
	in, items, err := intent(raw)
	if err != nil {
		return Intent{}, err
	}
	in.Legs, err = derivation.ParseIndex(items[0])
	if err != nil {
		return Intent{}, err
	}
	in.Payloads = len(items) - 1
	return in, nil
}

// Payload is the item of a leg: what its signers signed the hash of, if the transaction is what it should be.
func Payload(raw []byte, leg int) ([]byte, error) {
	in, items, err := intent(raw)
	if err != nil {
		return nil, err
	}
	if leg < 0 || leg+1 >= len(items) {
		return nil, fmt.Errorf("transaction %x has no payload of leg %d", in.TxHash, leg)
	}
	return items[leg+1], nil
}

// intent is open, but refuses a header of 64 bytes: it could be a pair of hashes, and the light client takes none.
func intent(raw []byte) (Intent, [][]byte, error) {
	in, items, narrow, err := open(raw)
	if err == nil && narrow {
		err = errForm
	}
	if err != nil {
		return Intent{}, nil, err
	}
	return in, items, nil
}

// open reads the bytes of a transaction: 01 header, 02 body, each with its length. It gives the items of the entry. narrow says that the header has 64 bytes.
func open(raw []byte) (in Intent, items [][]byte, narrow bool, err error) {
	r := reader{b: raw}
	head := r.field(1).bytes()
	body := reader{b: r.field(2).bytes()}
	if r.bad || len(r.b) > 0 {
		return Intent{}, nil, false, errForm
	}
	h := reader{b: head}
	principal := string(h.field(1).bytes()) // what follows is hashed and not read
	// body: type 5 (WriteData), the entry, and WriteToState when it is set
	plain := []byte{1, 5}
	kind := body.field(1).uvarint()
	entry := reader{b: body.field(2).bytes()}
	if len(body.b) > 0 {
		if body.field(4).uvarint() != 1 {
			return Intent{}, nil, false, errForm
		}
		plain = append(plain, 4, 1)
	}
	double := entry.field(1).uvarint()
	for len(entry.b) > 0 && !entry.bad {
		items = append(items, entry.field(2).bytes())
	}
	if h.bad || body.bad || entry.bad || len(body.b) > 0 || kind != 5 || double != 3 || len(items) == 0 {
		return Intent{}, nil, false, errForm
	}
	return Intent{TxHash: derivation.TxHash(head, plain, derivation.EntryHash(items)), Principal: principal}, items, len(head) == 64, nil
}

// reader takes fields off the front. Once something does not fit, bad stays set.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) field(n byte) *reader {
	if r.bad || len(r.b) == 0 || r.b[0] != n {
		r.bad = true
		return r
	}
	r.b = r.b[1:]
	return r
}

func (r *reader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if r.bad || n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) bytes() []byte {
	n := r.uvarint()
	if r.bad || n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

// header is the header of a transaction as an API shows it.
type header struct {
	Principal   string                       `json:"principal"`
	Initiator   string                       `json:"initiator"`
	Memo        string                       `json:"memo"`
	Metadata    string                       `json:"metadata"`
	Expire      *struct{ AtTime *time.Time } `json:"expire"`
	HoldUntil   *struct{ MinorBlock uint64 } `json:"holdUntil"`
	Authorities []string                     `json:"authorities"`
	HashLock    *hashLock                    `json:"hashLock"`
}

// hashLock holds back a transfer of tokens until somebody shows what makes the hash. Accumulate does not read it in any other transaction, but it is in the hash.
type hashLock struct {
	HashAlgorithm string     `json:"hashAlgorithm"`
	Hash          string     `json:"hash"`
	Expiration    *time.Time `json:"expiration"`
}

// field adds bytes with their number and length.
func field(to []byte, n byte, b []byte) []byte {
	return append(binary.AppendUvarint(append(to, n), uint64(len(b))), b...)
}

// nested adds an object. One that wrote no field of its own is a single marker (writer.go of Accumulate: EmptyObject).
func nested(to []byte, n byte, b []byte) []byte {
	if len(b) == 0 {
		b = []byte{0x80}
	}
	return field(to, n, b)
}

func (h header) bytes() ([]byte, error) {
	var bad error
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		bad = errors.Join(bad, err)
		return b
	}
	head := field(nil, 1, []byte(h.Principal))
	if i := unhex(h.Initiator); len(i) == 32 {
		head = append(append(head, 2), i...)
	}
	if h.Memo != "" {
		head = field(head, 3, []byte(h.Memo))
	}
	if h.Metadata != "" {
		head = field(head, 4, unhex(h.Metadata))
	}
	if x := h.Expire; x != nil {
		var b []byte
		if x.AtTime != nil {
			b = binary.AppendVarint([]byte{1}, x.AtTime.Unix())
		}
		head = nested(head, 5, b)
	}
	if x := h.HoldUntil; x != nil {
		var b []byte
		if x.MinorBlock != 0 {
			b = binary.AppendUvarint([]byte{1}, x.MinorBlock)
		}
		head = nested(head, 6, b)
	}
	for _, a := range h.Authorities {
		head = field(head, 7, []byte(a))
	}
	if x := h.HashLock; x != nil {
		var b []byte
		kind, known := map[string]byte{"": 0, "unknown": 0, "sha256": 1, "sha256d": 2, "hash160": 3}[strings.ToLower(x.HashAlgorithm)]
		if !known {
			bad = errors.Join(bad, fmt.Errorf("a hash lock of the kind %.40q", x.HashAlgorithm))
		}
		if kind != 0 {
			b = append(b, 1, kind)
		}
		if x.Hash != "" {
			b = field(b, 2, unhex(x.Hash))
		}
		if x.Expiration != nil {
			b = binary.AppendVarint(append(b, 3), x.Expiration.Unix())
		}
		head = nested(head, 8, b)
	}
	return head, bad
}

// encode gives the bytes of a transaction that an API shows as JSON. A node cannot be believed about them: the caller opens the result and
// compares its hash with the one he asked for. A field that this does not know makes another hash, never another transaction.
func encode(raw json.RawMessage) ([]byte, error) {
	all, locked, err := encodeAny(raw)
	if err == nil && locked {
		return nil, errLock
	}
	return all, err
}

// encodeAny is encode without the refusal of a hash lock, for a reader of an account's chain, who wants to know no more than which transactions there are.
func encodeAny(raw json.RawMessage) (all []byte, locked bool, err error) {
	var t struct {
		Header header `json:"header"`
		Body   struct {
			Type  string `json:"type"`
			Entry struct {
				Type string   `json:"type"`
				Data []string `json:"data"`
			} `json:"entry"`
			WriteToState bool `json:"writeToState"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, false, err
	}
	if t.Body.Type != "writeData" || t.Body.Entry.Type != "doubleHash" {
		return nil, false, errForm
	}
	locked = t.Header.HashLock != nil
	head, bad := t.Header.bytes()
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		bad = errors.Join(bad, err)
		return b
	}
	entry := []byte{1, 3}
	for _, x := range t.Body.Entry.Data {
		entry = field(entry, 2, unhex(x))
	}
	body := field([]byte{1, 5}, 2, entry)
	if t.Body.WriteToState {
		body = append(body, 4, 1)
	}
	if bad != nil {
		return nil, locked, fmt.Errorf("the node's transaction: %w", bad)
	}
	return field(field(nil, 1, head), 2, body), locked, nil
}
