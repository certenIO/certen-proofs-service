package accumulate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
)

// Written is a transaction on the main chain of an account. The chain holds others than entries as well, such as a change of the authorities.
type Written struct {
	Hash      [32]byte // made again from the transaction that the node gives
	Principal string
	Data      [][]byte // the items of a WriteData; nil for another transaction
	// Signatures are the ed25519 signatures that hold for this transaction. Shown says that one of them began it: its hash is in the header, and so
	// in Hash. Without that the node may have left out who signed.
	Signatures []Signature
	Shown      bool
	// Unread is why the transaction could not be opened: it is of a kind that is not known here. Its hash is then only what the node says. Entry says that it is a WriteData all the same. Only Shown
	// gives such a one.
	Unread string
	Entry  bool
	narrow bool
}

// errKind: a transaction that is not known here in its kind. Without an answer to what it is, a scan has a hole.
var errKind = errors.New("a transaction of a kind that is not known here")

// Signature is an ed25519 signature that holds.
type Signature struct {
	Signer  string // the key page
	KeyHash [32]byte
}

// Main reads the main chain of an account from an entry to its end. Every entry must open as a transaction with that hash. at is a time of the
// account's partition from before the reading: whatever a block up to then has executed is in the list, or was read before.
//
// A header of 64 bytes could be two hashes of the chain's own tree, so that a node might show fewer entries than there are. Such a transaction is
// refused, but for those in pinned, at which a person has looked.
func (n Node) Main(ctx context.Context, account string, from uint64, pinned map[[32]byte]bool) (list []Written, at time.Time, err error) {
	return n.main(ctx, account, from, false, func(hash [32]byte) bool { return pinned[hash] })
}

// Shown is Main without the refusal of a header of 64 bytes and of a kind that is not known: for a reader who believes only what several operators show in the same place.
func (n Node) Shown(ctx context.Context, account string, from uint64) ([]Written, error) {
	list, _, err := n.main(ctx, account, from, true, func([32]byte) bool { return true })
	return list, err
}

// Executed is the time of the block that executed a transaction on the main chain of an account.
func (n Node) Executed(ctx context.Context, account string, txHash [32]byte) (time.Time, error) {
	_, _, at, err := n.receipt(ctx, account, txHash)
	if err == nil && at.IsZero() {
		err = errors.New("the receipt does not say the time of its block")
	}
	return at, err
}

func (n Node) main(ctx context.Context, account string, from uint64, unknown bool, pinned func([32]byte) bool) (list []Written, at time.Time, err error) {
	page := func(count int, expand bool) (records []json.RawMessage, total uint64, at time.Time, err error) {
		var a struct {
			Records       []json.RawMessage
			Start, Total  uint64
			LastBlockTime time.Time
		}
		err = n.query(ctx, account, map[string]any{"queryType": "chain", "name": "main", "range": map[string]any{"start": from + uint64(len(list)), "count": count, "expand": expand}}, &a)
		return a.Records, a.Total, a.LastBlockTime, err
	}
	if _, _, at, err = page(1, false); err != nil {
		return nil, at, err
	}
	if at.IsZero() {
		return nil, at, errors.New("the node does not say how far its partition is")
	}
	for {
		records, total, now, err := page(50, true)
		if err != nil {
			return nil, at, err
		}
		if now.Before(at) {
			return nil, at, errors.New("a part of the answer comes from a node that is behind")
		}
		for _, raw := range records {
			x, err := written(raw, from+uint64(len(list)))
			if unknown && x.Unread != "" && errors.Is(err, errKind) {
				err = nil
			}
			if err == nil && x.narrow && !pinned(x.Hash) {
				err = fmt.Errorf("the header of transaction %x has 64 bytes, so it could be a pair of hashes, and nobody has pinned it", x.Hash)
			}
			if err != nil {
				return nil, at, fmt.Errorf("entry %d of %s: %w", from+uint64(len(list)), account, err)
			}
			list = append(list, x)
		}
		switch end := from + uint64(len(list)); {
		case end == total:
			return list, at, nil
		case end > total || len(records) == 0:
			return nil, at, fmt.Errorf("the node shows a main chain of %d entries, and %d were read", total, end)
		}
	}
}

// written opens a record of the main chain and trusts nothing of it but what the hashes and the signatures show.
func written(raw json.RawMessage, index uint64) (Written, error) {
	var r struct {
		Index *uint64
		Entry string
		Value struct {
			Message    struct{ Transaction json.RawMessage }
			Signatures struct {
				Records []struct {
					Signatures struct {
						Records []struct {
							Message struct{ Signature json.RawMessage }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Written{}, err
	}
	if r.Index == nil && index != 0 || r.Index != nil && *r.Index != index {
		return Written{}, errors.New("it has another place in the answer")
	}
	x, initiator, err := identify(r.Value.Message.Transaction)
	if errors.Is(err, errKind) {
		if h, bad := hex.DecodeString(r.Entry); bad == nil && len(h) == 32 {
			return Written{Hash: [32]byte(h), Principal: x.Principal, Entry: x.Entry, Unread: err.Error()}, err
		}
	}
	if err != nil {
		return Written{}, err
	}
	if r.Entry != hex.EncodeToString(x.Hash[:]) {
		return Written{}, errors.New("the transaction that the node gives has another hash")
	}
	for _, set := range r.Value.Signatures.Records {
		for _, m := range set.Signatures.Records {
			var s signature
			if json.Unmarshal(m.Message.Signature, &s) != nil || s.Type != "ed25519" {
				continue
			}
			key, _ := hex.DecodeString(s.PublicKey)
			sig, _ := hex.DecodeString(s.Signature)
			if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, s.digest(key, x.Hash), sig) {
				continue
			}
			x.Signatures = append(x.Signatures, Signature{s.Signer, sha256.Sum256(key)})
			x.Shown = x.Shown || initiator == s.initiator(key) || initiator == s.meta(key)
		}
	}
	return x, nil
}

// identify makes the hash of a transaction that stands on the main chain of a data account: an entry, the account's creation, or a change of its
// authorities. Another kind is not known here, and that is an error: a scan with a hole proves nothing.
func identify(raw json.RawMessage) (x Written, initiator [32]byte, err error) {
	var t struct {
		Header header `json:"header"`
		Body   struct {
			Type  string `json:"type"`
			Entry struct {
				Type string   `json:"type"`
				Data []string `json:"data"`
			} `json:"entry"`
			URL         string   `json:"url"`
			Authorities []string `json:"authorities"`
			Operations  []struct {
				Type      string `json:"type"`
				Authority string `json:"authority"`
			} `json:"operations"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return x, initiator, errors.New("the node gives no transaction for it")
	}
	i, err := hex.DecodeString(t.Header.Initiator)
	if err != nil {
		return x, initiator, err
	}
	copy(initiator[:], i)
	x.Principal = t.Header.Principal
	if t.Body.Type == "writeData" {
		x.Entry = true
		if e := t.Body.Entry; e.Type != "doubleHash" || len(e.Data) == 0 {
			return x, initiator, fmt.Errorf("%w: a write of %d items of the type %.40q", errKind, len(e.Data), e.Type)
		}
		all, err := encode(raw)
		if err != nil {
			return x, initiator, err
		}
		in, items, narrow, err := open(all)
		x.Hash, x.Data, x.narrow = in.TxHash, items, narrow
		return x, initiator, err
	}
	head, err := t.Header.bytes()
	if err != nil || t.Header.HashLock != nil {
		return x, initiator, errors.New("a transaction whose header is in no known form")
	}
	x.narrow = len(head) == 64
	var body []byte
	switch t.Body.Type {
	case "createDataAccount":
		body = field([]byte{1, 4}, 2, []byte(t.Body.URL))
		for _, a := range t.Body.Authorities {
			body = field(body, 3, []byte(a))
		}
	case "updateAccountAuth":
		body = []byte{1, 21}
		for _, o := range t.Body.Operations {
			kind := map[string]byte{"enable": 1, "disable": 2, "addAuthority": 3, "removeAuthority": 4}[o.Type]
			if kind == 0 {
				return x, initiator, fmt.Errorf("%w: a change of authorities %.40q", errKind, o.Type)
			}
			body = field(body, 2, field([]byte{1, kind}, 2, []byte(o.Authority)))
		}
	default:
		return x, initiator, fmt.Errorf("%w: %.40q", errKind, t.Body.Type)
	}
	h, b := sha256.Sum256(head), sha256.Sum256(body)
	x.Hash = sha256.Sum256(append(h[:], b[:]...))
	return x, initiator, nil
}

// signature is an ed25519 signature as the API shows and takes it.
type signature struct {
	Type            string `json:"type"`
	PublicKey       string `json:"publicKey"`
	Signature       string `json:"signature"`
	Signer          string `json:"signer"`
	SignerVersion   uint64 `json:"signerVersion"`
	Timestamp       uint64 `json:"timestamp"`
	Vote            string `json:"vote,omitempty"`
	Memo            string `json:"memo,omitempty"`
	Data            string `json:"data,omitempty"`
	TransactionHash string `json:"transactionHash"`
}

// meta is the hash of the signature without its bytes. A vote, a memo or data make another hash than this one, so such a signature does not count.
func (s signature) meta(key []byte) [32]byte {
	b := field(field([]byte{1, 2}, 2, key), 4, []byte(s.Signer))
	b = binary.AppendUvarint(append(b, 5), s.SignerVersion)
	b = binary.AppendUvarint(append(b, 6), s.Timestamp)
	return sha256.Sum256(b)
}

// digest is what the key signs.
func (s signature) digest(key []byte, tx [32]byte) []byte {
	meta := s.meta(key)
	sum := sha256.Sum256(append(meta[:], tx[:]...))
	return sum[:]
}

// initiator is what a signature that begins a transaction puts into its header. Accumulate takes meta as well.
func (s signature) initiator(key []byte) [32]byte {
	return derivation.MerkleHash([][32]byte{sha256.Sum256(key), sha256.Sum256([]byte(s.Signer)),
		sha256.Sum256(binary.AppendUvarint(nil, s.SignerVersion)), sha256.Sum256(binary.AppendUvarint(nil, s.Timestamp))})
}

// Write is a WriteData of one item, to be signed.
type Write struct {
	Account, Page string
	Version       uint64 // of the key page
	Timestamp     uint64 // greater than the last one that the page has seen of the key
	Expire        uint64 // in seconds; a later block does not execute it
	Data          []byte
}

// Sign gives the envelope, whose bytes are what is sent, and the hash of its transaction.
func Sign(w Write, key ed25519.PrivateKey) (envelope []byte, hash [32]byte, err error) {
	if len(key) != ed25519.PrivateKeySize || w.Version == 0 || w.Timestamp == 0 || w.Expire == 0 || len(w.Data) == 0 {
		return nil, hash, errors.New("a write without a key, a version, a timestamp, an end or data")
	}
	public := key.Public().(ed25519.PublicKey)
	s := signature{Type: "ed25519", PublicKey: hex.EncodeToString(public), Signer: w.Page, SignerVersion: w.Version, Timestamp: w.Timestamp}
	first := s.initiator(public)
	raw, err := json.Marshal(map[string]any{
		"header": map[string]any{"principal": w.Account, "initiator": hex.EncodeToString(first[:]),
			"expire": map[string]any{"atTime": time.Unix(int64(w.Expire), 0).UTC().Format(time.RFC3339)}},
		"body": map[string]any{"type": "writeData", "entry": map[string]any{"type": "doubleHash", "data": []string{hex.EncodeToString(w.Data)}}}})
	if err != nil {
		return nil, hash, err
	}
	x, _, err := identify(raw)
	if err == nil && x.narrow {
		err = errForm // whoever scans the account would stop at it
	}
	if err != nil {
		return nil, hash, err
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(key, s.digest(public, x.Hash)))
	s.TransactionHash = hex.EncodeToString(x.Hash[:])
	envelope, err = json.Marshal(map[string]any{"signatures": []signature{s}, "transaction": []json.RawMessage{raw}})
	return envelope, x.Hash, err
}

// Submit sends an envelope. An error says that the node did not take it, or that its answer is lost: neither shows that it will not be executed.
func (n Node) Submit(ctx context.Context, envelope []byte) error {
	var out []struct {
		Success bool
		Message string
		Status  struct{ Error *struct{ Message string } }
	}
	if err := n.ask(ctx, "submit", map[string]any{"envelope": json.RawMessage(envelope)}, &out); err != nil {
		return err
	}
	if len(out) == 0 {
		return errors.New("the node says nothing about the envelope")
	}
	for _, s := range out {
		if s.Status.Error != nil {
			return fmt.Errorf("refused: %.300s", s.Status.Error.Message)
		}
		if !s.Success {
			return fmt.Errorf("refused: %.300s", s.Message)
		}
	}
	return nil
}

// Receipt leads from a transaction on the main chain of an account to a root of its partition. block is the one that executed it.
func (n Node) Receipt(ctx context.Context, account string, txHash [32]byte) (Receipt, uint64, error) {
	r, block, _, err := n.receipt(ctx, account, txHash)
	return r, block, err
}

// Account is what the API says of an account, as far as a writer must know it.
type Account struct {
	Type        string `json:"type"`
	URL         string `json:"url"`
	Authorities []struct {
		URL      string `json:"url"`
		Disabled bool   `json:"disabled"`
	} `json:"authorities"`
	PageCount            uint64          `json:"pageCount"`
	KeyBook              string          `json:"keyBook"`
	CreditBalance        uint64          `json:"creditBalance"` // in hundredths
	AcceptThreshold      uint64          `json:"acceptThreshold"`
	ResponseThreshold    uint64          `json:"responseThreshold"`
	BlockThreshold       uint64          `json:"blockThreshold"`
	Version              uint64          `json:"version"`
	TransactionBlacklist json.RawMessage `json:"transactionBlacklist"`
	Keys                 []struct {
		PublicKeyHash string `json:"publicKeyHash"`
		Delegate      string `json:"delegate"`
		LastUsedOn    uint64 `json:"lastUsedOn"`
	} `json:"keys"`
}

// Account reads one.
func (n Node) Account(ctx context.Context, name string) (Account, error) {
	var a struct{ Account Account }
	if err := n.query(ctx, name, map[string]any{"queryType": "default"}, &a); err != nil {
		return Account{}, err
	}
	if !strings.EqualFold(a.Account.URL, name) {
		return Account{}, errors.New("another account than asked for")
	}
	return a.Account, nil
}
