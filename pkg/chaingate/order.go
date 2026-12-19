package chaingate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// State is where an order is.
type State string

const (
	Queued State = "queued" // not sent; Reason says what it waits for, if anything
	Sent   State = "sent"   // given to the chain (or about to be: the record comes first); its result is not known
	Mined  State = "mined"  // in a block that may still be dropped
	Final  State = "final"  // in a finalized block; Success says whether the call ran
	Failed State = "failed" // ended and never ran; Reason says why
)

// Order is one transaction somebody asked for. ID names its purpose: asking again with the same ID never sends twice.
type Order struct {
	ID         string         `json:"id"`
	Chain      int64          `json:"chain"`
	Job        string         `json:"job"`
	To         common.Address `json:"to"`
	Data       hexutil.Bytes  `json:"data"`
	GasFloor   uint64         `json:"gasFloor"`
	GasCeiling uint64         `json:"gasCeiling"`
	NotAfter   int64          `json:"notAfter"` // unix seconds; 0 = no end

	State   State       `json:"state"`
	Reason  string      `json:"reason,omitempty"`
	Success *bool       `json:"success,omitempty"`
	Nonce   *uint64     `json:"nonce,omitempty"`
	TxHash  common.Hash `json:"txHash"`
	Block   uint64      `json:"block,omitempty"`
	BlockID common.Hash `json:"blockHash"`
	GasUsed uint64      `json:"gasUsed,omitempty"`
	Hashes  []string    `json:"hashes,omitempty"` // every hash it went out under
	Created time.Time   `json:"created"`
	Updated time.Time   `json:"updated"`
}

// samePayload reports whether two orders ask for the same transaction.
func (o *Order) samePayload(p *Order) bool {
	return o.Chain == p.Chain && o.Job == p.Job && o.To == p.To && string(o.Data) == string(p.Data)
}

func (o *Order) open() bool { return o.State == Queued || o.State == Sent || o.State == Mined }

func (o *Order) clone() *Order {
	c := *o
	c.Hashes = append([]string(nil), o.Hashes...)
	return &c
}

// orderStore keeps one file per order, written whole and synced before the change counts.
type orderStore struct {
	mu   sync.Mutex
	dir  string
	byID map[string]*Order
}

func openOrders(dir string) (*orderStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &orderStore{dir: dir, byID: map[string]*Order{}}
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		o := new(Order)
		if err := json.Unmarshal(b, o); err != nil {
			return nil, fmt.Errorf("order file %s cannot be read: %w", n, err)
		}
		if s.file(o.ID) != n {
			return nil, fmt.Errorf("order file %s holds order %q, which belongs in another file", n, o.ID)
		}
		s.byID[o.ID] = o
	}
	return s, nil
}

func (s *orderStore) file(id string) string {
	h := sha256.Sum256([]byte(id))
	return filepath.Join(s.dir, hex.EncodeToString(h[:16])+".json")
}

// write saves o. The caller holds mu.
func (s *orderStore) write(o *Order) error {
	o.Updated = time.Now().UTC()
	b, err := json.MarshalIndent(o, "", " ")
	if err != nil {
		return err
	}
	if err := writeSynced(s.file(o.ID), b); err != nil {
		return err
	}
	s.byID[o.ID] = o
	return nil
}

func writeSynced(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, derr := os.Open(filepath.Dir(path)); derr == nil { // Windows cannot sync a folder and does not need to
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *orderStore) get(id string) *Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.byID[id]; ok {
		return o.clone()
	}
	return nil
}

// change applies fn to a copy of the order and saves it; on a failed write nothing has changed.
func (s *orderStore) change(id string, fn func(*Order)) (*Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.byID[id]
	if !ok {
		return nil, fmt.Errorf("no order %q", id)
	}
	c := o.clone()
	fn(c)
	if err := s.write(c); err != nil {
		return nil, err
	}
	return c.clone(), nil
}

// list is the matching orders, oldest first.
func (s *orderStore) list(match func(*Order) bool) []*Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Order
	for _, o := range s.byID {
		if match(o) {
			out = append(out, o.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.Before(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out
}
