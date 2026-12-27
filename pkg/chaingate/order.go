package chaingate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	Failed State = "failed" // ended, never ran, and nothing signed for it can run any more; Reason says why
)

// Try is one transaction signed for an order.
type Try struct {
	Nonce uint64      `json:"nonce"`
	Hash  common.Hash `json:"hash"`
}

// Order is one transaction somebody asked for. ID names its purpose: asking again with the same ID never sends twice, and
// answers with the order as it was first placed, its gas limits and end time included.
type Order struct {
	ID         string         `json:"id"`
	Chain      int64          `json:"chain"`
	Job        string         `json:"job"`
	To         common.Address `json:"to"`
	Data       hexutil.Bytes  `json:"data"`
	GasFloor   uint64         `json:"gasFloor"`
	GasCeiling uint64         `json:"gasCeiling"`
	NotAfter   int64          `json:"notAfter"` // unix seconds: nothing is sent for the first time after it, and what is in flight gets no higher
	// fee; an order with a signature that can still run stays open, saying so, until its nonce is used up

	State   State       `json:"state"`
	Reason  string      `json:"reason,omitempty"`
	Success *bool       `json:"success,omitempty"`
	Nonce   *uint64     `json:"nonce,omitempty"`
	TxHash  common.Hash `json:"txHash"`
	Block   uint64      `json:"block,omitempty"`
	BlockID common.Hash `json:"blockHash"`
	GasUsed uint64      `json:"gasUsed,omitempty"`
	Cost
	From    common.Address `json:"from"`            // the key it is sent with
	Tries   []Try          `json:"tries,omitempty"` // everything ever signed for it, saved before it can leave this process
	Frees   *uint64        `json:"frees,omitempty"` // the gate's own empty transfer: the nonce it uses up
	For     string         `json:"for,omitempty"`   // and the order it does that for: the key of that order
	Ended   bool           `json:"ended,omitempty"` // it was seen past its end time, and stays ended whatever the clock says later
	Created time.Time      `json:"created"`
	Updated time.Time      `json:"updated"`
}

// Cost is what an order's transaction cost, by the chain's own receipt; set with GasUsed. Either the three amounts are there, as
// decimal text, or Unknown says why not: then whoever checks a spending limit stops.
type Cost struct {
	FeeWei      string `json:"feeWei,omitempty"`      // all of it: gas used x price, and the fee for L1 data
	GasPriceWei string `json:"gasPriceWei,omitempty"` // the receipt's effective gas price
	L1FeeWei    string `json:"l1FeeWei,omitempty"`    // a rollup's fee for L1 data beside the gas; "0" on a chain that takes none
	Unknown     string `json:"feeUnknown,omitempty"`
}

// samePayload reports whether two orders ask for the same transaction.
func (o *Order) samePayload(p *Order) bool {
	return o.Chain == p.Chain && o.Job == p.Job && o.To == p.To && string(o.Data) == string(p.Data)
}

// key is the order's name within the gate: each job has its own names.
func (o *Order) key() string { return o.Job + "/" + o.ID }

func (o *Order) open() bool { return o.State == Queued || o.State == Sent || o.State == Mined }

func (o *Order) clone() *Order {
	c := *o
	c.Tries = append([]Try(nil), o.Tries...)
	return &c
}

// orderView is an order as its caller sees it, with the empty transfers the gate made for it. What those cost belongs to it, and
// is not part of its own cost.
type orderView struct {
	*Order
	FreedBy []*Order `json:"freedBy,omitempty"`
}

func (s *orderStore) view(o *Order) orderView {
	return orderView{o, s.list(func(x *Order) bool { return x.For == o.key() })}
}

// orderStore keeps one file per order, written whole and synced before the change counts.
type orderStore struct {
	mu    sync.Mutex
	dir   string
	byKey map[string]*Order
}

func openOrders(dir string) (*orderStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &orderStore{dir: dir, byKey: map[string]*Order{}}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		n := filepath.Join(dir, f.Name())
		if strings.HasSuffix(n, ".tmp") { // a write that never counted
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		o := new(Order)
		if err := json.Unmarshal(b, o); err != nil {
			return nil, fmt.Errorf("order file %s cannot be read: %w", n, err)
		}
		if s.file(o.key()) != n {
			return nil, fmt.Errorf("order file %s holds order %q, which belongs in another file", n, o.ID)
		}
		s.byKey[o.key()] = o
	}
	return s, nil
}

func (s *orderStore) file(key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(h[:16])+".json")
}

// write saves o. The caller holds mu.
func (s *orderStore) write(o *Order) error {
	o.Updated = time.Now().UTC()
	return s.save(o)
}

// save is write for what is no change of where the order stands: whoever waits since its last change does not wait anew.
func (s *orderStore) save(o *Order) error {
	b, err := json.MarshalIndent(o, "", " ")
	if err != nil {
		return err
	}
	if err := writeFile(s.file(o.key()), b); err != nil {
		return err
	}
	s.byKey[o.key()] = o
	return nil
}

// writeFile is how orders and the sender's records reach the disk. The tests stop the gate at every one of these writes.
var writeFile = writeSynced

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

func (s *orderStore) get(key string) *Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.byKey[key]; ok {
		return o.clone()
	}
	return nil
}

// change applies fn to a copy of the order and saves it; on a failed write nothing has changed.
func (s *orderStore) change(key string, fn func(*Order)) (*Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.byKey[key]
	if !ok {
		return nil, fmt.Errorf("no order %q", key)
	}
	c := o.clone()
	fn(c)
	if err := s.write(c); err != nil {
		return nil, err
	}
	return c.clone(), nil
}

// end marks an order as past its end time, for good. An order in flight is given the usual time from since on (useUp).
func (s *orderStore) end(key string, since time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.byKey[key]
	if !ok {
		return fmt.Errorf("no order %q", key)
	}
	c := o.clone()
	c.Ended, c.Updated = true, since.UTC()
	return s.save(c)
}

// list is the matching orders, oldest first.
func (s *orderStore) list(match func(*Order) bool) []*Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Order
	for _, o := range s.byKey {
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
