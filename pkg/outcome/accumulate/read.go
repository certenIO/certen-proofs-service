package accumulate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
)

var (
	// ErrNotOnMainChain: the transaction is pending, failed, or a scratch write. It has no block, so no time, so no leg.
	ErrNotOnMainChain = errors.New("not on the account's main chain")
	// ErrPending: the node has the transaction, and it waits for signatures.
	ErrPending  = errors.New("the transaction is known and not executed yet")
	ErrDisagree = errors.New("Accumulate nodes disagree")
)

// Node is one operator's Accumulate node: the v3 API, and the CometBFT RPC of its partitions in any order.
type Node struct {
	Operator string   `json:"operator"`
	API      string   `json:"api"`
	Comet    []string `json:"comet"`
}

// Check refuses two nodes that share a host: they would count as two operators, and be one.
func Check(nodes []Node) error {
	of := map[string]int{}
	for i, n := range nodes {
		for _, at := range append([]string{n.API}, n.Comet...) {
			u, err := url.Parse(at)
			if err != nil || u.Hostname() == "" || n.Operator == "" {
				return fmt.Errorf("the Accumulate node %d has no operator, or an address without a host", i+1)
			}
			host := strings.ToLower(u.Hostname())
			if j, ok := of[host]; ok && j != i {
				return fmt.Errorf("the Accumulate nodes of %s and %s are on one host", nodes[j].Operator, n.Operator)
			}
			of[host] = i
		}
	}
	return nil
}

// Entry is one step of a receipt.
type Entry struct {
	Hash  string `json:"hash"`
	Right bool   `json:"right"`
}

// Receipt leads from the transaction's hash to a root of Accumulate.
type Receipt struct {
	Anchor  string  `json:"anchor"`
	Entries []Entry `json:"entries"`
}

// Record is a transaction that Accumulate has executed. Time is T of the rules: the time of header N+1, N being the block that executed it.
type Record struct {
	Transaction []byte  `json:"transaction"`
	Block       uint64  `json:"block"`
	Time        uint64  `json:"time"`
	Receipt     Receipt `json:"receipt"`
}

// Read gets the record from every node. All that answer must give the same, and operators says how many did: the rules want two.
func Read(ctx context.Context, nodes []Node, txHash [32]byte) (r Record, operators int, err error) {
	var first []byte
	var errs []error
	seen := map[string]bool{}
	for _, n := range nodes {
		x, err := n.read(ctx, txHash)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			continue
		}
		raw, err := json.Marshal(x)
		if err != nil {
			return Record{}, 0, err
		}
		if first != nil && !bytes.Equal(first, raw) {
			return Record{}, 0, fmt.Errorf("%w about transaction %x", ErrDisagree, txHash)
		}
		first, r, seen[n.Operator] = raw, x, true
	}
	if len(seen) == 0 {
		return Record{}, 0, errors.Join(append(errs, errors.New("no Accumulate node answered"))...)
	}
	return r, len(seen), nil
}

// Transaction gives the bytes of a transaction, whatever they say. Its hash proves them, so the first node that has it is enough.
func Transaction(ctx context.Context, nodes []Node, txHash [32]byte) ([]byte, error) {
	errs := []error{errors.New("no Accumulate node gave the transaction")}
	for _, n := range nodes {
		raw, _, err := n.transaction(ctx, txHash)
		if err == nil {
			return raw, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
	}
	return nil, errors.Join(errs...)
}

// NoIntent asks every node whether a hash is that of an intent, executed or not. operators is how many say that it is none: they have no such
// transaction, or one of another kind. An error: one of them has the intent. A node that does not answer says nothing.
func NoIntent(ctx context.Context, nodes []Node, txHash [32]byte) (operators int, err error) {
	seen := map[string]bool{}
	for _, n := range nodes {
		raw, _, err := n.transaction(ctx, txHash)
		if err == nil {
			_, err = Open(raw)
		}
		switch {
		case err == nil:
			return 0, fmt.Errorf("%s has the intent %x", n.Operator, txHash)
		case errors.Is(err, ErrNotOnMainChain) || errors.Is(err, errForm) || errors.Is(err, derivation.ErrIndex):
			seen[n.Operator] = true
		}
	}
	return len(seen), nil
}

// errOther: the hash of what a node gives is not the one that was asked for.
var errOther = errors.New("the transaction that the node gives has another hash")

// Said is whether an error of Read is what a node says of the transaction: it has none with this hash, it has not executed it, or it gives another one. Every other error
// is no answer.
func Said(err error) bool {
	return errors.Is(err, ErrNotOnMainChain) || errors.Is(err, errForm) || errors.Is(err, derivation.ErrIndex) || errors.Is(err, errOther)
}

// transaction gives the bytes as well, and whether the node says that it waits for signatures.
func (n Node) transaction(ctx context.Context, txHash [32]byte) (raw []byte, pending bool, err error) {
	var m struct {
		Message struct{ Transaction json.RawMessage }
		Status  string
	}
	if err := n.query(ctx, "acc://"+hex.EncodeToString(txHash[:])+"@unknown", map[string]any{"queryType": "default"}, &m); err != nil {
		return nil, false, err
	}
	if raw, err = encode(m.Message.Transaction); err != nil {
		return nil, false, err
	}
	in, _, err := intent(raw)
	if err == nil && in.TxHash != txHash {
		err = errOther
	}
	return raw, m.Status == "pending", err
}

func (n Node) read(ctx context.Context, txHash [32]byte) (Record, error) {
	raw, pending, err := n.transaction(ctx, txHash)
	if err != nil {
		return Record{}, err
	}
	in, err := Open(raw)
	if err != nil {
		return Record{}, err
	}
	r, block, at, err := n.receipt(ctx, in.Principal, txHash)
	if pending && errors.Is(err, ErrNotOnMainChain) {
		return Record{}, fmt.Errorf("%w: %w", ErrPending, err)
	} else if err != nil {
		return Record{}, err
	}
	out := Record{Transaction: raw, Block: block, Receipt: r}
	out.Time, err = n.headerTime(ctx, out.Block, at)
	return out, err
}

// receipt leads from a transaction on the main chain of an account to a root of its partition, and is checked. block and at are of the block that
// executed it.
func (n Node) receipt(ctx context.Context, account string, txHash [32]byte) (r Receipt, block uint64, at time.Time, err error) {
	none := func(err error) (Receipt, uint64, time.Time, error) { return Receipt{}, 0, time.Time{}, err }
	name := hex.EncodeToString(txHash[:])
	var c struct {
		Entry   string
		Receipt *struct {
			Start, Anchor  string
			Entries        []Entry
			LocalBlock     uint64
			LocalBlockTime time.Time
		}
	}
	if err := n.query(ctx, account, map[string]any{"queryType": "chain", "name": "main", "entry": name, "includeReceipt": true}, &c); err != nil {
		return none(err)
	}
	if !strings.EqualFold(c.Entry, name) || c.Receipt == nil || c.Receipt.LocalBlock == 0 || !strings.EqualFold(c.Receipt.Start, name) {
		return none(errors.New("the node gives no receipt of the main chain for the transaction"))
	}
	r.Entries = []Entry{}
	hash := txHash[:]
	for _, e := range c.Receipt.Entries {
		h, err := hex.DecodeString(e.Hash)
		if err != nil || len(h) != 32 {
			return none(errors.New("a receipt with a step that is no hash"))
		}
		pair := append(append([]byte{}, h...), hash...)
		if e.Right {
			pair = append(append([]byte{}, hash...), h...)
		}
		sum := sha256.Sum256(pair)
		hash = sum[:]
		r.Entries = append(r.Entries, Entry{"0x" + hex.EncodeToString(h), e.Right})
	}
	if r.Anchor = "0x" + hex.EncodeToString(hash); !strings.EqualFold(r.Anchor, "0x"+c.Receipt.Anchor) {
		return none(errors.New("a receipt that does not lead to its anchor"))
	}
	return r, c.Receipt.LocalBlock, c.Receipt.LocalBlockTime, nil
}

// headerTime is the time of header block+1 on the partition that executed the transaction. The receipt names no partition. It gives the time
// of its block, and only one partition has a header with that height and time.
func (n Node) headerTime(ctx context.Context, block uint64, at time.Time) (uint64, error) {
	var found uint64
	var errs []error
	for _, url := range n.Comet {
		t, err := n.commit(ctx, url, block)
		if err == nil && t.Unix() != at.Unix() {
			continue
		}
		var next time.Time
		if err == nil {
			next, err = n.commit(ctx, url, block+1)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if found != 0 && found != uint64(next.Unix()) {
			return 0, errors.New("two partitions fit the receipt's block")
		}
		found = uint64(next.Unix())
	}
	if found == 0 {
		return 0, errors.Join(append(errs, fmt.Errorf("no partition shows block %d with the receipt's time", block))...)
	}
	return found, nil
}

func (n Node) commit(ctx context.Context, url string, height uint64) (time.Time, error) {
	var out struct {
		SignedHeader struct {
			Header struct {
				Height string
				Time   time.Time
			}
		} `json:"signed_header"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/commit?height=%d", strings.TrimRight(url, "/"), height), nil)
	if err != nil {
		return time.Time{}, ethrpc.RedactError(err)
	}
	if err := call(req, &out); err != nil {
		return time.Time{}, err
	}
	if h := out.SignedHeader.Header; h.Height != fmt.Sprint(height) || h.Time.IsZero() {
		return time.Time{}, errors.New("another header than asked for")
	} else {
		return h.Time, nil
	}
}

// Info is what a node says of itself: the name of its network, and which node it is.
type Info struct {
	Peer    string `json:"peerID"`
	Network string `json:"network"`
}

// Info asks for it.
func (n Node) Info(ctx context.Context) (i Info, err error) {
	return i, n.ask(ctx, "node-info", map[string]any{}, &i)
}

func (n Node) query(ctx context.Context, scope string, query map[string]any, out any) error {
	return n.ask(ctx, "query", map[string]any{"scope": scope, "query": query}, out)
}

func (n Node) ask(ctx context.Context, method string, params map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.API, bytes.NewReader(body))
	if err != nil {
		return ethrpc.RedactError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return call(req, out)
}

// notFound is the API's code for a record that does not exist.
const notFound = -33404

func call(req *http.Request, out any) error {
	client := http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return ethrpc.RedactError(err)
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, res.Body, 4096) // what ends the answer: a connection is used again only when it was read to the end
		_ = res.Body.Close()
	}()
	var answer struct {
		Result json.RawMessage
		Error  *struct {
			Code    int
			Message string
		}
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&answer); err != nil {
		return fmt.Errorf("HTTP %d and no JSON answer", res.StatusCode)
	}
	if answer.Error != nil {
		if answer.Error.Code == notFound {
			return ErrNotOnMainChain
		}
		return fmt.Errorf("error %d: %s", answer.Error.Code, ethrpc.RedactText(answer.Error.Message))
	}
	return json.Unmarshal(answer.Result, out)
}
