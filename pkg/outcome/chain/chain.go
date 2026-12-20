// Package chain reads one EVM chain through providers of different operators (C07 DESIGN.md 4.1, 4.2). What the operators must agree
// on is which block is final, its header and the logs. Everything else proves itself against an agreed header, so any one node may
// serve it. A node that answers nothing, or too little, only delays an answer; two that answer differently hold it.
package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/lift/pkg/supportedchains"
)

// Adiri has no second operator: there the committee's certificate stands in for one.
const Adiri = 2017

var (
	ErrDisagree = errors.New("providers disagree")
	ErrTooFew   = errors.New("too few providers answered")
	ErrReset    = errors.New("the chain is not the pinned one")
	ErrNoTx     = errors.New("no such transaction")
)

// Provider is one node and who runs it.
type Provider struct {
	Operator string `json:"operator"`
	URL      string `json:"url"`
}

// Pin is a block that the chain must show: it tells a chain from its successor after a reset, which has the same id.
type Pin struct {
	Number uint64      `json:"number"`
	Hash   common.Hash `json:"hash"`
}

type node struct {
	operator string
	rpc      *rpc.Client
	traces   *rpc.Client // the same node, for answers that a stranger can make as long as he likes
}

// mostTrace is the longest trace that is read, in bytes of the answer. One that makes a kernel has some hundred thousand. Anybody can make a call
// whose trace is longer than the memory here, for a cent.
const mostTrace = 16 << 20

// errLong is for an answer that is not read to its end.
var errLong = fmt.Errorf("the trace is longer than %d bytes", mostTrace)

// short is a transport that breaks off an answer that is too long.
type short struct{}

func (short) RoundTrip(r *http.Request) (*http.Response, error) {
	a, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		a.Body = &cut{a.Body, mostTrace}
	}
	return a, err
}

type cut struct {
	io.ReadCloser
	left int
}

func (c *cut) Read(b []byte) (int, error) {
	if c.left == 0 {
		return 0, errLong
	}
	n, err := c.ReadCloser.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

// ahead is how many blocks a chain makes in three hours: so far its newest block may lie before the final one. It stands here because a node that
// makes up a newest block would make this up as well.
var ahead = map[uint64]uint64{11155111: 900, 84532: 5_400, 421614: 43_200, Adiri: 10_800}

// Chain is a chain and its providers.
type Chain struct {
	ID    uint64
	need  int
	pin   Pin
	nodes []node
	turn  atomic.Uint32 // which node is asked first
}

// readTimeout bounds one question to one node, retries included. patience is how long the nodes that are asked first have for themselves.
const (
	readTimeout = 45 * time.Second
	patience    = 3 * time.Second
)

// Dial opens the providers. They must be of two operators, one on Adiri; two names for one host are one operator.
func Dial(ctx context.Context, id uint64, pin *Pin, providers []Provider) (*Chain, error) {
	c := &Chain{ID: id, need: 2}
	if id == Adiri {
		c.need = 1
	}
	if _, ok := supportedchains.Lookup(int64(id)); !ok || ahead[id] == 0 {
		return nil, fmt.Errorf("chain %d is not served", id)
	}
	if genesis, pinned, err := ethrpc.PinnedGenesis(int64(id)); err != nil {
		return nil, err
	} else if pinned {
		pin = &Pin{Hash: genesis}
	}
	if pin == nil || pin.Hash == (common.Hash{}) {
		return nil, fmt.Errorf("chain %d: the config pins no block", id)
	}
	c.pin = *pin
	seen := map[string]bool{}
	for _, p := range providers {
		u, err := url.Parse(p.URL)
		if err != nil || u.Hostname() == "" || p.Operator == "" {
			return nil, fmt.Errorf("chain %d: a provider without operator or host", id)
		}
		if host := strings.ToLower(u.Hostname()); seen["operator "+p.Operator] || seen["host "+host] {
			return nil, fmt.Errorf("chain %d: two providers of %s", id, p.Operator)
		} else {
			seen["operator "+p.Operator], seen["host "+host] = true, true
		}
		r, err := ethrpc.DialRPCRetrying(ctx, p.URL)
		if err != nil {
			return nil, err
		}
		t, err := rpc.DialOptions(ctx, p.URL, rpc.WithHTTPClient(&http.Client{Transport: short{}}))
		if err != nil {
			r.Close()
			return nil, ethrpc.RedactError(err)
		}
		c.nodes = append(c.nodes, node{p.Operator, r, t})
	}
	if len(c.nodes) < c.need {
		return nil, fmt.Errorf("chain %d: %d operators, %d needed", id, len(c.nodes), c.need)
	}
	return c, nil
}

// Close ends the connections.
func (c *Chain) Close() {
	for _, n := range c.nodes {
		n.rpc.Close()
		n.traces.Close()
	}
}

// Turn puts another node first from the next question on. It is for an answer that all who were asked agreed on, and that cannot be right.
func (c *Chain) Turn() { c.turn.Add(1) }

// Agreed says that the chain is read from nodes of two operators.
func (c *Chain) Agreed() bool { return c.need > 1 }

// CheckPin refuses a chain with another id or another pinned block.
func (c *Chain) CheckPin(ctx context.Context) error {
	id, err := agree(ctx, c, "chain id", func(ctx context.Context, r *rpc.Client) (hexutil.Uint64, error) {
		var id hexutil.Uint64
		return id, r.CallContext(ctx, &id, "eth_chainId")
	})
	if err == nil && uint64(id) != c.ID {
		return fmt.Errorf("%w: it says it is chain %d, not %d", ErrReset, id, c.ID)
	}
	if err != nil {
		return err
	}
	h, err := c.Header(ctx, c.pin.Number)
	if err == nil && h.Hash() != c.pin.Hash {
		return fmt.Errorf("%w: block %d is %s, pinned is %s", ErrReset, c.pin.Number, h.Hash(), c.pin.Hash)
	}
	return err
}

// ask puts one question to as many nodes as are needed, and to another one for each that fails, or whose answer `fits` refuses. Those that take long
// do not hold it up: after a while all are asked, and the first answers are enough; the next questions begin behind the node that took long. err tells
// of the nodes that gave none.
func ask[T any](ctx context.Context, c *Chain, need int, read func(context.Context, *rpc.Client) (T, error), fits func(T) error) ([]T, error) {
	type answer struct {
		i   int
		v   T
		err error
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	ch := make(chan answer, len(c.nodes))
	asked, first := 0, int(c.turn.Load())
	more := func(n int) {
		for ; n > 0 && asked < len(c.nodes); n-- {
			i := (first + asked) % len(c.nodes)
			asked++
			go func() {
				a := answer{i: i}
				defer func() {
					if x := recover(); x != nil { // in a goroutine of its own it would end the program
						a.err = fmt.Errorf("the answer cannot be read: %v", x)
					}
					ch <- a
				}()
				a.v, a.err = read(ctx, c.nodes[i].rpc)
			}()
		}
	}
	more(need)
	slow := time.NewTimer(patience)
	defer slow.Stop()
	var got []T
	errs, told := []error{}, map[int]bool{}
	for len(got) < need && len(got)+len(errs) < asked && len(c.nodes)-len(errs) >= need { // else the nodes that are left are too few
		select {
		case <-slow.C:
			for n := range asked {
				if i := (first + n) % len(c.nodes); !told[i] {
					c.turn.Store(uint32(i + 1))
				}
			}
			more(len(c.nodes))
		case a := <-ch:
			told[a.i] = true
			if a.err == nil && fits != nil {
				a.err = fits(a.v)
			}
			if a.err == nil {
				got = append(got, a.v)
				continue
			}
			errs = append(errs, fmt.Errorf("%s: %w", c.nodes[a.i].operator, ethrpc.RedactError(a.err)))
			more(1)
		}
	}
	return got, errors.Join(errs...)
}

// agree is ask, where enough operators must answer and say the same. When they do not, others are asked the next time.
func agree[T any](ctx context.Context, c *Chain, what string, read func(context.Context, *rpc.Client) (T, error)) (T, error) {
	var zero, first T
	got, err := ask(ctx, c, c.need, read, nil)
	said := ""
	for _, v := range got {
		raw, err := json.Marshal(v)
		if err != nil {
			return zero, err
		}
		if said != "" && said != string(raw) {
			c.Turn()
			return zero, fmt.Errorf("%w: chain %d, %s", ErrDisagree, c.ID, what)
		}
		said, first = string(raw), v
	}
	if len(got) < c.need {
		return zero, fmt.Errorf("%w: chain %d, %s: %w", ErrTooFew, c.ID, what, errors.Join(err))
	}
	return first, nil
}

// anyOf gives the first answer that fits. It is for what one node may say alone: what proves itself in `read`, and what `fits` proves with other
// questions to the chain. No two calls of `fits` run at the same time.
func anyOf[T any](ctx context.Context, c *Chain, what string, read func(context.Context, *rpc.Client) (T, error), fits func(T) error) (T, error) {
	var zero T
	got, err := ask(ctx, c, 1, read, fits)
	if len(got) == 0 {
		return zero, fmt.Errorf("%w: chain %d, %s: %w", ErrTooFew, c.ID, what, errors.Join(err))
	}
	return got[0], nil
}

// header reads a header and requires that it hashes to the hash beside it: a field that is not known here must not be lost silently.
func header(ctx context.Context, r *rpc.Client, method string, arg any) (*types.Header, error) {
	var raw json.RawMessage
	if err := r.CallContext(ctx, &raw, method, arg, false); err != nil {
		return nil, err
	}
	return decodeHeader(raw)
}

func decodeHeader(raw json.RawMessage) (*types.Header, error) {
	var b struct {
		Hash common.Hash `json:"hash"`
	}
	h := new(types.Header)
	if string(raw) == "null" || len(raw) == 0 {
		return nil, errors.New("no such block")
	}
	if err := errors.Join(json.Unmarshal(raw, &b), json.Unmarshal(raw, h)); err != nil {
		return nil, err
	}
	if h.Hash() != b.Hash {
		return nil, fmt.Errorf("the header given for %s hashes to %s", b.Hash, h.Hash())
	}
	return h, nil
}

// Header is the header at a number. Ask only for numbers that are final.
func (c *Chain) Header(ctx context.Context, number uint64) (*types.Header, error) {
	h, err := agree(ctx, c, fmt.Sprintf("block %d", number), func(ctx context.Context, r *rpc.Client) (*types.Header, error) {
		h, err := header(ctx, r, "eth_getBlockByNumber", hexutil.Uint64(number))
		if err == nil && h.Number.Uint64() != number {
			err = errors.New("another block than asked for")
		}
		return h, err
	})
	return h, err
}

// Headers are the headers from and to, in one request a node.
func (c *Chain) Headers(ctx context.Context, from, to uint64) ([]*types.Header, error) {
	return agree(ctx, c, fmt.Sprintf("blocks %d to %d", from, to), func(ctx context.Context, r *rpc.Client) ([]*types.Header, error) {
		raw := make([]json.RawMessage, to-from+1)
		batch := make([]rpc.BatchElem, len(raw))
		for i := range batch {
			batch[i] = rpc.BatchElem{Method: "eth_getBlockByNumber", Args: []any{hexutil.Uint64(from + uint64(i)), false}, Result: &raw[i]}
		}
		if err := r.BatchCallContext(ctx, batch); err != nil {
			return nil, err
		}
		out := make([]*types.Header, len(raw))
		for i := range batch {
			h, err := decodeHeader(raw[i])
			if err = errors.Join(batch[i].Error, err); err != nil {
				return nil, fmt.Errorf("block %d: %w", from+uint64(i), err)
			}
			out[i] = h
		}
		return out, nil
	})
}

// Final is the newest block that enough operators call final: the lowest of their answers, so a node that runs ahead moves nothing.
func (c *Chain) Final(ctx context.Context) (*types.Header, error) {
	return c.lowest(ctx, "finalized", nil)
}

// Newest is the newest block that enough operators have, with the header they agree on. It may still be replaced. A number that cannot be, seen from
// the final block, is no answer.
func (c *Chain) Newest(ctx context.Context, final *types.Header) (*types.Header, error) {
	from := final.Number.Uint64()
	return c.lowest(ctx, "latest", func(n uint64) error {
		if n < from || n-from > ahead[c.ID] {
			return fmt.Errorf("its newest block is said to be %d, and block %d is final", n, from)
		}
		return nil
	})
}

func (c *Chain) lowest(ctx context.Context, tag string, fits func(uint64) error) (*types.Header, error) {
	got, err := ask(ctx, c, c.need, func(ctx context.Context, r *rpc.Client) (uint64, error) {
		h, err := header(ctx, r, "eth_getBlockByNumber", tag)
		if err != nil {
			return 0, err
		}
		return h.Number.Uint64(), nil
	}, fits)
	if len(got) < c.need {
		return nil, fmt.Errorf("%w: chain %d, the %s block: %w", ErrTooFew, c.ID, tag, errors.Join(err))
	}
	low := ^uint64(0)
	for _, n := range got {
		low = min(low, n)
	}
	return c.Header(ctx, low)
}

// Logs are all logs of the addresses in the blocks from and to, in the order of the chain.
func (c *Chain) Logs(ctx context.Context, from, to uint64, addresses []common.Address) ([]types.Log, error) {
	return agree(ctx, c, fmt.Sprintf("logs of blocks %d to %d", from, to), func(ctx context.Context, r *rpc.Client) ([]types.Log, error) {
		logs := []types.Log{}
		q := map[string]any{"fromBlock": hexutil.Uint64(from), "toBlock": hexutil.Uint64(to), "address": addresses}
		if err := r.CallContext(ctx, &logs, "eth_getLogs", q); err != nil {
			return nil, err
		}
		for i := range logs {
			logs[i].BlockTimestamp, logs[i].Removed = 0, false // not every node gives the time
			if logs[i].BlockNumber < from || logs[i].BlockNumber > to {
				return nil, errors.New("a log of another block than asked for")
			}
		}
		sort.Slice(logs, func(i, j int) bool {
			a, b := logs[i], logs[j]
			return a.BlockNumber < b.BlockNumber || a.BlockNumber == b.BlockNumber && a.Index < b.Index
		})
		for i := 1; i < len(logs); i++ {
			if logs[i].BlockNumber == logs[i-1].BlockNumber && logs[i].Index == logs[i-1].Index {
				return nil, errors.New("the same log twice")
			}
		}
		return logs, nil
	})
}

// oneNode is one node's bodies under an agreed header.
type oneNode struct {
	h *types.Header
	r *rpc.Client
}

func (o oneNode) HeaderByHash(context.Context, common.Hash) (*types.Header, error) { return o.h, nil }
func (o oneNode) AgreedLists(ctx context.Context, _ string, read func(context.Context, *rpc.Client) ([][]byte, error)) ([][]byte, error) {
	return read(ctx, o.r)
}

// Block is the block of an agreed header with its transactions and receipts. They are checked against the header's roots, which the
// operators agree on, so the first node that gives such lists will do.
func (c *Chain) Block(ctx context.Context, h *types.Header) (*ethproof.Block, error) {
	return anyOf(ctx, c, "bodies of block "+h.Number.String(), func(ctx context.Context, r *rpc.Client) (*ethproof.Block, error) {
		return ethproof.ReadBlock(ctx, oneNode{h, r}, h.Hash())
	}, nil)
}

// Transaction is the consensus encoding of a transaction, checked against its hash.
func (c *Chain) Transaction(ctx context.Context, hash common.Hash) ([]byte, error) {
	return anyOf(ctx, c, "transaction "+hash.Hex(), func(ctx context.Context, r *rpc.Client) ([]byte, error) {
		var raw json.RawMessage
		if err := r.CallContext(ctx, &raw, "eth_getTransactionByHash", hash); err != nil {
			return nil, err
		}
		if len(raw) == 0 || string(raw) == "null" {
			return nil, ErrNoTx
		}
		enc, _, err := ethproof.EncodeTxJSON(raw)
		if err == nil && crypto.Keccak256Hash(enc) != hash {
			err = errors.New("another transaction than asked for")
		}
		return enc, err
	}, nil)
}

// Frame is a call of a trace.
type Frame struct {
	To    common.Address `json:"to"`
	Input hexutil.Bytes  `json:"input"`
	Calls []Frame        `json:"calls"`
}

// Trace looks into the tree of calls of a transaction. Nothing proves it, so `use` must prove what it finds there; while it gives an error, the next
// node's trace is taken.
func (c *Chain) Trace(ctx context.Context, hash common.Hash, use func(Frame) error) error {
	_, err := anyOf(ctx, c, "trace of "+hash.Hex(), func(ctx context.Context, r *rpc.Client) (Frame, error) {
		i := slices.IndexFunc(c.nodes, func(n node) bool { return n.rpc == r })
		for wait := time.Second; ; wait *= 2 {
			var f Frame
			err := c.nodes[i].traces.CallContext(ctx, &f, "debug_traceTransaction", hash, map[string]any{"tracer": "callTracer"})
			if err == nil || !ethrpc.IsTransient(err) {
				return f, err
			}
			select { // a free node that has had enough of us for a moment
			case <-ctx.Done():
				return f, err
			case <-time.After(wait):
			}
		}
	}, use)
	return err
}

// Accepts says whether a call to a contract succeeds in the state of the newest final block.
func (c *Chain) Accepts(ctx context.Context, to common.Address, input []byte) (bool, error) {
	return agree(ctx, c, "a call to "+to.Hex(), func(ctx context.Context, r *rpc.Client) (bool, error) {
		var out hexutil.Bytes
		err := r.CallContext(ctx, &out, "eth_call", map[string]any{"to": to, "data": hexutil.Bytes(input)}, "finalized")
		var refused rpc.Error
		if errors.As(err, &refused) && (refused.ErrorCode() == 3 || strings.Contains(strings.ToLower(refused.Error()), "revert")) {
			return false, nil
		}
		return err == nil, err
	})
}

// State is a header with nodes of its state trie and of storage tries below it.
type State struct {
	Header *types.Header
	Nodes  [][]byte
}

// StateAt asks for the proof of every slot in want at the block h.
func (c *Chain) StateAt(ctx context.Context, h *types.Header, want map[common.Address][]common.Hash) (State, error) {
	return anyOf(ctx, c, "state proofs", func(ctx context.Context, r *rpc.Client) (State, error) {
		s := State{Header: h}
		for a, slots := range want {
			var p struct {
				AccountProof []hexutil.Bytes `json:"accountProof"`
				StorageProof []struct {
					Proof []hexutil.Bytes `json:"proof"`
				} `json:"storageProof"`
			}
			if err := r.CallContext(ctx, &p, "eth_getProof", a, slots, (*hexutil.Big)(new(big.Int).Set(h.Number))); err != nil {
				return s, err
			}
			for _, n := range p.AccountProof {
				s.Nodes = append(s.Nodes, n)
			}
			for _, x := range p.StorageProof {
				for _, n := range x.Proof {
					s.Nodes = append(s.Nodes, n)
				}
			}
		}
		if _, _, err := s.Read(want); err != nil {
			return s, err // another node may do better
		}
		return s, nil
	}, nil)
}
