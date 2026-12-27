// Package chain reads one EVM chain through providers of different operators (C07 DESIGN.md 4.1, 4.2). What the operators must agree
// on is which block is final, its header and the logs. Everything else proves itself against an agreed header, so any one node may
// serve it. A node that answers nothing, or too little, only delays an answer; two that answer differently hold it.
package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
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
	"github.com/certen/proofs-service/pkg/startcheck"
)

// Adiri has no second operator: there the committee's certificate stands in for one.
const Adiri = 2017

var (
	ErrDisagree = errors.New("providers disagree")
	ErrTooFew   = errors.New("too few providers answered")
	ErrReset    = errors.New("the chain is not the pinned one")
	ErrNoTx     = errors.New("no such transaction")
	// ErrStateGone: every node of the chain said that it has not the state of that block any more. Asking again is of no use.
	ErrStateGone = errors.New("no node has the state of the block any more")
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
	url      string
	span     uint64 // how many blocks of logs it gives at once, as far as it has refused more; 0: nobody knows
	learned  time.Time
	pace     *pace
}

func (c *Chain) node(r *rpc.Client) *node { return &c.nodes[c.number(r)] }

// number is its place among the nodes. None is copied for it: another question may just learn how many blocks of logs one gives.
func (c *Chain) number(r *rpc.Client) int {
	for i := range c.nodes {
		if c.nodes[i].rpc == r {
			return i
		}
	}
	return -1
}

// ahead is how many blocks a chain makes in three hours: so far its newest block may lie before the final one. It stands here because a node that
// makes up a newest block would make this up as well. Base makes five blocks a second since it went from 2 s to 200 ms.
var ahead = map[uint64]uint64{11155111: 900, 84532: 54_000, 421614: 43_200, Adiri: 10_800}

// Chain is a chain and its providers.
type Chain struct {
	ID    uint64
	need  int
	pin   Pin
	nodes []node
	turn  atomic.Uint32 // which node is asked first
	spans sync.Mutex    // over the spans of the nodes
}

// readTimeout bounds one question to one node, retries included. patience is how long the nodes that are asked first have for themselves.
const (
	readTimeout = 45 * time.Second * slow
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
	pin, err := pinOf(id, pin)
	if err != nil {
		return nil, err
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
		c.nodes = append(c.nodes, node{operator: p.Operator, rpc: r, url: p.URL, pace: paceOf(id, u)})
	}
	if len(c.nodes) < c.need {
		return nil, fmt.Errorf("chain %d: %d operators, %d needed", id, len(c.nodes), c.need)
	}
	return c, nil
}

// pinOf is the pin of a chain: the genesis that the code pins, or else the config's.
func pinOf(id uint64, pin *Pin) (*Pin, error) {
	if genesis, pinned, err := ethrpc.PinnedGenesis(int64(id)); err != nil {
		return nil, err
	} else if pinned {
		pin = &Pin{Hash: genesis}
	}
	if pin == nil || pin.Hash == (common.Hash{}) {
		return nil, fmt.Errorf("chain %d: the config pins no block", id)
	}
	return pin, nil
}

// Identify asks one provider which chain it serves, and is startcheck.Wrong when that is another one: another id, or another pinned block. CheckPin asks as many as must
// agree, so one wrong provider among three is not seen by it. A provider that does not give the pinned block has said enough with the id: the rounds ask for the block again.
func Identify(ctx context.Context, id uint64, pin *Pin, p Provider) error {
	pin, err := pinOf(id, pin)
	if err != nil {
		return err
	}
	r, err := ethrpc.DialRPCRetrying(ctx, p.URL)
	if err != nil {
		return fmt.Errorf("%s: %w", p.Operator, ethrpc.RedactError(err))
	}
	defer r.Close()
	var is hexutil.Uint64
	if err := r.CallContext(ctx, &is, "eth_chainId"); err != nil {
		return fmt.Errorf("%s: %w", p.Operator, ethrpc.RedactError(err))
	}
	if uint64(is) != id {
		return startcheck.Wrong("the provider of %s serves chain %d, not %d", p.Operator, is, id)
	}
	if h, err := header(ctx, r, "eth_getBlockByNumber", hexutil.Uint64(pin.Number)); err == nil && h.Number.Uint64() == pin.Number && h.Hash() != pin.Hash {
		return startcheck.Wrong("the provider of %s serves another chain with the id %d: its block %d is %s, pinned is %s", p.Operator, id, pin.Number, h.Hash(), pin.Hash)
	}
	return nil
}

// Close ends the connections.
func (c *Chain) Close() {
	for _, n := range c.nodes {
		n.rpc.Close()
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
	return askFrom(ctx, c, int(c.turn.Load()), need, read, fits)
}

// askFrom is ask, beginning with the node `first`.
func askFrom[T any](ctx context.Context, c *Chain, first, need int, read func(context.Context, *rpc.Client) (T, error), fits func(T) error) ([]T, error) {
	type answer struct {
		i   int
		v   T
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch, begun := make(chan answer, len(c.nodes)), make(chan struct{}, len(c.nodes))
	asked := 0
	more := func(n int) {
		for ; n > 0 && asked < len(c.nodes); n-- {
			i := (first + asked) % len(c.nodes)
			asked++
			go func(ctx context.Context) {
				a := answer{i: i}
				defer func() {
					if x := recover(); x != nil { // in a goroutine of its own it would end the program
						a.err = fmt.Errorf("the answer cannot be read: %v", x)
					}
					ch <- a
				}()
				if ctx, a.err = c.nodes[i].pace.begin(ctx); a.err != nil {
					return
				}
				begun <- struct{}{}
				ctx, stop := context.WithTimeout(ctx, readTimeout) // it has its turn, and from now on its time counts
				defer stop()
				a.v, a.err = read(ctx, c.nodes[i].rpc)
			}(ctx)
		}
	}
	more(need)
	slow := time.NewTimer(patience)
	slow.Stop() // it runs from the last question that was sent, for one that waits for its turn is not slow
	defer slow.Stop()
	all := false
	var got []T
	errs, told := []error{}, map[int]bool{}
	for len(got) < need && len(got)+len(errs) < asked && len(c.nodes)-len(errs) >= need { // else the nodes that are left are too few
		select {
		case <-begun:
			if !all {
				slow.Reset(patience)
			}
		case <-slow.C:
			all = true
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
		list := make([]rpc.BatchElem, len(raw))
		for i := range list {
			list[i] = rpc.BatchElem{Method: "eth_getBlockByNumber", Args: []any{hexutil.Uint64(from + uint64(i)), false}, Result: &raw[i]}
		}
		batch(ctx, len(list))
		if err := r.BatchCallContext(ctx, list); err != nil {
			return nil, err
		}
		out := make([]*types.Header, len(raw))
		for i := range list {
			h, err := decodeHeader(raw[i])
			if err = errors.Join(list[i].Error, err); err != nil {
				return nil, fmt.Errorf("block %d: %w", from+uint64(i), err)
			}
			out[i] = h
		}
		return out, nil
	})
}

// stale is how old the final block may be before every node is asked: each chain here makes blocks final within an hour.
const stale = 2 * time.Hour

// Final is the newest block that enough operators call final: the lowest of their answers, so a node that runs ahead moves nothing. One that lies far
// behind would move it back, and seen from there a kernel of today does not exist. So when the block is old, all are asked, and it is the newest one
// that enough of them call final.
func (c *Chain) Final(ctx context.Context) (*types.Header, error) {
	low, err := c.lowest(ctx, "finalized", nil)
	if err != nil || time.Since(time.Unix(int64(low.Time), 0)) <= stale {
		return low, err
	}
	all, done := make([]uint64, len(c.nodes)), sync.WaitGroup{}
	for i := range c.nodes {
		done.Go(func() {
			defer func() { _ = recover() }() // an answer that cannot be read is none; here it would end the program
			ctx, err := c.nodes[i].pace.begin(ctx)
			if err != nil {
				return
			}
			short, cancel := context.WithTimeout(ctx, patience)
			defer cancel()
			if h, err := header(short, c.nodes[i].rpc, "eth_getBlockByNumber", "finalized"); err == nil {
				all[i] = h.Number.Uint64()
			}
		})
	}
	done.Wait()
	slices.Sort(all) // a node without an answer counts as 0
	if n := all[len(all)-c.need]; n > low.Number.Uint64() {
		return c.Header(ctx, n)
	}
	return low, nil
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

// tooMany finds the refusal of a range in what a node says: "ranges over 100 blocks", "query returned more than 10000 results".
// A node that is behind speaks of a range "beyond current head block".
var tooMany, behind = regexp.MustCompile(`(?i)\brange|\bblocks\b|\bresults\b`), regexp.MustCompile(`(?i)beyond`)

// remember is how long a node's span counts, as its owner may change it. No span is shorter than fewest: free nodes give 50 blocks and more, and who
// refuses so few means something else.
const (
	remember = time.Hour
	fewest   = 25
)

func (n *node) most() uint64 {
	if n.span == 0 || time.Since(n.learned) > remember {
		return math.MaxUint64
	}
	return n.span
}

// Span is for how many blocks enough operators still give their logs at once. Free nodes give few; one that has refused a range is asked for half of it.
func (c *Chain) Span() uint64 {
	c.spans.Lock()
	defer c.spans.Unlock()
	var all []uint64
	for i := range c.nodes {
		all = append(all, c.nodes[i].most())
	}
	slices.Sort(all)
	return all[len(all)-c.need]
}

// narrow remembers that a node has refused so many blocks.
func (c *Chain) narrow(n *node, blocks uint64, err error) {
	c.spans.Lock()
	defer c.spans.Unlock()
	if blocks >= 2*fewest && blocks <= n.most() && tooMany.MatchString(err.Error()) && !behind.MatchString(err.Error()) {
		n.span, n.learned = blocks/2, time.Now()
	}
}

// Logs are all logs of the addresses in the blocks from and to, in the order of the chain; with kinds only those with such a first topic.
func (c *Chain) Logs(ctx context.Context, from, to uint64, addresses []common.Address, kinds ...common.Hash) ([]types.Log, error) {
	return agree(ctx, c, fmt.Sprintf("logs of blocks %d to %d", from, to), func(ctx context.Context, r *rpc.Client) ([]types.Log, error) {
		n, blocks := c.node(r), to-from+1
		c.spans.Lock()
		most := n.most()
		c.spans.Unlock()
		if blocks > most { // it is not asked, so as not to be refused again
			return nil, fmt.Errorf("it has refused to give the logs of so many blocks, and %d are asked for", blocks)
		}
		logs := []types.Log{}
		q := map[string]any{"fromBlock": hexutil.Uint64(from), "toBlock": hexutil.Uint64(to), "address": addresses}
		if len(kinds) > 0 {
			q["topics"] = [][]common.Hash{kinds}
		}
		if err := r.CallContext(ctx, &logs, "eth_getLogs", q); err != nil {
			c.narrow(n, blocks, err)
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

// Code says whether an address has code after a block. A node without the state of that block gives no answer.
func (c *Chain) Code(ctx context.Context, a common.Address, block uint64) (bool, error) {
	return agree(ctx, c, fmt.Sprintf("the code of %s at block %d", a, block), func(ctx context.Context, r *rpc.Client) (bool, error) {
		var code *hexutil.Bytes
		if err := r.CallContext(ctx, &code, "eth_getCode", a, hexutil.Uint64(block)); err != nil {
			return false, err
		}
		if code == nil {
			return false, errors.New("no answer about the code")
		}
		return len(*code) > 0, nil
	})
}

// Accepts says whether a call to a contract succeeds in the state of the newest final block.
func (c *Chain) Accepts(ctx context.Context, to common.Address, input []byte) (bool, error) {
	return agree(ctx, c, "a call to "+to.Hex(), func(ctx context.Context, r *rpc.Client) (bool, error) {
		var out hexutil.Bytes
		err := r.CallContext(ctx, &out, "eth_call", map[string]any{"to": to, "data": hexutil.Bytes(input)}, "finalized")
		if reverted(err) {
			return false, nil
		}
		return err == nil, err
	})
}

// Word is what a contract answers to a question without arguments, as one word, in the state of the newest final block. ok is false when it answers something else:
// it has no such function, or there is no contract.
func (c *Chain) Word(ctx context.Context, to common.Address, question string) (word common.Hash, ok bool, err error) {
	raw, err := agree(ctx, c, question+" of "+to.Hex(), func(ctx context.Context, r *rpc.Client) (hexutil.Bytes, error) {
		var out *hexutil.Bytes
		err := r.CallContext(ctx, &out, "eth_call", map[string]any{"to": to, "data": hexutil.Bytes(crypto.Keccak256([]byte(question))[:4])}, "finalized")
		if reverted(err) {
			return hexutil.Bytes{}, nil
		}
		if err == nil && out == nil {
			err = errors.New("no answer to a call")
		}
		if err != nil {
			return nil, err
		}
		return *out, nil
	})
	if err != nil || len(raw) != 32 {
		return common.Hash{}, false, err
	}
	return common.BytesToHash(raw), true, nil
}

// reverted: the call ran, and the contract refused it.
func reverted(err error) bool {
	var refused rpc.Error
	return errors.As(err, &refused) && (refused.ErrorCode() == 3 || strings.Contains(strings.ToLower(refused.Error()), "revert"))
}

// State is a header with nodes of its state trie and of storage tries below it.
type State struct {
	Header *types.Header
	Nodes  [][]byte
}

// StateAt asks for the proof of every slot in want at the block h.
func (c *Chain) StateAt(ctx context.Context, h *types.Header, want map[common.Address][]common.Hash) (State, error) {
	return anyOf(ctx, c, "state proofs", func(ctx context.Context, r *rpc.Client) (State, error) {
		s, err := stateOf(ctx, r, h, want)
		if err == nil {
			_, _, err = s.Read(want) // another node may do better
		}
		return s, err
	}, nil)
}

// SlotsAt gives the value of every slot in want after the block h, each proven from its state root. Zero: the proof shows that the slot, or the whole account, is not in the
// state. A node that has forgotten the state, or whose proof does not hold, answers nothing, and the next one is asked; when none is left that is an error,
// and ErrStateGone only when each of them said that the state is gone. The nodes are those that prove the values, and no other.
func (c *Chain) SlotsAt(ctx context.Context, h *types.Header, want map[common.Address][]common.Hash) (Slots, error) {
	var gone atomic.Int64 // each node is asked once
	got, err := anyOf(ctx, c, "storage proofs", func(ctx context.Context, r *rpc.Client) (Slots, error) {
		s, err := stateOf(ctx, r, h, want)
		if err != nil {
			if forgotten(err) {
				gone.Add(1)
			}
			return Slots{}, err
		}
		return s.Slots(want)
	}, nil)
	if err != nil && int(gone.Load()) == len(c.nodes) {
		err = fmt.Errorf("%w: %w", ErrStateGone, err)
	}
	return got, err
}

// Alone says that this chain is read through one node, so that what "every node" says is the word of one.
func (c *Chain) Alone() bool { return len(c.nodes) == 1 }

// lost are the words with which the programs of the nodes say that they have dropped the state of a block: geth and its kin, reth, Erigon. waits are those of one that
// may have it later. Every other answer is a fault of the moment, for after ErrStateGone nobody asks again.
var (
	lost  = regexp.MustCompile(`(?i)\bmissing trie node [0-9a-f]{64}\b|\bstate (0x[0-9a-f]{64} )?(is )?not available\b|\bdistance to target block exceeds\b|\brequested block is too old\b`)
	waits = regexp.MustCompile(`(?i)\byet\b|sync|index|future|again|retry|later|tempor|limit`)
)

// forgotten says whether a node itself said so, in an answer of JSON-RPC. A page of a proxy before it says nothing about the state.
func forgotten(err error) bool {
	var said rpc.Error
	return errors.As(err, &said) && lost.MatchString(said.Error()) && !waits.MatchString(said.Error())
}

// ProbeState proves one storage slot as Slots of a payment are proven, at a block that is as old as theirs can be when they are asked for: `behind` before the final one.
// The operators have to agree on the block. It takes about seven requests, and no more than one more for each node that fails.
func (c *Chain) ProbeState(ctx context.Context, behind time.Duration, a common.Address, slot common.Hash) error {
	final, err := c.Final(ctx)
	if err != nil {
		return err
	}
	n := final.Number.Uint64()
	h, err := c.Header(ctx, n-min(n, uint64(float64(ahead[c.ID])*behind.Hours()/3)))
	if err != nil {
		return err
	}
	if _, err = c.SlotsAt(ctx, h, map[common.Address][]common.Hash{a: {slot}}); err != nil {
		return fmt.Errorf("block %s: %w", h.Number, err)
	}
	return nil
}

// stateOf is what one node gives as the proofs of these slots at the block h. Nothing of it is checked here.
func stateOf(ctx context.Context, r *rpc.Client, h *types.Header, want map[common.Address][]common.Hash) (State, error) {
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
	return s, nil
}
