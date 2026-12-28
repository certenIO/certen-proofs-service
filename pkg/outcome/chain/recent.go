package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

// Recent is what one node says of its newest blocks. Nobody else was asked, so it is a hint where to look, and never an answer.
type Recent struct {
	Node     int
	Operator string
	Tip      *types.Header
	From     uint64 // the logs are those of the blocks from here to Tip
	Logs     []types.Log
	Same     bool // the node has given this tip before, so it was not asked for logs
}

// mostAddresses is how many addresses one question names: publicnode answers more with 403 (28 December 2026).
const mostAddresses = 10

// LookTakes is how many requests one look of Recent at so many accounts takes: its newest block, and a question for each ten.
func LookTakes(addresses int) int { return 1 + max(1, (addresses+mostAddresses-1)/mostAddresses) }

// logsOf asks one node for the logs of these addresses, ten in a question. None are the logs of all.
func logsOf(ctx context.Context, r *rpc.Client, q map[string]any, addresses []common.Address) ([]types.Log, error) {
	all := []types.Log{}
	for i := 0; i == 0 || i < len(addresses); i += mostAddresses {
		var logs []types.Log
		q["address"] = addresses[i:min(i+mostAddresses, len(addresses))]
		if err := r.CallContext(ctx, &logs, "eth_getLogs", q); err != nil {
			return nil, err
		}
		all = append(all, logs...)
	}
	return all, nil
}

// back is how many blocks Recent looks through: those of five minutes, and no fewer than the 128 of which the nodes of Ethereum keep the state. What is older was looked at before,
// and no free node proves its state any more.
func back(id uint64) uint64 { return max(128, ahead[id]/36) }

// Recent asks one node for its newest block and the logs of these addresses, with this first topic, in the blocks before it: LookTakes requests. The nodes take turns by the number
// `turn`, and another one is asked where one fails. seen are the tips of which the logs are known, by node.
func (c *Chain) Recent(ctx context.Context, turn int, seen map[int]common.Hash, addresses []common.Address, kind common.Hash) (Recent, error) {
	got, err := askFrom(ctx, c, turn%len(c.nodes), 1, func(ctx context.Context, r *rpc.Client) (Recent, error) {
		n := c.node(r)
		out := Recent{Node: c.number(r)}
		h, err := header(ctx, r, "eth_getBlockByNumber", "latest")
		if err != nil {
			return out, err
		}
		out.Tip, out.Operator = h, n.operator
		if out.Same = seen[out.Node] == h.Hash(); out.Same {
			return out, nil
		}
		top := h.Number.Uint64()
		for blocks := min(back(c.ID), top+1); ; {
			c.spans.Lock()
			blocks = min(blocks, n.most())
			c.spans.Unlock()
			out.From = top + 1 - blocks
			var err error
			if out.Logs, err = logsOf(ctx, r, map[string]any{"fromBlock": hexutil.Uint64(out.From), "toBlock": hexutil.Uint64(top), "topics": [][]common.Hash{{kind}}}, addresses); err == nil {
				break
			}
			if c.narrow(n, blocks, err); n.shorter(c, blocks) {
				continue // it has just refused so many
			}
			return out, err
		}
		for _, l := range out.Logs {
			if l.BlockNumber < out.From || l.BlockNumber > top || l.Removed || len(l.Topics) == 0 || l.Topics[0] != kind || !slices.Contains(addresses, l.Address) {
				return out, errors.New("another log than asked for")
			}
		}
		return out, nil
	}, nil)
	if len(got) == 0 {
		return Recent{}, fmt.Errorf("%w: chain %d, its newest blocks: %w", ErrTooFew, c.ID, errors.Join(err))
	}
	return got[0], nil
}

func (n *node) shorter(c *Chain, blocks uint64) bool {
	c.spans.Lock()
	defer c.spans.Unlock()
	return n.most() < blocks
}

// HeaderOf is the header with this hash, from any node: the hash proves it. Whether the block is on the chain is another question.
func (c *Chain) HeaderOf(ctx context.Context, hash common.Hash) (*types.Header, error) {
	return anyOf(ctx, c, "block "+hash.Hex(), func(ctx context.Context, r *rpc.Client) (*types.Header, error) {
		h, err := header(ctx, r, "eth_getBlockByHash", hash)
		if err == nil && h.Hash() != hash {
			err = errors.New("another block than asked for")
		}
		return h, err
	}, nil)
}

// Gone says whether a block is not on the chain: as many operators as have to agree on a fact have another block with its number, or none, and none of those that were asked has it.
func (c *Chain) Gone(ctx context.Context, number uint64, hash common.Hash) (bool, error) {
	got, err := ask(ctx, c, c.need, func(ctx context.Context, r *rpc.Client) (bool, error) {
		var raw json.RawMessage
		if err := r.CallContext(ctx, &raw, "eth_getBlockByNumber", hexutil.Uint64(number), false); err != nil {
			return false, err
		}
		if len(raw) == 0 || string(raw) == "null" {
			return false, nil
		}
		h, err := decodeHeader(raw)
		return err == nil && h.Hash() == hash, err
	}, nil)
	if len(got) < c.need {
		return false, fmt.Errorf("%w: chain %d, whether block %d is still %s: %w", ErrTooFew, c.ID, number, hash, errors.Join(err))
	}
	return !slices.Contains(got, true), nil
}

// Share is how many requests a second a work beside the rounds may send to the nodes of the chain: a fifth of what its rate allows one of them. 0: there is no limit.
func (c *Chain) Share() float64 {
	rate := 0.0
	for i := range c.nodes {
		if p := c.nodes[i].pace; p != nil {
			p.mu.Lock()
			rate = p.rate
			p.mu.Unlock()
		}
	}
	return rate / 5
}

// Rhythm is the time between two looks of n requests each, so that they take no more than Share. Without a rate it is short.
func (c *Chain) Rhythm(n int) time.Duration {
	share := c.Share()
	if share == 0 {
		return 100 * time.Millisecond
	}
	return max(100*time.Millisecond, time.Duration(float64(n)/share*float64(time.Second)))
}

// ProbeNewest proves one storage slot as the slots that were named beforehand are proven: at a block that has come since the look before. It looks like Recent does, in the same rhythm, until there
// is a new block, and asks for the oldest of them, which is as old as the block of a leg can be when it is seen. Where none comes the newest one is right: a leg would be in it.
// A block on which the operators do not agree becomes final for nobody. It takes up to ten requests, and more only for nodes that fail.
func (c *Chain) ProbeNewest(ctx context.Context, rhythm time.Duration, a common.Address, slot common.Hash) error {
	first, err := c.Recent(ctx, 0, nil, []common.Address{a}, common.Hash{})
	if err != nil {
		return err
	}
	now := first
	for range 4 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rhythm):
		}
		if now, err = c.Recent(ctx, 0, map[int]common.Hash{first.Node: first.Tip.Hash()}, []common.Address{a}, common.Hash{}); err != nil {
			return err
		}
		if now.Tip.Number.Cmp(first.Tip.Number) > 0 {
			break
		}
	}
	number := min(first.Tip.Number.Uint64()+1, now.Tip.Number.Uint64())
	h, err := c.Header(ctx, number)
	if errors.Is(err, ErrTooFew) { // the slots of a payment need no second node before the block is final
		h, err = anyOf(ctx, c, fmt.Sprintf("block %d", number), func(ctx context.Context, r *rpc.Client) (*types.Header, error) {
			return header(ctx, r, "eth_getBlockByNumber", hexutil.Uint64(number))
		}, nil)
	}
	if err != nil {
		return err
	}
	if _, err = c.SlotsAt(ctx, h, map[common.Address][]common.Hash{a: {slot}}); err != nil {
		return fmt.Errorf("block %s, seen %s after the look before: %w", h.Number, rhythm, err)
	}
	return nil
}
