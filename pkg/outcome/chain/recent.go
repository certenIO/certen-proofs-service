package chain

import (
	"context"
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
	Node int
	Tip  *types.Header
	From uint64 // the logs are those of the blocks from here to Tip
	Logs []types.Log
	Same bool // the node has given this tip before, so it was not asked for logs
}

// back is how many blocks Recent looks through: those of five minutes, and no fewer than the 128 of which the nodes of Ethereum keep the state. What is older was looked at before,
// and no free node proves its state any more.
func back(id uint64) uint64 { return max(128, ahead[id]/36) }

// Recent asks one node for its newest block and the logs of these addresses, with this first topic, in the blocks before it: two requests. The nodes take turns by the number
// `turn`, and another one is asked where one fails. seen are the tips of which the logs are known, by node.
func (c *Chain) Recent(ctx context.Context, turn int, seen map[int]common.Hash, addresses []common.Address, kind common.Hash) (Recent, error) {
	got, err := askFrom(ctx, c, turn%len(c.nodes), 1, func(ctx context.Context, r *rpc.Client) (Recent, error) {
		n := c.node(r)
		out := Recent{Node: slices.IndexFunc(c.nodes, func(x node) bool { return x.rpc == r })}
		h, err := header(ctx, r, "eth_getBlockByNumber", "latest")
		if err != nil {
			return out, err
		}
		out.Tip = h
		if out.Same = seen[out.Node] == h.Hash(); out.Same {
			return out, nil
		}
		top := h.Number.Uint64()
		for blocks := min(back(c.ID), top+1); ; {
			c.spans.Lock()
			blocks = min(blocks, n.most())
			c.spans.Unlock()
			out.From, out.Logs = top+1-blocks, nil
			err := r.CallContext(ctx, &out.Logs, "eth_getLogs", map[string]any{"fromBlock": hexutil.Uint64(out.From), "toBlock": hexutil.Uint64(top), "address": addresses, "topics": [][]common.Hash{{kind}}})
			if err == nil {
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

// Rhythm is the time between two looks of n requests each, so that they take a fifth of what the chain's rate allows a node, or less. Without a rate it is short.
func (c *Chain) Rhythm(n int) time.Duration {
	rate := 0.0
	for _, x := range c.nodes {
		if x.pace != nil {
			x.pace.mu.Lock()
			rate = x.pace.rate
			x.pace.mu.Unlock()
		}
	}
	if rate == 0 {
		return 100 * time.Millisecond
	}
	return max(100*time.Millisecond, time.Duration(float64(5*n)/rate*float64(time.Second)))
}

// ProbeState proves one storage slot as the slots of a payment are proven: at a block that has come since the look before. It looks like Recent does, in the same rhythm, until there
// is a new block, and asks for the oldest of them, which is as old as the block of a leg can be when it is seen. Where none comes the newest one is right: a leg would be in it.
// A block on which the operators do not agree becomes final for nobody. It takes up to ten requests, and more only for nodes that fail.
func (c *Chain) ProbeState(ctx context.Context, rhythm time.Duration, a common.Address, slot common.Hash) error {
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
