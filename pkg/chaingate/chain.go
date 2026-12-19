package chaingate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

// RevertError is a call the chain refused: an answer, with the contract's own data, never an outage.
type RevertError struct {
	Message string
	Data    hexutil.Bytes
}

func (e *RevertError) Error() string {
	if len(e.Data) > 0 {
		return fmt.Sprintf("%s (data %s)", e.Message, e.Data)
	}
	return e.Message
}

// asRevert reads a node's "execution reverted" answer. nil when err is anything else.
func asRevert(err error) *RevertError {
	if err == nil {
		return nil
	}
	var coded rpc.Error
	if !errors.As(err, &coded) {
		return nil
	}
	if coded.ErrorCode() != 3 && !strings.Contains(strings.ToLower(coded.Error()), "revert") {
		return nil
	}
	out := &RevertError{Message: "execution reverted"}
	var withData rpc.DataError
	if errors.As(err, &withData) {
		if s, ok := withData.ErrorData().(string); ok {
			if b, derr := hexutil.Decode(s); derr == nil {
				out.Data = b
			}
		}
	}
	return out
}

// chain is one target chain: every read needs two providers that agree, every send goes to all of them.
type chain struct {
	id     int64
	reader *ethrpc.AgreeingReader
}

// agreedCall is eth_call at the block with this hash. params are the call object and, when given, the state override.
func (c *chain) agreedCall(ctx context.Context, call, override json.RawMessage, block common.Hash) (hexutil.Bytes, error) {
	params := []interface{}{call, map[string]interface{}{"blockHash": block}}
	if len(override) > 0 {
		params = append(params, override)
	}
	out, err := c.reader.AgreedLists(ctx, "call at "+block.Hex(), func(cctx context.Context, cl *rpc.Client) ([][]byte, error) {
		var res hexutil.Bytes
		err := cl.CallContext(cctx, &res, "eth_call", params...)
		if rv := asRevert(err); rv != nil {
			return [][]byte{{1}, rv.Data}, nil
		}
		if err != nil {
			return nil, err
		}
		return [][]byte{{0}, res}, nil
	})
	if err != nil {
		return nil, err
	}
	if out[0][0] == 1 {
		return nil, &RevertError{Message: "execution reverted", Data: out[1]}
	}
	return out[1], nil
}

// agreedBytes is a state read (eth_getCode, eth_getBalance, eth_getStorageAt) at the block with this hash.
func (c *chain) agreedState(ctx context.Context, method string, args []interface{}, block common.Hash) (string, error) {
	params := append(append([]interface{}{}, args...), map[string]interface{}{"blockHash": block})
	out, err := c.reader.AgreedLists(ctx, method+" at "+block.Hex(), func(cctx context.Context, cl *rpc.Client) ([][]byte, error) {
		var res string
		if err := cl.CallContext(cctx, &res, method, params...); err != nil {
			return nil, err
		}
		return [][]byte{[]byte(strings.ToLower(res))}, nil
	})
	if err != nil {
		return "", err
	}
	return string(out[0]), nil
}

// agreedLogs is eth_getLogs over a closed range of numbered blocks, or one block by hash.
func (c *chain) agreedLogs(ctx context.Context, filter map[string]interface{}) ([]*types.Log, error) {
	out, err := c.reader.AgreedLists(ctx, "logs", func(cctx context.Context, cl *rpc.Client) ([][]byte, error) {
		var logs []*types.Log
		if err := cl.CallContext(cctx, &logs, "eth_getLogs", filter); err != nil {
			return nil, err
		}
		enc := make([][]byte, len(logs))
		for i, l := range logs {
			l.BlockTimestamp = 0 // some providers add it, some do not
			b, err := json.Marshal(l)
			if err != nil {
				return nil, err
			}
			enc[i] = b
		}
		return enc, nil
	})
	if err != nil {
		return nil, err
	}
	logs := make([]*types.Log, len(out))
	for i, b := range out {
		logs[i] = new(types.Log)
		if err := json.Unmarshal(b, logs[i]); err != nil {
			return nil, err
		}
	}
	return logs, nil
}

func (c *chain) finalized(ctx context.Context) (*types.Header, error) {
	return c.reader.HeaderByNumber(ctx, big.NewInt(int64(rpc.FinalizedBlockNumber)))
}

// =============================================================================
// backend: what the sender needs of a chain
// =============================================================================

type backend struct{ *chain }

type reply[T any] struct {
	host string
	val  T
	err  error
}

// each asks every verified provider once, within bound.
func each[T any](ctx context.Context, c *chain, bound time.Duration, ask func(context.Context, ethrpc.LocatorClient) (T, error)) []reply[T] {
	ls := c.reader.Locators()
	out := make([]reply[T], len(ls))
	cctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	var wg sync.WaitGroup
	for i, l := range ls {
		wg.Add(1)
		go func(i int, l ethrpc.LocatorClient) {
			defer wg.Done()
			v, err := ask(cctx, l)
			out[i] = reply[T]{l.Host, v, err}
		}(i, l)
	}
	wg.Wait()
	return out
}

const providerBound = 15 * time.Second

// reasons names the providers that gave no answer.
func reasons[T any](rs []reply[T]) string {
	var parts []string
	for _, r := range rs {
		if r.err != nil {
			parts = append(parts, ethrpc.RedactText(fmt.Sprintf("%s: %v", r.host, r.err)))
		}
	}
	return strings.Join(parts, "; ")
}

func (b backend) HeaderByNumber(ctx context.Context, n *big.Int) (*types.Header, error) {
	if n == nil {
		n = big.NewInt(int64(rpc.LatestBlockNumber))
	}
	return b.reader.HeaderByNumber(ctx, n)
}

func (b backend) TransactionReceipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	return b.reader.TransactionReceipt(ctx, h)
}

// lowerMiddle is the lower of the two middle answers, so one provider's wild number neither sets a price nor a nonce.
func lowerMiddle(chain int64, what string, rs []reply[*big.Int]) (*big.Int, error) {
	var vals []*big.Int
	for _, r := range rs {
		if r.err == nil && r.val != nil {
			vals = append(vals, r.val)
		}
	}
	if len(vals) < ethrpc.MinAgreeingProviders {
		return nil, fmt.Errorf("%w: chain %d %s: %d of %d (%s)", ethrpc.ErrTooFewProviders, chain, what, len(vals), len(rs), reasons(rs))
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i].Cmp(vals[j]) < 0 })
	return new(big.Int).Set(vals[(len(vals)-1)/2]), nil
}

func (b backend) SuggestGasTipCap(ctx context.Context) (*big.Int, error) {
	return lowerMiddle(b.id, "tip", each(ctx, b.chain, providerBound, func(c context.Context, l ethrpc.LocatorClient) (*big.Int, error) {
		return l.Client.SuggestGasTipCap(c)
	}))
}

func (b backend) SuggestGasPrice(ctx context.Context) (*big.Int, error) {
	return lowerMiddle(b.id, "gas price", each(ctx, b.chain, providerBound, func(c context.Context, l ethrpc.LocatorClient) (*big.Int, error) {
		return l.Client.SuggestGasPrice(c)
	}))
}

// NonceAt is the LOWEST answer: a nonce counts as spent only once every answering provider says so, because "spent and not
// by us" is what lets an order be sent a second time.
func (b backend) NonceAt(ctx context.Context, a common.Address, block *big.Int) (uint64, error) {
	rs := each(ctx, b.chain, providerBound, func(c context.Context, l ethrpc.LocatorClient) (uint64, error) {
		return l.Client.NonceAt(c, a, block)
	})
	low, n := uint64(0), 0
	for _, r := range rs {
		if r.err != nil {
			continue
		}
		if n == 0 || r.val < low {
			low = r.val
		}
		n++
	}
	if n < ethrpc.MinAgreeingProviders {
		return 0, fmt.Errorf("%w: chain %d nonce: %d of %d (%s)", ethrpc.ErrTooFewProviders, b.id, n, len(rs), reasons(rs))
	}
	return low, nil
}

func (b backend) PendingNonceAt(ctx context.Context, a common.Address) (uint64, error) {
	return b.NonceAt(ctx, a, nil) // the sender has its own record of what is pending
}

// SendTransaction gives the transaction to every provider. It is sent when one takes it. It is refused only when every
// provider refuses it outright; a provider that did not answer may have passed it on.
func (b backend) SendTransaction(ctx context.Context, tx *types.Transaction) error {
	rs := each(ctx, b.chain, providerBound, func(c context.Context, l ethrpc.LocatorClient) (struct{}, error) {
		return struct{}{}, l.Client.SendTransaction(c, tx)
	})
	return sendVerdict(rs)
}

func sendVerdict(rs []reply[struct{}]) error {
	var unsure, refused error
	for _, r := range rs {
		switch {
		case r.err == nil || strings.Contains(strings.ToLower(r.err.Error()), "already known"):
			return nil
		case isDefinitiveRejection(strings.ToLower(r.err.Error())):
			refused = ethrpc.RedactError(r.err)
		default:
			unsure = ethrpc.RedactError(r.err)
		}
	}
	switch {
	case len(rs) == 0:
		return errors.New("no provider was asked")
	case unsure != nil:
		return unsure
	}
	return refused
}

// WouldFailError: the chain says now that the call would fail, so nothing is sent. The sender sends on an estimate whose
// error names a revert, which was right when another validator's transaction could be the cause; here it never is.
type WouldFailError struct{ Reason string }

func (e *WouldFailError) Error() string { return "the call would fail now: " + e.Reason }

func (b backend) EstimateGas(ctx context.Context, m ethereum.CallMsg) (uint64, error) {
	rs := each(ctx, b.chain, 25*time.Second, func(c context.Context, l ethrpc.LocatorClient) (uint64, error) {
		return l.Client.EstimateGas(c, m)
	})
	return estimateVerdict(b.id, rs)
}

// estimateVerdict is the highest estimate of at least two, or the refusal of at least two.
func estimateVerdict(id int64, rs []reply[uint64]) (uint64, error) {
	var high uint64
	answered, failed, why := 0, 0, ""
	for _, r := range rs {
		if r.err == nil {
			answered++
			high = max(high, r.val)
		} else if rv := asRevert(r.err); rv != nil {
			failed++
			why = "refused by the contract"
			if len(rv.Data) > 0 {
				why += " with " + rv.Data.String()
			}
		}
	}
	switch {
	case answered >= ethrpc.MinAgreeingProviders:
		return high, nil
	case answered == 0 && failed >= ethrpc.MinAgreeingProviders:
		return 0, &WouldFailError{Reason: why}
	}
	return 0, fmt.Errorf("chain %d: %d providers estimate the call and %d refuse it; neither is enough (%d asked)", id, answered, failed, len(rs))
}
