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
	"github.com/ethereum/go-ethereum/ethclient"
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

// =============================================================================
// Providers: who is asked, who rests, who is behind, and when their answers are a fact
// =============================================================================

// A fact holds when at least two providers give it and none gives another. A provider that does not answer, rests, or is
// behind is not counted. One bad provider of three can therefore delay an answer but not make a wrong one; with two
// providers, one bad one stops the chain until it recovers. /health names it.
const (
	defaultMaxLag    = time.Minute      // a provider whose head is this much older than the others' is not asked
	defaultRestBase  = 30 * time.Second // a provider that failed a whole read is left alone this long, then twice as long, up to
	defaultRestMax   = 5 * time.Minute
	defaultRetryWait = 500 * time.Millisecond
	genesisRecheck   = 30 * time.Second
	defaultMaxLogs   = 50_000 // blocks in one log query
	maxReads         = 32     // reads for callers at one time, per chain
)

var errBehind, errResting = errors.New("behind the other providers"), errors.New("resting after failing")

// provider is what the gate knows about one provider.
type provider struct {
	mu        sync.Mutex
	restFor   time.Duration
	restUntil time.Time
	reason    string
	behind    time.Duration // how much older its head is, when that is too much
	head      uint64
	pinnedAt  time.Time     // when it was last seen to serve the pinned chain
	tie       *types.Header // the block that shows it, for a provider without block 0
}

// chain is one target chain.
type chain struct {
	id      int64
	genesis common.Hash
	depth   uint64 // how far below the head "latest" is read
	hosts   []string
	reader  *ethrpc.AgreeingReader // used for its providers, whose chain ids it has checked

	maxLag, restBase, restMax, retryWait time.Duration
	maxLogs                              uint64

	mu    sync.Mutex
	known map[string]*provider
	reads chan struct{}
}

func openChain(ctx context.Context, id int64, cc ChainConfig) (*chain, error) {
	r, err := ethrpc.NewAgreeingReader(ctx, id, cc.RPCs, 0)
	if err != nil {
		return nil, err
	}
	c := &chain{id: id, genesis: cc.Genesis, depth: ethrpc.RecentStateDepthFor(id), hosts: ethrpc.ProviderHosts(cc.RPCs), reader: r,
		maxLag: defaultMaxLag, restBase: defaultRestBase, restMax: defaultRestMax, retryWait: defaultRetryWait, maxLogs: defaultMaxLogs,
		known: map[string]*provider{}, reads: make(chan struct{}, maxReads)}
	for _, p := range ask(ctx, c, forHeads, providerBound, func(context.Context, *ethclient.Client) (bool, error) { return true, nil }) {
		if errors.Is(p.err, ethrpc.ErrGenesisMismatch) {
			return nil, p.err
		}
	}
	return c, nil
}

func (c *chain) provider(host string) *provider {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.known[host]
	if p == nil {
		p = new(provider)
		c.known[host] = p
	}
	return p
}

// pinned refuses a provider of another chain than the settings pin: a reset chain, or another one with this id. Most show
// block 0. One that has pruned it is tied to the pinned chain by a block it shares with a provider that does show block 0;
// from then on it must keep serving the block it was tied by, which moves up with the chain.
func (c *chain) pinned(ctx context.Context, host string, p *provider, cl *ethclient.Client) error {
	p.mu.Lock()
	fresh, tie := time.Since(p.pinnedAt) < genesisRecheck, p.tie
	p.mu.Unlock()
	if fresh {
		return nil
	}
	want, number := c.genesis, new(big.Int)
	if tie != nil {
		want, number = tie.Hash(), tie.Number
	}
	h, err := cl.HeaderByNumber(ctx, number)
	switch {
	case err == nil && h.Hash() != want:
		p.mu.Lock()
		p.tie, p.pinnedAt = nil, time.Time{}
		p.mu.Unlock()
		return fmt.Errorf("%w: chain %d provider %s serves %s as block %s, not %s", ethrpc.ErrGenesisMismatch, c.id, host, h.Hash(), number, want)
	case err == nil && tie != nil:
		if next, nerr := deep(ctx, cl); nerr == nil && next.Number.Cmp(tie.Number) > 0 {
			tie = next
		}
	case err != nil && (ethrpc.IsTransient(err) || ctx.Err() != nil):
		return fmt.Errorf("reading block %s: %w", number, err)
	case err != nil:
		if tie, err = c.tied(ctx, host, cl); err != nil {
			return err
		}
	}
	p.mu.Lock()
	p.tie, p.pinnedAt = tie, time.Now()
	p.mu.Unlock()
	return nil
}

// tieDepth is how far below the head the shared block is: out of reach of an ordinary reorganisation.
const tieDepth = 64

func deep(ctx context.Context, cl *ethclient.Client) (*types.Header, error) {
	n, err := cl.BlockNumber(ctx)
	if err != nil {
		return nil, err
	}
	return cl.HeaderByNumber(ctx, new(big.Int).SetUint64(n-min(n, tieDepth)))
}

// tied finds a block that the provider shares with one that shows the pinned block 0.
func (c *chain) tied(ctx context.Context, host string, cl *ethclient.Client) (*types.Header, error) {
	for _, l := range c.reader.Locators() {
		if l.Host == host {
			continue
		}
		zero, err := l.Client.HeaderByNumber(ctx, new(big.Int))
		if err != nil || zero.Hash() != c.genesis {
			continue
		}
		theirs, err := deep(ctx, l.Client)
		if err != nil {
			continue
		}
		ours, err := cl.HeaderByNumber(ctx, theirs.Number)
		if err != nil {
			return nil, fmt.Errorf("it does not show block 0, nor block %s to compare: %w", theirs.Number, err)
		}
		if ours.Hash() != theirs.Hash() {
			return nil, fmt.Errorf("%w: chain %d provider %s serves %s as block %s, %s serves %s", ethrpc.ErrGenesisMismatch, c.id, host,
				ours.Hash(), theirs.Number, l.Host, theirs.Hash())
		}
		return ours, nil
	}
	return nil, errors.New("it does not show block 0, and no other provider that does answers now")
}

type reply[T any] struct {
	host string
	val  T
	err  error
}

type purpose int

const (
	forReads purpose = iota
	forHeads         // asks those that are behind too: how else would one be found to have caught up
	forLogs          // a refused log query says nothing about the provider's other answers, so it earns no rest
	forSends         // everybody, once
)

// ask asks every verified provider, within bound. A provider that cannot answer just now is asked up to three times.
func ask[T any](ctx context.Context, c *chain, why purpose, bound time.Duration, read func(context.Context, *ethclient.Client) (T, error)) []reply[T] {
	ls := c.reader.Locators()
	out := make([]reply[T], len(ls))
	cctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	var wg sync.WaitGroup
	for i, l := range ls {
		wg.Add(1)
		go func(i int, l ethrpc.LocatorClient) {
			defer wg.Done()
			p := c.provider(l.Host)
			out[i].host = l.Host
			p.mu.Lock()
			probe := p.restFor > 0
			switch {
			case why != forSends && time.Now().Before(p.restUntil):
				out[i].err = fmt.Errorf("%w (%s)", errResting, p.reason)
			case (why == forReads || why == forLogs) && p.behind > 0:
				out[i].err = fmt.Errorf("%w by %s", errBehind, p.behind)
			}
			p.mu.Unlock()
			if out[i].err != nil {
				return
			}
			var v T
			var err error
			for try := 0; ; try++ {
				if err = c.pinned(cctx, l.Host, p, l.Client); err == nil {
					v, err = read(cctx, l.Client)
				}
				if err == nil || !ethrpc.IsTransient(err) || cctx.Err() != nil || try == 2 || probe || why == forSends {
					break
				}
				select {
				case <-cctx.Done():
				case <-time.After(c.retryWait << try):
				}
			}
			out[i].val, out[i].err = v, ethrpc.RedactError(err)
			if ctx.Err() == nil && (why == forReads || why == forHeads) {
				c.rate(p, err, cctx.Err() != nil)
			}
		}(i, l)
	}
	wg.Wait()
	return out
}

// rate lets a provider rest that could not answer a whole read, and ends the rest of one that did.
func (c *chain) rate(p *provider, err error, late bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil || !(late || ethrpc.IsTransient(err)) {
		p.restFor, p.restUntil, p.reason = 0, time.Time{}, ""
		return
	}
	p.restFor = min(max(c.restBase, 2*p.restFor), c.restMax)
	p.restUntil, p.reason = time.Now().Add(p.restFor), ethrpc.BoundRedacted(err.Error(), 200)
}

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

func tooFew[T any](c *chain, what string, n int, rs []reply[T]) error {
	return fmt.Errorf("%w: chain %d %s: %d of %d (%s)", ethrpc.ErrTooFewProviders, c.id, what, n, len(rs), reasons(rs))
}

// agreed is the one answer of at least two providers, none of whom gives another. fact is what has to be equal.
func agreed[T any](c *chain, what string, rs []reply[T], fact func(T) string) (T, error) {
	var first *reply[T]
	var none T
	n := 0
	for i := range rs {
		if rs[i].err != nil {
			continue
		}
		n++
		if first == nil {
			first = &rs[i]
		} else if fact(first.val) != fact(rs[i].val) {
			return none, fmt.Errorf("%w: chain %d %s: %s and %s answer differently", ethrpc.ErrProvidersDisagree, c.id, what, first.host, rs[i].host)
		}
	}
	if n < ethrpc.MinAgreeingProviders {
		return none, tooFew(c, what, n, rs)
	}
	return first.val, nil
}

func (c *chain) header(ctx context.Context, what string, read func(context.Context, *ethclient.Client) (*types.Header, error)) (*types.Header, error) {
	return agreed(c, what, ask(ctx, c, forReads, providerBound, read), func(h *types.Header) string { return h.Hash().Hex() })
}

func (c *chain) headerAt(ctx context.Context, n uint64) (*types.Header, error) {
	return c.header(ctx, fmt.Sprintf("block %d", n), func(cctx context.Context, cl *ethclient.Client) (*types.Header, error) {
		h, err := cl.HeaderByNumber(cctx, new(big.Int).SetUint64(n))
		if err == nil && h.Number.Uint64() != n {
			return nil, fmt.Errorf("it serves block %s for %d", h.Number, n)
		}
		return h, err
	})
}

func (c *chain) headerOf(ctx context.Context, hash common.Hash) (*types.Header, error) {
	return c.header(ctx, "block "+hash.Hex(), func(cctx context.Context, cl *ethclient.Client) (*types.Header, error) {
		h, err := cl.HeaderByHash(cctx, hash)
		if err == nil && h.Hash() != hash {
			return nil, errors.New("it serves another block for this hash")
		}
		return h, err
	})
}

// second is the second highest of the providers' heads at tag, so at least two have reached it; nil when fewer answered.
func second(rs []reply[*types.Header]) (highest, ref *types.Header, n int) {
	var hs []*types.Header
	for _, r := range rs {
		if r.err == nil {
			hs = append(hs, r.val)
		}
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].Number.Cmp(hs[j].Number) > 0 })
	if len(hs) < ethrpc.MinAgreeingProviders {
		return nil, nil, len(hs)
	}
	return hs[0], hs[1], len(hs)
}

func headAt(tag rpc.BlockNumber) func(context.Context, *ethclient.Client) (*types.Header, error) {
	return func(ctx context.Context, cl *ethclient.Client) (*types.Header, error) {
		return cl.HeaderByNumber(ctx, big.NewInt(int64(tag)))
	}
}

// latest is the newest block two providers have reached, less depth, held by all that answer. It notes who is behind.
func (c *chain) latest(ctx context.Context) (*types.Header, error) {
	rs := ask(ctx, c, forHeads, providerBound, headAt(rpc.LatestBlockNumber))
	highest, ref, n := second(rs)
	if ref == nil {
		return nil, tooFew(c, "head", n, rs)
	}
	if n == ethrpc.MinAgreeingProviders {
		ref = highest // of two, the older one is behind; the newer one alone is no fact, so the next read waits
	}
	for _, r := range rs {
		if r.err != nil {
			continue
		}
		p := c.provider(r.host)
		p.mu.Lock()
		p.head, p.behind = r.val.Number.Uint64(), 0
		if r.val.Number.Cmp(ref.Number) < 0 && ref.Time > r.val.Time && time.Duration(ref.Time-r.val.Time)*time.Second > c.maxLag {
			p.behind = time.Duration(ref.Time-r.val.Time) * time.Second
		}
		p.mu.Unlock()
	}
	if _, ref, _ = second(rs); ref.Number.Uint64() > c.depth {
		return c.headerAt(ctx, ref.Number.Uint64()-c.depth)
	}
	return c.headerAt(ctx, ref.Number.Uint64())
}

// finalized is the newest block two providers call final.
func (c *chain) finalized(ctx context.Context) (*types.Header, error) {
	rs := ask(ctx, c, forReads, providerBound, headAt(rpc.FinalizedBlockNumber))
	_, ref, n := second(rs)
	if ref == nil {
		return nil, tooFew(c, "finalized head", n, rs)
	}
	return c.headerAt(ctx, ref.Number.Uint64())
}

// receipt is a transaction's receipt when two providers give the same one. It is not found only when every provider that
// answers (two at least) has none: one that has it, or one that lost it, is never enough to say "it did not run".
func (c *chain) receipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	rs := ask(ctx, c, forReads, providerBound, func(cctx context.Context, cl *ethclient.Client) (string, error) {
		r, err := cl.TransactionReceipt(cctx, h)
		if errors.Is(err, ethereum.NotFound) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if r.TxHash != h {
			return "", errors.New("it serves another transaction's receipt")
		}
		r.EffectiveGasPrice = nil // some providers leave these out
		for _, l := range r.Logs {
			l.BlockTimestamp = 0
		}
		b, err := json.Marshal(r)
		return string(b), err
	})
	have, none := make([]reply[string], 0, len(rs)), 0
	for _, r := range rs {
		if r.err == nil && r.val == "" {
			none++
			continue
		}
		have = append(have, r)
	}
	s, err := agreed(c, "receipt of "+h.Hex(), have, func(s string) string { return s })
	if err == nil {
		r := new(types.Receipt)
		return r, json.Unmarshal([]byte(s), r)
	}
	found := 0
	for _, r := range have {
		if r.err == nil {
			found++
		}
	}
	switch {
	case errors.Is(err, ethrpc.ErrProvidersDisagree):
		return nil, err
	case found > 0 && none > 0:
		return nil, fmt.Errorf("%w: chain %d receipt of %s: %d have it, %d do not", ethrpc.ErrProvidersDisagree, c.id, h, found, none)
	case none >= ethrpc.MinAgreeingProviders:
		return nil, ethereum.NotFound
	}
	return nil, tooFew(c, "receipt of "+h.Hex(), found+none, rs)
}

// agreedCall is eth_call at the block with this hash. overrides are, as the caller gave them, the state's and the block's.
func (c *chain) agreedCall(ctx context.Context, call json.RawMessage, overrides []json.RawMessage, block common.Hash) (hexutil.Bytes, error) {
	params := []interface{}{call, map[string]interface{}{"blockHash": block}}
	for _, o := range overrides {
		params = append(params, o)
	}
	type result struct {
		refused bool
		data    hexutil.Bytes
	}
	out, err := agreed(c, "call at "+block.Hex(), ask(ctx, c, forReads, providerBound, func(cctx context.Context, cl *ethclient.Client) (result, error) {
		var res hexutil.Bytes
		err := cl.Client().CallContext(cctx, &res, "eth_call", params...)
		if rv := asRevert(err); rv != nil {
			return result{true, rv.Data}, nil
		}
		return result{false, res}, err
	}), func(r result) string { return fmt.Sprint(r.refused, r.data) })
	if err == nil && out.refused {
		return nil, &RevertError{Message: "execution reverted", Data: out.data}
	}
	return out.data, err
}

// agreedState is a state read (eth_getCode, eth_getBalance, eth_getStorageAt) at the block with this hash.
func (c *chain) agreedState(ctx context.Context, method string, args []interface{}, block common.Hash) (string, error) {
	params := append(append([]interface{}{}, args...), map[string]interface{}{"blockHash": block})
	return agreed(c, method+" at "+block.Hex(), ask(ctx, c, forReads, providerBound, func(cctx context.Context, cl *ethclient.Client) (string, error) {
		var res string
		err := cl.Client().CallContext(cctx, &res, method, params...)
		return strings.ToLower(res), err
	}), func(s string) string { return s })
}

// agreedLogs is eth_getLogs over a closed range of numbered blocks, or one block by hash.
func (c *chain) agreedLogs(ctx context.Context, filter map[string]interface{}) ([]*types.Log, error) {
	return agreed(c, "logs", ask(ctx, c, forLogs, providerBound, func(cctx context.Context, cl *ethclient.Client) ([]*types.Log, error) {
		logs := []*types.Log{}
		err := cl.Client().CallContext(cctx, &logs, "eth_getLogs", filter)
		for _, l := range logs {
			l.BlockTimestamp = 0 // some providers add it, some do not
		}
		return logs, err
	}), func(ls []*types.Log) string { b, _ := json.Marshal(ls); return string(b) })
}

type providerHealth struct {
	Host         string `json:"host"`
	State        string `json:"state"` // good, behind, resting, or never answered
	Head         uint64 `json:"head,omitempty"`
	BehindSec    int64  `json:"behindSeconds,omitempty"`
	RestingUntil string `json:"restingUntil,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// health is every configured provider and what is wrong with it.
func (c *chain) health() []providerHealth {
	asked := map[string]bool{}
	for _, h := range c.reader.Hosts() {
		asked[h] = true
	}
	out := make([]providerHealth, len(c.hosts))
	for i, h := range c.hosts {
		p := c.provider(h)
		p.mu.Lock()
		v := providerHealth{Host: h, State: "good", Head: p.head, BehindSec: int64(p.behind.Seconds()), Reason: p.reason}
		switch {
		case !asked[h]:
			v.State = "never answered"
		case p.restFor > 0:
			v.State, v.RestingUntil = "resting", p.restUntil.UTC().Format(time.RFC3339)
		case p.behind > 0:
			v.State = "behind"
		}
		p.mu.Unlock()
		out[i] = v
	}
	return out
}

// =============================================================================
// backend: what the sender needs of a chain
// =============================================================================

type backend struct{ *chain }

const providerBound = 15 * time.Second

// HeaderByNumber with nil is the recent agreed block: the sender prices from it, so no single provider sets the base fee.
func (b backend) HeaderByNumber(ctx context.Context, n *big.Int) (*types.Header, error) {
	if n == nil {
		return b.latest(ctx)
	}
	return b.headerAt(ctx, n.Uint64())
}

func (b backend) TransactionReceipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	return b.receipt(ctx, h)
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
	return lowerMiddle(b.id, "tip", ask(ctx, b.chain, forReads, providerBound, func(c context.Context, l *ethclient.Client) (*big.Int, error) {
		return l.SuggestGasTipCap(c)
	}))
}

func (b backend) SuggestGasPrice(ctx context.Context) (*big.Int, error) {
	return lowerMiddle(b.id, "gas price", ask(ctx, b.chain, forReads, providerBound, func(c context.Context, l *ethclient.Client) (*big.Int, error) {
		return l.SuggestGasPrice(c)
	}))
}

// NonceAt is the LOWEST answer: a nonce counts as spent only once every answering provider says so, because "spent and not
// by us" is what lets an order be sent a second time.
func (b backend) NonceAt(ctx context.Context, a common.Address, block *big.Int) (uint64, error) {
	rs := ask(ctx, b.chain, forReads, providerBound, func(c context.Context, l *ethclient.Client) (uint64, error) {
		return l.NonceAt(c, a, block)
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
	rs := ask(ctx, b.chain, forSends, providerBound, func(c context.Context, l *ethclient.Client) (struct{}, error) {
		return struct{}{}, l.SendTransaction(c, tx)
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
	rs := ask(ctx, b.chain, forReads, 25*time.Second, func(c context.Context, l *ethclient.Client) (uint64, error) {
		return l.EstimateGas(c, m)
	})
	return estimateVerdict(b.id, rs)
}

// estimateVerdict is what a call costs: the second highest estimate, so one provider's wild number neither ends an order
// nor starves it. Of two estimates neither can be called wild, so they must be within a factor of two; then the higher
// counts. It is a refusal when at least two refuse and nobody estimates.
func estimateVerdict(id int64, rs []reply[uint64]) (uint64, error) {
	var costs []uint64
	failed, why := 0, ""
	for _, r := range rs {
		if r.err == nil {
			costs = append(costs, r.val)
		} else if rv := asRevert(r.err); rv != nil {
			failed++
			why = "refused by the contract"
			if len(rv.Data) > 0 {
				why += " with " + rv.Data.String()
			}
		}
	}
	sort.Slice(costs, func(i, j int) bool { return costs[i] > costs[j] })
	switch {
	case len(costs) > 2:
		return costs[1], nil
	case len(costs) == 2 && costs[0]/2 <= costs[1]:
		return costs[0], nil
	case len(costs) == 2:
		return 0, fmt.Errorf("chain %d: two providers estimate %d and %d gas; one of them is wrong", id, costs[0], costs[1])
	case len(costs) == 0 && failed >= ethrpc.MinAgreeingProviders:
		return 0, &WouldFailError{Reason: why}
	}
	return 0, fmt.Errorf("chain %d: %d providers estimate the call and %d refuse it; neither is enough (%d asked)", id, len(costs), failed, len(rs))
}
