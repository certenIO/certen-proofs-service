package chaingate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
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
// providers, one bad one stops the chain until it recovers. Two bad ones that work together can make anything a fact.
// /health shows for each provider when it last answered and what went wrong last.
const (
	defaultMaxLag    = time.Minute      // a provider whose head is this much older than the others' is not asked
	defaultRestBase  = 30 * time.Second // a provider that failed a whole read is left alone this long, then twice as long, up to
	defaultRestMax   = 5 * time.Minute
	defaultRetryWait = 500 * time.Millisecond
	defaultOddFor    = time.Minute      // how long a provider that differed from all others is shown as failing
	defaultRecheck   = 30 * time.Second // how often a provider must show again that it serves the pinned chain
	maxFuture        = time.Minute      // a head dated later than this from now is no head
	maxAnswer        = 16 << 20         // bytes one provider may answer with
	defaultMaxLogs   = 50_000           // blocks in one log query
	maxReads         = 32               // reads for callers at one time, per chain
)

var errBehind, errResting = errors.New("behind the other providers"), errors.New("resting after failing")

// The provider clients use the default transport. No answer may fill the gate's memory, so it is bounded there.
func init() { http.DefaultTransport = boundedAnswers{http.DefaultTransport} }

type boundedAnswers struct{ http.RoundTripper }

func (b boundedAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := b.RoundTripper.RoundTrip(r)
	if err == nil {
		res.Body = &boundedBody{ReadCloser: res.Body, left: maxAnswer}
	}
	return res, err
}

type boundedBody struct {
	io.ReadCloser
	left int
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, fmt.Errorf("the answer is larger than %d bytes", maxAnswer)
	}
	n, err := b.ReadCloser.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}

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
	good      time.Time     // its last good answer
	bad       bool          // it has given none since something went wrong
	foreign   bool          // what went wrong: it serves another genesis
	oddAt     time.Time     // when it last answered differently from all the others, and about what
	odd       string
	splitAt   time.Time // when it and another one answered differently and nobody could say which of them is wrong, and about what
	split     string
	lastErr   string
	errAt     time.Time
}

// failed keeps what went wrong last. The caller holds mu.
func (p *provider) failed(err error) {
	p.lastErr, p.errAt, p.foreign = ethrpc.BoundRedacted(err.Error(), 200), time.Now(), errors.Is(err, ethrpc.ErrGenesisMismatch)
}

// isAnswer: the provider did its work; the chain refused the call, or has no such thing.
func isAnswer(err error) bool {
	return err == nil || errors.Is(err, ethereum.NotFound) || asRevert(err) != nil
}

// chain is one target chain.
type chain struct {
	id      int64
	nonces  string // the folder of what finalNonce has seen
	genesis common.Hash
	depth   uint64 // how far below the head "latest" is read
	hosts   []string
	reader  *ethrpc.AgreeingReader // used for its providers, whose chain ids it has checked

	maxLag, restBase, restMax, retryWait, recheck, oddFor time.Duration
	maxLogs                                               uint64
	fees                                                  *feeRule // nil: not known how this chain charges

	mu    sync.Mutex
	known map[string]*provider
	spent map[common.Address]*spentNonces
	reads chan struct{}
	met   metBlock  // the last final block that two providers agreed on
	metAt time.Time // when one was last looked for

	vouching sync.Mutex // one asks, the others wait for its answer
	voucher  string     // the provider that showed the pinned block 0
	vouched  *types.Header
	vouchAt  time.Time
}

func openChain(ctx context.Context, id int64, cc ChainConfig, folder string) (*chain, error) {
	r, err := ethrpc.NewAgreeingReader(ctx, id, cc.RPCs, 0)
	if err != nil {
		return nil, err
	}
	c := &chain{id: id, nonces: folder, genesis: cc.Genesis, depth: ethrpc.RecentStateDepthFor(id), hosts: ethrpc.ProviderHosts(cc.RPCs), reader: r,
		maxLag: defaultMaxLag, restBase: defaultRestBase, restMax: defaultRestMax, retryWait: defaultRetryWait, recheck: defaultRecheck, oddFor: defaultOddFor, maxLogs: defaultMaxLogs,
		fees: feeRules[id], known: map[string]*provider{}, spent: map[common.Address]*spentNonces{}, reads: make(chan struct{}, maxReads)}
	if b, err := os.ReadFile(c.metFile()); err != nil || json.Unmarshal(b, &c.met) != nil || c.met.Genesis != c.genesis || c.met.Sum != c.met.sum() {
		c.met = metBlock{}
	}
	if f := cc.Final; f != nil && f.Number > c.met.Number {
		c.met = metBlock{Genesis: c.genesis, Number: f.Number, Hash: f.Hash} // the file follows with the next one that two agree on
	}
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
// block 0. One that has pruned it is tied to the pinned chain by a block it shares with a provider that does show block 0, or,
// while no such provider answers, by the last final block that two providers of the pinned chain agreed on (kept on the disk);
// from then on it must keep serving the block it was tied by, which moves up with the chain.
func (c *chain) pinned(ctx context.Context, host string, p *provider, cl *ethclient.Client) error {
	p.mu.Lock()
	fresh, tie := time.Since(p.pinnedAt) < c.recheck, p.tie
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
		c.vouching.Lock()
		if c.voucher == host {
			c.vouched = nil
		}
		c.vouching.Unlock()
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

// metBlock is a final block of the chain with this block 0. A file with it that is lost costs nothing while a provider shows block 0.
type metBlock struct {
	Genesis common.Hash `json:"genesis"`
	Number  uint64      `json:"number"`
	Hash    common.Hash `json:"hash"`
	Sum     common.Hash `json:"sum"` // of the others: a damaged file must not turn honest providers away
}

func (m metBlock) sum() common.Hash {
	return crypto.Keccak256Hash(m.Genesis[:], new(big.Int).SetUint64(m.Number).Bytes(), m.Hash[:])
}

// metEvery is how often the block that is kept moves up. Providers that keep little history must still have it after a pause.
const metEvery = 10 * time.Minute

func (c *chain) metFile() string { return filepath.Join(c.nonces, fmt.Sprintf("met-%d.json", c.id)) }

// meet keeps a block that two providers call final and agree on.
func (c *chain) meet(h *types.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h.Number.Uint64() <= c.met.Number {
		return
	}
	c.met, c.metAt = metBlock{Genesis: c.genesis, Number: h.Number.Uint64(), Hash: h.Hash()}, time.Now()
	c.met.Sum = c.met.sum()
	if b, err := json.Marshal(c.met); err == nil && os.MkdirAll(c.nonces, 0o700) == nil {
		_ = writeFile(c.metFile(), b)
	}
}

// vouch is a block of a provider that shows the pinned block 0, and its name. One answer serves all who need it for a while: such
// providers are few, and a public one that is asked for each of the others at each try refuses to answer at all. Block 0 is public, so
// showing it is not enough: one that does not show the last final block that two agreed on speaks for nobody.
func (c *chain) vouch(ctx context.Context, not string) (*types.Header, string) {
	c.vouching.Lock()
	defer c.vouching.Unlock()
	if c.vouched != nil && time.Since(c.vouchAt) < c.recheck {
		return c.vouched, c.voucher
	}
	c.vouched = nil
	c.mu.Lock()
	met := c.met
	c.mu.Unlock()
	for _, l := range c.reader.Locators() {
		if l.Host == not {
			continue
		}
		p := c.provider(l.Host)
		p.mu.Lock()
		shown, resting := p.tie == nil && time.Since(p.pinnedAt) < c.recheck, time.Now().Before(p.restUntil)
		p.mu.Unlock()
		if resting {
			continue
		}
		if !shown {
			if zero, err := l.Client.HeaderByNumber(ctx, new(big.Int)); err != nil || zero.Hash() != c.genesis {
				continue
			}
		}
		if met.Number > 0 {
			if h, err := l.Client.HeaderByNumber(ctx, new(big.Int).SetUint64(met.Number)); err != nil || h.Hash() != met.Hash {
				continue
			}
		}
		if h, err := deep(ctx, l.Client); err == nil {
			c.vouched, c.voucher, c.vouchAt = h, l.Host, time.Now()
			return h, l.Host
		}
	}
	return nil, ""
}

// tied finds a block that the provider shares with the pinned chain. The last final block that two providers agreed on comes first: it needs
// nobody's word. Block 0 and that block are public, so a provider of another chain can show both, vouch, and turn the honest ones away.
func (c *chain) tied(ctx context.Context, host string, cl *ethclient.Client) (*types.Header, error) {
	c.mu.Lock()
	met := c.met
	c.mu.Unlock()
	none := errors.New("it does not show block 0, and no other provider that does answers now")
	if met.Number > 0 {
		ours, err := cl.HeaderByNumber(ctx, new(big.Int).SetUint64(met.Number))
		if err == nil && ours.Hash() != met.Hash {
			return nil, fmt.Errorf("%w: chain %d provider %s serves %s as block %d, which was final as %s", ethrpc.ErrGenesisMismatch, c.id, host, ours.Hash(), met.Number, met.Hash)
		}
		if err == nil {
			return ours, nil
		}
		none = fmt.Errorf("it does not show block 0, no other provider that does answers now, and block %d, known to be final, it does not show either: %w", met.Number, err)
	}
	theirs, by := c.vouch(ctx, host)
	if theirs == nil {
		return nil, none
	}
	ours, err := cl.HeaderByNumber(ctx, theirs.Number)
	if err != nil {
		return nil, fmt.Errorf("it does not show block 0, nor block %s to compare: %w", theirs.Number, err)
	}
	if ours.Hash() != theirs.Hash() {
		return nil, fmt.Errorf("%w: chain %d provider %s serves %s as block %s, %s serves %s", ethrpc.ErrGenesisMismatch, c.id, host,
			ours.Hash(), theirs.Number, by, theirs.Hash())
	}
	return ours, nil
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
			if ctx.Err() == nil {
				c.rate(p, why, err, cctx.Err() != nil)
			}
		}(i, l)
	}
	wg.Wait()
	return out
}

// rate keeps what a provider did. One that could not answer a whole read just now rests; one that could ends its rest. A
// log query or a transaction it refuses says nothing about its other answers, so that is only kept as its last error.
func (c *chain) rate(p *provider, why purpose, err error, late bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ok := isAnswer(err)
	switch {
	case ok:
		p.good = time.Now()
	case why != forSends || !isSendAnswer(err):
		p.failed(err)
	}
	if why != forReads && why != forHeads {
		return
	}
	p.bad = !ok
	if err == nil || !(late || ethrpc.IsTransient(err)) {
		p.restFor, p.restUntil, p.reason = 0, time.Time{}, ""
		return
	}
	p.restFor = min(max(c.restBase, 2*p.restFor), c.restMax)
	p.restUntil, p.reason = time.Now().Add(p.restFor), ethrpc.BoundRedacted(err.Error(), 200)
}

// isSendAnswer: the node looked at the transaction and said no, or has it already.
func isSendAnswer(err error) bool {
	s := strings.ToLower(err.Error())
	return isDefinitiveRejection(s) || strings.Contains(s, "already known") || strings.Contains(s, "underpriced") || strings.Contains(s, "nonce too low")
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

// agreed is the one answer of at least two providers, none of whom gives another. fact is what has to be equal. When one
// alone differs from two or more, it is named.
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
			if odd := oddOne(rs, fact); odd != "" {
				err := fmt.Errorf("%w: chain %d %s: %s answers differently from the others", ethrpc.ErrProvidersDisagree, c.id, what, odd)
				p := c.provider(odd)
				p.mu.Lock()
				p.failed(err)
				p.oddAt, p.odd = p.errAt, p.lastErr // its next answer may be a good one and proves nothing
				p.mu.Unlock()
				return none, err
			}
			err := fmt.Errorf("%w: chain %d %s: %s and %s answer differently", ethrpc.ErrProvidersDisagree, c.id, what, first.host, rs[i].host)
			for _, h := range []string{first.host, rs[i].host} {
				p := c.provider(h)
				p.mu.Lock()
				p.splitAt, p.split = time.Now(), ethrpc.BoundRedacted(err.Error(), 200)
				p.mu.Unlock()
			}
			return none, err
		}
	}
	if n < ethrpc.MinAgreeingProviders {
		return none, tooFew(c, what, n, rs)
	}
	return first.val, nil
}

// oddOne is the one provider whose answer differs from all the others', which are equal; "" when it is not that clear.
func oddOne[T any](rs []reply[T], fact func(T) string) string {
	hosts := map[string][]string{}
	for _, r := range rs {
		if r.err == nil {
			f := fact(r.val)
			hosts[f] = append(hosts[f], r.host)
		}
	}
	odd := ""
	for _, h := range hosts {
		if len(h) == 1 {
			if odd != "" {
				return ""
			}
			odd = h[0]
		}
	}
	if len(hosts) != 2 {
		return ""
	}
	return odd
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
		h, err := cl.HeaderByNumber(ctx, big.NewInt(int64(tag)))
		if err == nil && h.Time > uint64(time.Now().Add(maxFuture).Unix()) {
			return nil, fmt.Errorf("its block %s is dated %s, which is in the future", h.Number, time.Unix(int64(min(h.Time, 1<<40)), 0).UTC().Format(time.RFC3339))
		}
		return h, err
	}
}

// latest is the newest block two providers have reached, less depth, held by all that answer. It notes who is behind.
func (c *chain) latest(ctx context.Context) (*types.Header, error) {
	h, err := c.newest(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	due := time.Since(c.metAt) >= metEvery
	if due {
		c.metAt = time.Now()
	}
	c.mu.Unlock()
	if due {
		if _, err := c.finalized(ctx); err != nil { // else it is kept
			c.mu.Lock()
			c.metAt = time.Now().Add(time.Minute - metEvery)
			c.mu.Unlock()
		}
	}
	return h, nil
}

func (c *chain) newest(ctx context.Context) (*types.Header, error) {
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
	h, err := c.headerAt(ctx, ref.Number.Uint64())
	if err == nil {
		c.meet(h)
	}
	return h, err
}

// nonceAt is how many nonces of a key were spent at a block.
type nonceAt struct {
	Number uint64      `json:"number"`
	Hash   common.Hash `json:"hash"`
	Spent  uint64      `json:"spent"`
}

// spentNonces is what finalNonce knows of a key: how many are spent for good, and the blocks that are not final yet.
type spentNonces struct {
	Final uint64    `json:"final"`
	Seen  []nonceAt `json:"seen"`
}

// finalNonce is how many of a key's nonces are spent in a final block, as far as this process has seen: too low rather than
// too high. It does not read the state at the final block, because nodes that keep only recent state do not have it (on a
// rollup that block is hundreds or thousands of blocks old). It keeps recent blocks with the count there; once such a block is
// final, so is the count. So the first answer above zero may take as long as a block takes to become final. What it has seen is
// kept on the disk, so that restarts do not begin that time again. A block in that file counts only if the chain still has it, so a
// file that is lost, old or could not be written costs time and nothing else.
// One caller at a time for each key.
func (c *chain) finalNonce(ctx context.Context, a common.Address) (uint64, error) {
	h, err := c.latest(ctx)
	if err != nil {
		return 0, err
	}
	s, err := c.agreedState(ctx, "eth_getTransactionCount", []interface{}{a}, h.Hash())
	if err != nil {
		return 0, err
	}
	spent, err := hexutil.DecodeUint64(s)
	if err != nil {
		return 0, err
	}
	fin, err := c.finalized(ctx)
	if err != nil {
		return 0, err
	}
	file := filepath.Join(c.nonces, fmt.Sprintf("%d-%s.json", c.id, strings.ToLower(a.Hex())))
	c.mu.Lock()
	k := c.spent[a]
	c.mu.Unlock()
	if k == nil {
		k = new(spentNonces)
		if b, err := os.ReadFile(file); err == nil && json.Unmarshal(b, k) != nil {
			k = new(spentNonces)
		}
	}
	n := spentNonces{k.Final, append([]nonceAt(nil), k.Seen...)}
	if l := len(n.Seen); spent > n.Final && (l == 0 || n.Seen[l-1].Spent != spent) {
		n.Seen = append(n.Seen, nonceAt{h.Number.Uint64(), h.Hash(), spent})
	}
	for len(n.Seen) > 0 && n.Seen[0].Number <= fin.Number.Uint64() {
		at, err := c.headerAt(ctx, n.Seen[0].Number)
		if err != nil {
			return 0, err
		}
		if at.Hash() == n.Seen[0].Hash { // else a reorganisation dropped it
			n.Final = max(n.Final, n.Seen[0].Spent)
		}
		n.Seen = n.Seen[1:]
	}
	if n.Final != k.Final || !slices.Equal(n.Seen, k.Seen) {
		if b, err := json.Marshal(n); err == nil && os.MkdirAll(c.nonces, 0o700) == nil {
			_ = writeFile(file, b)
		}
	}
	c.mu.Lock()
	c.spent[a] = &n
	c.mu.Unlock()
	return n.Final, nil
}

// receipt is a transaction's receipt when two providers give the same one. It is not found only when every provider that
// answers (two at least) has none: one that has it, or one that lost it, is never enough to say "it did not run".
func (c *chain) receipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	r, _, err := c.receiptAndCost(ctx, h)
	return r, err
}

// receiptAndCost is the receipt and what its transaction cost; or why that cannot be said, which is no error.
func (c *chain) receiptAndCost(ctx context.Context, h common.Hash) (*types.Receipt, Cost, error) {
	type answer struct {
		receipt string // "" when it has none
		price   feeFields
	}
	rs := ask(ctx, c, forReads, providerBound, func(cctx context.Context, cl *ethclient.Client) (a answer, err error) {
		var raw json.RawMessage
		if err := cl.Client().CallContext(cctx, &raw, "eth_getTransactionReceipt", h); err != nil || string(raw) == "null" {
			return a, err
		}
		r := new(types.Receipt)
		if err := json.Unmarshal(raw, r); err != nil {
			return a, err
		}
		if r.TxHash != h {
			return a, errors.New("it serves another transaction's receipt")
		}
		_ = json.Unmarshal(raw, &a.price) // what cannot be read counts as left out
		r.EffectiveGasPrice = nil         // not every provider gives it; the fee is judged by itself
		for _, l := range r.Logs {
			l.BlockTimestamp = 0
		}
		b, err := json.Marshal(r)
		a.receipt = string(b)
		return a, err
	})
	have, none := make([]reply[answer], 0, len(rs)), 0
	for _, r := range rs {
		if r.err == nil && r.val.receipt == "" {
			none++
			continue
		}
		have = append(have, r)
	}
	a, err := agreed(c, "receipt of "+h.Hex(), have, func(a answer) string { return a.receipt })
	if err == nil {
		r := new(types.Receipt)
		if err := json.Unmarshal([]byte(a.receipt), r); err != nil {
			return nil, Cost{}, err
		}
		prices := make([]feeFields, 0, len(have))
		for _, x := range have {
			if x.err == nil {
				prices = append(prices, x.val.price)
			}
		}
		return r, c.fees.cost(prices, r.GasUsed), nil
	}
	found := 0
	for _, r := range have {
		if r.err == nil {
			found++
		}
	}
	switch {
	case errors.Is(err, ethrpc.ErrProvidersDisagree):
		return nil, Cost{}, err
	case found > 0 && none > 0:
		return nil, Cost{}, fmt.Errorf("%w: chain %d receipt of %s: %d have it, %d do not", ethrpc.ErrProvidersDisagree, c.id, h, found, none)
	case none >= ethrpc.MinAgreeingProviders:
		return nil, Cost{}, ethereum.NotFound
	}
	return nil, Cost{}, tooFew(c, "receipt of "+h.Hex(), found+none, rs)
}

// feeRule is how a chain charges for a transaction, beyond gas used x effective gas price.
type feeRule struct{ l1Fee bool }

// feeRules are the chains whose charge is known. On Arbitrum the fee for L1 data is part of the gas used; the OP stack takes it
// beside that and puts it in the receipt.
var feeRules = map[int64]*feeRule{11155111: {}, 84532: {l1Fee: true}, 421614: {}, 2017: {}, 31337: {}}

// feeFields are the members of a raw receipt that say what was paid. They are the node's account of what it took, so the rules
// of each chain (Arbitrum takes no tip) are in them; no hash covers them, so two providers must give the same.
type feeFields struct {
	Price      *hexutil.Big `json:"effectiveGasPrice"`
	L1         *hexutil.Big `json:"l1Fee"`
	OpScalar   *hexutil.Big `json:"operatorFeeScalar"`
	OpConstant *hexutil.Big `json:"operatorFeeConstant"`
}

func (f *feeRule) cost(prices []feeFields, gasUsed uint64) (first Cost) {
	if f == nil {
		return Cost{Unknown: "it is not known how this chain charges"}
	}
	n := 0
	for _, p := range prices {
		if charged(p.OpScalar) || charged(p.OpConstant) {
			return Cost{Unknown: "the chain takes an operator fee, which this gate cannot count"}
		}
		if !f.l1Fee && charged(p.L1) {
			return Cost{Unknown: "a provider names a fee for L1 data, which this chain is not known to take"}
		}
		if !charged(p.Price) || (f.l1Fee && p.L1 == nil) {
			continue // left out
		}
		l1 := new(big.Int)
		if f.l1Fee {
			l1 = p.L1.ToInt()
		}
		sum := new(big.Int).Mul(p.Price.ToInt(), new(big.Int).SetUint64(gasUsed))
		c := Cost{FeeWei: sum.Add(sum, l1).String(), GasPriceWei: p.Price.ToInt().String(), L1FeeWei: l1.String()}
		if n++; n == 1 {
			first = c
		} else if first != c {
			return Cost{Unknown: "providers disagree about what was paid"}
		}
	}
	if n < ethrpc.MinAgreeingProviders {
		return Cost{Unknown: fmt.Sprintf("%d of %d providers say what it cost; two are needed", n, len(prices))}
	}
	return first
}

func charged(v *hexutil.Big) bool { return v != nil && v.ToInt().Sign() > 0 }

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

// estimate is eth_estimateGas at each provider's own latest block: not all take a block's hash there, and nodes search with different tolerances,
// so equal answers cannot be asked for. It is the highest of at least two that lie within a factor of two. Only a price rests on it, never a send.
func (c *chain) estimate(ctx context.Context, params []json.RawMessage) (hexutil.Uint64, error) {
	args := make([]interface{}, len(params))
	for i := range params {
		args[i] = params[i]
	}
	type result struct {
		gas    uint64
		revert *RevertError
	}
	rs := ask(ctx, c, forReads, providerBound, func(cctx context.Context, cl *ethclient.Client) (result, error) {
		var res hexutil.Uint64
		err := cl.Client().CallContext(cctx, &res, "eth_estimateGas", args...)
		if rv := asRevert(err); rv != nil {
			return result{revert: rv}, nil
		}
		return result{gas: uint64(res)}, err
	})
	var low, high uint64
	var revert *RevertError
	n, runs := 0, 0
	for _, r := range rs {
		if r.err != nil {
			continue
		}
		if n++; r.val.revert != nil {
			revert = r.val.revert
			continue
		}
		if runs++; runs == 1 || r.val.gas < low {
			low = r.val.gas
		}
		high = max(high, r.val.gas)
	}
	switch {
	case n < ethrpc.MinAgreeingProviders:
		return 0, tooFew(c, "eth_estimateGas", n, rs)
	case runs == 0:
		return 0, revert
	case runs < n || low == 0 || high/2 > low:
		return 0, fmt.Errorf("%w: chain %d eth_estimateGas: %d of %d say that it runs, with %d to %d gas", ethrpc.ErrProvidersDisagree, c.id, runs, n, low, high)
	}
	return hexutil.Uint64(high), nil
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
	State        string `json:"state"` // good, behind, failing, resting, another genesis, or never answered
	Head         uint64 `json:"head,omitempty"`
	BehindSec    int64  `json:"behindSeconds,omitempty"`
	RestingUntil string `json:"restingUntil,omitempty"`
	Reason       string `json:"reason,omitempty"`
	LastGood     string `json:"lastGood,omitempty"`
	LastError    string `json:"lastError,omitempty"` // stays after it recovered
	LastErrorAt  string `json:"lastErrorAt,omitempty"`
	// Disagrees is about what this provider and another one answered differently just now, while nobody could say which of them is wrong. It says nothing
	// against this one, so its state stays what it is; but no read is answered meanwhile.
	Disagrees string `json:"disagrees,omitempty"`
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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
		v := providerHealth{Host: h, State: "good", Head: p.head, BehindSec: int64(p.behind.Seconds()), Reason: p.reason,
			LastGood: stamp(p.good), LastError: p.lastErr, LastErrorAt: stamp(p.errAt)}
		switch {
		case !asked[h]:
			v.State = "never answered"
		case p.bad && p.foreign:
			v.State, v.Reason = "another genesis", p.lastErr
		case p.restFor > 0:
			v.State, v.RestingUntil = "resting", stamp(p.restUntil)
		case p.bad:
			v.State, v.Reason = "failing", p.lastErr
		case time.Since(p.oddAt) < c.oddFor:
			v.State, v.Reason = "failing", p.odd
		case p.behind > 0:
			v.State = "behind"
		}
		if time.Since(p.splitAt) < c.oddFor {
			v.Disagrees = p.split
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
	if block != nil && block.Cmp(finalBlock) == 0 {
		return b.finalNonce(ctx, a)
	}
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
