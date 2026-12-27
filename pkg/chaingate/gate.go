// Package chaingate is the one door between CERTEN's programs and the target chains. Reads are answered only when two
// providers agree. Sends are orders with a name: asking twice sends once, through crashes, stuck fees and reorganisations.
// It holds the sending keys; nothing else signs.
package chaingate

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/pkg/strictjson"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Config is the gate's settings file. It holds paths of keys and tokens, never their contents.
type Config struct {
	Listen   string                `json:"listen"`   // a loopback address
	StateDir string                `json:"stateDir"` // orders, sender records, stop-new
	Chains   map[int64]ChainConfig `json:"chains"`
	Jobs     map[string]JobConfig  `json:"jobs"`
}

// ChainConfig is one target chain.
type ChainConfig struct {
	RPCs       []string    `json:"rpcs"`       // at least two hosts; with two, one bad one stops the chain until it recovers
	Genesis    common.Hash `json:"genesis"`    // hash of block 0: a provider of any other chain is refused, at the start and later
	Final      *FinalBlock `json:"final"`      // a final block of that chain, if given: most public providers no longer show block 0, and few that do answer
	MaxGwei    float64     `json:"maxGwei"`    // most this gate pays per gas
	MaxCostUSD float64     `json:"maxCostUsd"` // most one transaction may cost at worst, without a rollup's fee for L1 data
	NativeUSD  float64     `json:"nativeUsd"`  // price of the native token used for that
	MaxTxGas   uint64      `json:"maxTxGas"`   // default 16,777,216
}

// FinalBlock is a block known to be final, from a source that is trusted as the block 0 above is.
type FinalBlock struct {
	Number uint64      `json:"number"`
	Hash   common.Hash `json:"hash"`
}

// JobConfig is one sending key and who may use it.
type JobConfig struct {
	Keystore     string  `json:"keystore"`
	PasswordFile string  `json:"passwordFile"`
	TokenFile    string  `json:"tokenFile"` // the caller's token for this job
	Chains       []int64 `json:"chains"`    // default: every chain
	NeverStop    bool    `json:"neverStop"` // taken even while stop-new is there (light-client upkeep)
}

const (
	maxAhead        = 8 * 24 * time.Hour // how long an order may live
	maxData         = 128<<10 - 512      // nodes take no transaction above 128 KB; the rest of it needs some of that
	defaultMaxTxGas = 16_777_216
)

// ReadConfig reads and checks a settings file. Unknown fields are refused: a misspelled limit must not be no limit.
func ReadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := new(Config)
	if err := strictjson.Decode(f, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.check()
}

func (c *Config) check() error {
	if c.StateDir == "" || len(c.Chains) == 0 {
		return errors.New("stateDir and chains are required")
	}
	for id, ch := range c.Chains {
		if len(ethrpc.ProviderHosts(ch.RPCs)) < ethrpc.MinAgreeingProviders {
			return fmt.Errorf("chain %d: rpcs needs %d different hosts", id, ethrpc.MinAgreeingProviders)
		}
		if ch.Final != nil && (ch.Final.Number == 0 || ch.Final.Hash == (common.Hash{})) {
			return fmt.Errorf("chain %d: final needs the number and the hash of a block after block 0", id)
		}
		if ch.Genesis == (common.Hash{}) {
			return fmt.Errorf("chain %d: genesis, the hash of its block 0, must be set", id)
		}
		// Compared as the whole numbers the limits are kept in: a price too small to count would divide by zero.
		if ch.MaxGwei*1e9 < 1 || ch.MaxCostUSD*1e6 < 1 || ch.NativeUSD*1e6 < 1 {
			return fmt.Errorf("chain %d: maxGwei, maxCostUsd and nativeUsd must be set", id)
		}
	}
	for name, j := range c.Jobs {
		if j.Keystore == "" || j.PasswordFile == "" || j.TokenFile == "" {
			return fmt.Errorf("job %s: keystore, passwordFile and tokenFile are required", name)
		}
		for _, id := range j.Chains {
			if _, ok := c.Chains[id]; !ok {
				return fmt.Errorf("job %s names chain %d, which is not configured", name, id)
			}
		}
	}
	return nil
}

// Gate is a running gate.
type Gate struct {
	stateDir string
	chains   map[int64]*chain
	workers  map[int64]map[string]*worker
	orders   *orderStore
	tokens   map[string]string
	never    map[string]bool
	lock     *os.File
	logf     func(string, ...interface{})
}

func readLine(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return s, nil
}

// Open takes the state folder for this process, reads keys and orders, and checks every provider.
func Open(ctx context.Context, c *Config) (*Gate, error) {
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	lock, err := lockFile(filepath.Join(c.StateDir, "gate.lock"))
	if err != nil {
		return nil, fmt.Errorf("another gate uses %s: %w", c.StateDir, err)
	}
	g := &Gate{stateDir: c.StateDir, chains: map[int64]*chain{}, workers: map[int64]map[string]*worker{}, tokens: map[string]string{},
		never: map[string]bool{}, lock: lock,
		logf: func(f string, a ...interface{}) { log.Print(ethrpc.RedactText(fmt.Sprintf(f, a...))) }}
	if err := g.open(ctx, c); err != nil {
		_ = unlock(lock)
		return nil, err
	}
	return g, nil
}

func (g *Gate) open(ctx context.Context, c *Config) (err error) {
	if g.orders, err = openOrders(filepath.Join(c.StateDir, "orders")); err != nil {
		return err
	}
	for id, cc := range c.Chains {
		if g.chains[id], err = openChain(ctx, id, cc, filepath.Join(c.StateDir, "nonces")); err != nil {
			return fmt.Errorf("chain %d: %w", id, err)
		}
		g.workers[id] = map[string]*worker{}
	}
	keys, tokens := map[common.Address]string{}, map[string]string{}
	for name, j := range c.Jobs {
		if err := g.openJob(c, name, j, keys, tokens); err != nil {
			return fmt.Errorf("job %s: %w", name, err)
		}
	}
	for _, o := range g.orders.list((*Order).open) { // an open order nobody serves must be noticed, not kept quiet
		w := g.workers[o.Chain][o.Job]
		if w == nil {
			return fmt.Errorf("order %s is open, but job %s on chain %d is not configured", o.ID, o.Job, o.Chain)
		}
		if len(o.Tries) > 0 && o.From != w.from { // with another key it could run a second time
			return fmt.Errorf("order %s was signed by %s, but job %s now has the key of %s: bring the old key back until it has ended",
				o.ID, o.From, o.Job, w.from)
		}
	}
	return nil
}

func (g *Gate) openJob(c *Config, name string, j JobConfig, keys map[common.Address]string, tokens map[string]string) error {
	token, err := readLine(j.TokenFile)
	if err != nil {
		return err
	}
	if len(token) < 32 {
		return errors.New("the token is shorter than 32 characters")
	}
	if other := tokens[token]; other != "" {
		return fmt.Errorf("it has the same token as job %s", other)
	}
	tokens[token], g.tokens[name], g.never[name] = name, token, j.NeverStop
	pass, err := readLine(j.PasswordFile)
	if err != nil {
		return err
	}
	blob, err := os.ReadFile(j.Keystore)
	if err != nil {
		return err
	}
	key, err := keystore.DecryptKey(blob, pass)
	if err != nil {
		return errors.New("the key does not open with its password")
	}
	from := crypto.PubkeyToAddress(key.PrivateKey.PublicKey)
	if other := keys[from]; other != "" { // two records of one nonce sequence would overwrite each other
		return fmt.Errorf("it has the same key as job %s", other)
	}
	keys[from] = name
	ids := j.Chains
	if len(ids) == 0 {
		for id := range c.Chains {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		cc, ch := c.Chains[id], g.chains[id]
		path := filepath.Join(c.StateDir, "sent", fmt.Sprintf("%d-%s.json", id, strings.ToLower(from.Hex())))
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			// Made here, before this key's first order: if it is missing later, it was lost.
			if used := g.orders.list(func(o *Order) bool { return o.Chain == id && o.From == from }); len(used) > 0 {
				return fmt.Errorf("the record of what %s sent on chain %d is gone (%s), but %d orders used it", from, id, path, len(used))
			}
			if err := saveOutbox(path, nil); err != nil {
				return err
			}
		}
		box, err := openTxOutbox(path)
		if err != nil {
			return err
		}
		box.logf = g.logf
		signer := types.LatestSignerForChainID(big.NewInt(id))
		maxWei, _ := new(big.Float).Mul(big.NewFloat(cc.MaxGwei), big.NewFloat(1e9)).Int(nil)
		gas := cc.MaxTxGas
		if gas == 0 {
			gas = defaultMaxTxGas
		}
		w := &worker{chain: ch, job: name, from: from, orders: g.orders, maxTxGas: gas, logf: g.logf,
			wake: make(chan struct{}, 1), every: 5 * time.Second, missing: map[string]time.Time{}, spent: map[string]time.Time{},
			paused: map[string]pause{}, maxPause: defaultMaxPause,
			stuck: 15 * time.Minute, called: map[string]time.Time{}}
		w.sender = &txSender{client: backend{ch}, from: from, chainID: big.NewInt(id), outbox: box, logf: g.logf,
			sign: func(tx *types.Transaction) (*types.Transaction, error) {
				signed, err := types.SignTx(tx, signer, key.PrivateKey)
				if err == nil {
					err = w.note(signed)
				}
				return signed, err
			},
			ceiling:    w.affordable(newCeiling(maxWei, int64(cc.NativeUSD*1e6), int64(cc.MaxCostUSD*1e6))),
			stuckAfter: defaultSenderStuckAfter, sendWait: defaultSenderSendWait, resumeWait: defaultSenderResumeWait, poll: defaultSenderPoll}
		w.sender.over = func(key string) bool {
			o := g.orders.get(key)
			if o == nil || w.ended(o) == "" {
				return false
			}
			if err := w.seal(o, time.Now()); err != nil { // no fee is raised all the same, and the next pass seals it
				g.logf("chain %d %s: order %s has ended, which could not be written down: %v", id, name, o.ID, err)
			}
			return true
		}
		g.workers[id][name] = w
	}
	return nil
}

// Run works until ctx ends, then frees the state folder. A send under way is recorded and goes on at the next start.
func (g *Gate) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, jobs := range g.workers {
		for _, w := range jobs {
			wg.Add(1)
			go func() { defer wg.Done(); w.run(ctx) }()
		}
	}
	<-ctx.Done()
	wg.Wait()
	_ = unlock(g.lock)
}

// RefusedError is an order the gate does not take, with a name for it.
type RefusedError struct{ Code, Reason string }

func (e *RefusedError) Error() string { return e.Code + ": " + e.Reason }

var orderID = regexp.MustCompile(`\A[A-Za-z0-9:._-]{1,200}\z`)

// stopped: the file stop-new is there. One that cannot be looked at counts as there.
func (g *Gate) stopped() bool {
	_, err := os.Stat(filepath.Join(g.stateDir, "stop-new"))
	return !errors.Is(err, os.ErrNotExist)
}

// Place takes an order, or returns the one its ID already names. An order that ended without being sent is taken again.
func (g *Gate) Place(o *Order) (*Order, error) {
	if !orderID.MatchString(o.ID) {
		return nil, &RefusedError{"BAD_ID", "an id is 1 to 200 of A-Z a-z 0-9 : . _ -"}
	}
	w := g.workers[o.Chain][o.Job]
	if w == nil {
		return nil, &RefusedError{"UNKNOWN_CHAIN_OR_JOB", fmt.Sprintf("job %q does not send on chain %d", o.Job, o.Chain)}
	}
	s := g.orders
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.byKey[o.key()]
	if old != nil {
		if !old.samePayload(o) {
			return nil, &RefusedError{"ID_USED", "this id already names another transaction"}
		}
		if old.State != Failed {
			return old.clone(), nil
		}
		if len(old.Tries) > 0 && old.From != w.from {
			return nil, &RefusedError{"OTHER_KEY", "it was signed with another key before and could run twice"}
		}
	}
	if g.stopped() && !g.never[o.Job] {
		return nil, &RefusedError{"STOPPED", "new orders are stopped; open ones are being finished"}
	}
	now := time.Now()
	if o.NotAfter <= now.Unix() || o.NotAfter > now.Add(maxAhead).Unix() {
		return nil, &RefusedError{"BAD_END", "notAfter must be in the next eight days"}
	}
	if len(o.Data) > maxData {
		return nil, &RefusedError{"TOO_LARGE", fmt.Sprintf("the data is %d bytes; at most %d fit in a transaction", len(o.Data), maxData)}
	}
	n := &Order{ID: o.ID, Chain: o.Chain, Job: o.Job, To: o.To, Data: o.Data, GasFloor: o.GasFloor, GasCeiling: o.GasCeiling,
		NotAfter: o.NotAfter, State: Queued, Created: now.UTC()}
	if old != nil { // it ended without running as far as anybody knew; what was signed for it is not forgotten
		n.From, n.Tries = old.From, old.Tries
	}
	if err := s.write(n); err != nil {
		return nil, err
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
	return n.clone(), nil
}

// jobOf is the job whose token this is, or "".
func (g *Gate) jobOf(token string) string {
	found := ""
	for name, t := range g.tokens {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			found = name
		}
	}
	return found
}
