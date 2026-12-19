package chaingate

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// record is the sender's own record of an order: its newest transaction, or nil.
func (o *txOutbox) record(owner string) *outboxEntry {
	o.mu.Lock()
	defer o.mu.Unlock()
	var best *outboxEntry
	for _, e := range o.byN {
		if e.Owner == owner && (best == nil || e.Nonce > best.Nonce) {
			best = e
		}
	}
	if best == nil {
		return nil
	}
	cp := *best
	cp.Hashes = append([]string(nil), best.Hashes...)
	return &cp
}

// next is the first nonce above everything this sender has put on the chain.
func (o *txOutbox) next() uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	var n uint64
	for k := range o.byN {
		n = max(n, k+1)
	}
	return n
}

// reopen puts a transaction a reorganisation dropped back in flight: the same signed transaction at the same nonce, so it
// can still run at most once.
func (o *txOutbox) reopen(nonce uint64) {
	o.update(nonce, func(e *outboxEntry) {
		e.Resolved, e.ResolvedAt, e.Outcome, e.LastSent = false, time.Time{}, "", time.Time{}
	})
}

// PriceRefusedError: the network asks more than this gate will pay. The order waits.
type PriceRefusedError struct{ Reason string }

func (e *PriceRefusedError) Error() string { return "price: " + e.Reason }

// newCeiling refuses a network price above maxWei, and a transaction whose worst case (all its gas at the bid) costs more
// than maxMicroUSD at usdMicro per native token. A bid above the limit is lowered to it while the network asks less.
func newCeiling(maxWei *big.Int, usdMicro, maxMicroUSD int64) feeCeiling {
	return func(network, bid *big.Int, gas uint64) (*big.Int, error) {
		limit := new(big.Int).Set(maxWei)
		if gas > 0 { // wei per gas = maxMicroUSD * 1e18 / usdMicro / gas
			w := new(big.Int).Mul(big.NewInt(maxMicroUSD), big.NewInt(1e18))
			w.Quo(w, big.NewInt(usdMicro)).Quo(w, new(big.Int).SetUint64(gas))
			if w.Cmp(limit) < 0 {
				limit = w
			}
		}
		if network.Cmp(limit) > 0 {
			return nil, &PriceRefusedError{Reason: fmt.Sprintf("the network asks more than the limit of %s wei per gas for %d gas", limit, gas)}
		}
		if bid.Cmp(limit) > 0 {
			return limit, nil
		}
		return bid, nil
	}
}

// worker sends one job's orders on one chain with one key, one at a time.
type worker struct {
	chain    *chain
	job      string
	from     common.Address
	sender   *txSender
	orders   *orderStore
	maxTxGas uint64
	logf     func(string, ...interface{})
	wake     chan struct{}
	every    time.Duration
	missing  map[string]time.Time // mined order -> since when its receipt is cleanly not found
	spent    map[string]time.Time // queued order -> since when a nonce it was signed for is spent and none of its receipts exist
	signing  string               // the order a first transaction is being signed for

	mu      sync.Mutex
	balance *big.Int
	lastErr string
}

func (w *worker) mine(s State) func(*Order) bool {
	return func(o *Order) bool { return o.Chain == w.chain.id && o.Job == w.job && o.State == s }
}

func (w *worker) run(ctx context.Context) {
	for {
		err := w.pass(ctx)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		w.mu.Lock()
		changed := w.lastErr != msg
		w.lastErr = msg
		w.mu.Unlock()
		if changed && err != nil {
			w.logf("chain %d %s: %v", w.chain.id, w.job, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-time.After(w.every):
		}
	}
}

// pass moves every open order as far as the chain allows. Orders in flight come first: nothing new is sent behind them.
func (w *worker) pass(ctx context.Context) error {
	if bal, err := w.balanceNow(ctx); err == nil {
		w.mu.Lock()
		w.balance = bal
		w.mu.Unlock()
	}
	inFlight := w.sender.Resume(ctx)
	if err := w.settle(); err != nil {
		return err
	}
	if err := w.confirm(ctx); err != nil {
		return err
	}
	if inFlight != nil {
		return inFlight
	}
	for _, o := range w.orders.list(w.mine(Queued)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(w.sender.outbox.entries()) > 0 { // a reorganisation reopened one, or the last send has no result yet
			return nil
		}
		if err := w.send(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

func (w *worker) balanceNow(ctx context.Context) (*big.Int, error) {
	h, err := w.chain.latest(ctx)
	if err != nil {
		return nil, err
	}
	s, err := w.chain.agreedState(ctx, "eth_getBalance", []interface{}{w.from}, h.Hash())
	if err != nil {
		return nil, err
	}
	b, ok := new(big.Int).SetString(s, 0)
	if !ok {
		return nil, fmt.Errorf("balance %q", s)
	}
	return b, nil
}

// recordKept is how long after its last change an order's missing record may be read as "nothing was sent". The sender
// keeps records for outboxRetention; past half of that a missing one proves nothing.
const recordKept = outboxRetention / 2

// settle compares every sent order with the sender's record, which is written before anything is broadcast.
func (w *worker) settle() error {
	for _, o := range w.orders.list(w.mine(Sent)) {
		rec := w.sender.outbox.record(o.key())
		// A record at another nonce belongs to an earlier try of this order: this try was never recorded, so never sent.
		if rec != nil && o.Nonce != nil && rec.Nonce != *o.Nonce {
			rec = nil
		}
		var err error
		switch {
		case rec == nil && o.Reason == recordGone: // for a person; marking it made it look freshly changed
		case rec == nil && time.Since(o.Updated) > recordKept:
			w.logf("order %s: %s", o.ID, recordGone)
			_, err = w.orders.change(o.key(), func(o *Order) { o.Reason = recordGone })
		case rec == nil:
			_, err = w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Queued, nil, "nothing had been sent" })
		case !rec.Resolved:
			// in flight: the next pass goes on with it
		case rec.Outcome == "consumed elsewhere":
			_, err = w.orders.change(o.key(), func(o *Order) {
				o.State, o.Nonce, o.Reason = Queued, nil, "its nonce was used by a transaction this gate did not send"
			})
		default:
			h, ok := strings.CutPrefix(rec.Outcome, "mined ")
			if !ok {
				return fmt.Errorf("order %s: the sender's record has the unknown outcome %q", o.ID, rec.Outcome)
			}
			_, err = w.orders.change(o.key(), func(o *Order) {
				o.State, o.Reason, o.TxHash = Mined, "", common.HexToHash(h)
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

const recordGone = "the sender's record is gone; a person must look at this key's transactions"

// confirm follows mined orders until their block is final, and notices when a reorganisation drops one.
func (w *worker) confirm(ctx context.Context) error {
	mined := w.orders.list(w.mine(Mined))
	if len(mined) == 0 {
		return nil
	}
	fin, err := w.chain.finalized(ctx)
	if err != nil {
		return err
	}
	for _, o := range mined {
		r, err := w.chain.receipt(ctx, o.TxHash)
		if errors.Is(err, ethereum.NotFound) {
			since, seen := w.missing[o.key()]
			if !seen {
				w.missing[o.key()] = time.Now()
			} else if time.Since(since) >= w.sender.spentGrace() {
				delete(w.missing, o.key())
				w.logf("chain %d %s: order %s left the chain with its block; its transaction goes out again", w.chain.id, w.job, o.ID)
				// The order first: "sent" with a record marked mined is settled again, so a stop between the two repeats this.
				if _, err := w.orders.change(o.key(), func(o *Order) {
					o.State, o.Reason, o.Success, o.Block, o.BlockID, o.GasUsed = Sent, "its block was dropped by a reorganisation", nil, 0, common.Hash{}, 0
				}); err != nil {
					return err
				}
				w.sender.outbox.reopen(*o.Nonce)
			}
			continue
		}
		delete(w.missing, o.key())
		if err != nil {
			return err
		}
		final := r.BlockNumber.Cmp(fin.Number) <= 0
		if !final && o.BlockID == r.BlockHash {
			continue
		}
		if _, err := w.orders.change(o.key(), func(o *Order) {
			ok := r.Status == 1
			o.Block, o.BlockID, o.GasUsed, o.Success = r.BlockNumber.Uint64(), r.BlockHash, r.GasUsed, &ok
			if final {
				o.State = Final
			}
		}); err != nil {
			return err
		}
	}
	return nil
}

// wait puts an order back in the queue with the reason it waits for.
func (w *worker) wait(o *Order, reason string) error {
	_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Queued, nil, reason })
	return err
}

// fail ends an order that never ran. If something signed for it was refused and kept by a provider, asking again finds it.
func (w *worker) fail(o *Order, reason string) error {
	_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Failed, nil, reason })
	return err
}

// note saves what was just signed in its order, before the transaction can leave this process. Its nonce finds the order of a
// replacement. An error means it is not broadcast.
func (w *worker) note(tx *types.Transaction) error {
	key := w.signing
	w.sender.outbox.mu.Lock()
	if e := w.sender.outbox.byN[tx.Nonce()]; e != nil && !e.Resolved {
		key = e.Owner
	}
	w.sender.outbox.mu.Unlock()
	_, err := w.orders.change(key, func(o *Order) { o.Tries = append(o.Tries, Try{tx.Nonce(), tx.Hash()}) })
	return err
}

// earlier looks for anything signed before for a queued order: on the chain, or still able to get there. A provider can keep
// a transaction it refused and use it later. go on is false while that is not settled.
func (w *worker) earlier(ctx context.Context, o *Order, nonce uint64) (goOn bool, err error) {
	if rec := w.sender.outbox.record(o.key()); rec != nil && rec.Outcome != "consumed elsewhere" {
		// The sender has it in flight or mined; the order's own state was not saved, or the record came back with a restart.
		_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Sent, &rec.Nonce, "" })
		return false, err
	}
	spent := false
	for _, t := range o.Tries {
		_, err := w.chain.receipt(ctx, t.Hash)
		if err == nil {
			delete(w.spent, o.key())
			w.logf("chain %d %s: order %s was mined as %s, which had been refused", w.chain.id, w.job, o.ID, t.Hash)
			_, err = w.orders.change(o.key(), func(o *Order) { o.State, o.Reason, o.Nonce, o.TxHash = Mined, "", &t.Nonce, t.Hash })
			return false, err
		}
		if !errors.Is(err, ethereum.NotFound) {
			return false, err
		}
		if t.Nonce > nonce { // it could still run after the new one
			_, err := w.orders.change(o.key(), func(o *Order) { o.Reason = signedAhead })
			return false, err
		}
		spent = spent || t.Nonce < nonce
	}
	// A transaction of this order at the nonce now used cannot run beside the new one. One at a nonce already spent may have
	// run, with its receipt not served yet: "no receipt" must stand for the same time the sender asks for.
	if !spent {
		delete(w.spent, o.key())
		return true, nil
	}
	since, seen := w.spent[o.key()]
	if !seen {
		w.spent[o.key()] = time.Now()
		return false, nil
	}
	if time.Since(since) < w.sender.spentGrace() {
		return false, nil
	}
	delete(w.spent, o.key())
	return true, nil
}

const signedAhead = "it was signed for a later nonce than the key is at now; it waits until that nonce is reached"

// send judges one queued order and sends it when nothing forbids it.
func (w *worker) send(ctx context.Context, o *Order) error {
	onChain, err := w.sender.client.NonceAt(ctx, w.from, nil)
	if err != nil {
		return err
	}
	nonce := max(onChain, w.sender.outbox.next())
	if goOn, err := w.earlier(ctx, o, nonce); err != nil || !goOn {
		return err
	}
	if time.Now().Unix() > o.NotAfter {
		return w.fail(o, "expired: it could not be sent before its end time")
	}
	head, err := w.chain.latest(ctx)
	if err != nil {
		return err
	}
	if o.To != w.from || len(o.Data) != 0 { // an empty transfer to itself moves an idle chain's clock
		code, err := w.chain.agreedState(ctx, "eth_getCode", []interface{}{o.To}, head.Hash())
		if err != nil {
			return err
		}
		if code == "0x" || code == "" {
			return w.fail(o, "no code at the address: the call would do nothing")
		}
	}
	limit := min(w.maxTxGas, head.GasLimit/100*99)
	if o.GasCeiling > 0 {
		limit = min(limit, o.GasCeiling)
	}
	if o.GasFloor > limit {
		return w.fail(o, fmt.Sprintf("gas: it asks for at least %d, the limit here is %d", o.GasFloor, limit))
	}
	if o, err = w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason, o.From = Sent, &nonce, "", w.from }); err != nil {
		return err
	}
	w.signing = o.key()
	_, _, err = w.sender.Send(ctx, SendRequest{Nonce: nonce, To: o.To, Data: o.Data, Value: new(big.Int), Gas: o.GasFloor,
		GasCeiling: limit, Label: o.Job, Owner: o.key()})

	var refused *NotBroadcastError
	var would *WouldFailError
	var gas *GasEstimateExceedsCeilingError
	var waiting *ChainWaitError
	switch {
	case err == nil, errors.Is(err, ErrNonceConsumedElsewhere):
		return w.settle()
	case errors.As(err, &refused) && errors.As(err, &would):
		return w.fail(o, "would fail: "+would.Reason)
	case errors.As(err, &refused) && errors.As(err, &gas):
		return w.fail(o, "gas: "+gas.Error())
	case errors.As(err, &refused):
		return w.wait(o, refused.Err.Error())
	case errors.As(err, &waiting):
		return nil // it stays sent; the next pass goes on with it
	}
	return err
}
