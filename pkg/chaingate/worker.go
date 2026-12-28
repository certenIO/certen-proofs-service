package chaingate

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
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
// can still run at most once. The record at that nonce may be another order's, whose transaction lost the nonce to one
// that had been refused; then there is nothing to send again, and the order is judged anew.
func (o *txOutbox) reopen(nonce uint64, owner string) {
	o.update(nonce, func(e *outboxEntry) {
		if e.Owner != owner {
			return
		}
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
		limit, by := new(big.Int).Set(maxWei), ""
		if gas > 0 { // wei per gas = maxMicroUSD * 1e18 / usdMicro / gas
			w := new(big.Int).Mul(big.NewInt(maxMicroUSD), big.NewInt(1e18))
			w.Quo(w, big.NewInt(usdMicro)).Quo(w, new(big.Int).SetUint64(gas))
			if w.Cmp(limit) < 0 {
				limit, by = w, fmt.Sprintf(", by the cap of $%g for one transaction", float64(maxMicroUSD)/1e6)
			}
		}
		if network.Cmp(limit) > 0 {
			return nil, &PriceRefusedError{Reason: fmt.Sprintf("the network asks more than the limit of %s wei per gas for %d gas%s", limit, gas, by)}
		}
		if bid.Cmp(limit) > 0 {
			return limit, nil
		}
		return bid, nil
	}
}

// affordable refuses a price at which the key cannot pay for all the gas. No node would take the transaction, and each try
// would leave one more signature that has to be looked up from then on.
func (w *worker) affordable(limit feeCeiling) feeCeiling {
	return func(network, bid *big.Int, gas uint64) (*big.Int, error) {
		bid, err := limit(network, bid, gas)
		if err != nil {
			return nil, err
		}
		w.mu.Lock()
		have := w.balance
		w.mu.Unlock()
		if have == nil {
			return nil, errors.New("the key's balance is not known")
		}
		if need := new(big.Int).Mul(bid, new(big.Int).SetUint64(gas)); have.Cmp(need) < 0 {
			return nil, fmt.Errorf("the key has too little money: %s wei, and this may cost %s", have, need)
		}
		return bid, nil
	}
}

// pause is how long a queued order is left alone after it could not be sent.
type pause struct {
	wait  time.Duration
	until time.Time
}

// defaultMaxPause is the longest pause of an order nothing new was signed for; after a refused signature it is ten times
// this, because every one of those is looked up before each later try.
const defaultMaxPause = time.Minute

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
	spent    map[string]time.Time // queued order -> since when every nonce it was signed for is spent for good and no receipt exists
	paused   map[string]pause
	maxPause time.Duration
	flying   map[string]time.Time // orders in flight -> since when this process has seen them so; under mu
	stuck    time.Duration        // how long that may last before a person is called, and again after each such time
	called   map[string]time.Time
	signing  string           // the order a first transaction is being signed for
	freeing  string           // the empty transfer being signed for a nonce at which another order is in flight
	clock    func() time.Time // the wall clock against which an end time is held; nil: that of the machine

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
		w.askCost(ctx) // after the pass, however that ended: it holds up nothing, and nothing holds it up for good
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
		case <-time.After(w.pace()):
		}
	}
}

// pace is the wait until the next pass. The public providers count requests, for all that runs on this machine together: the full pace is for
// an order in flight or one that can go now, a sixth of it for one that only has to become final, and a twelfth for a look at the balance. A new
// order does not wait for any of them (wake).
func (w *worker) pace() time.Duration {
	if len(w.orders.list(w.mine(Sent)))+len(w.sender.outbox.entries()) > 0 {
		return w.every
	}
	next := 12 * w.every
	if len(w.orders.list(w.mine(Mined))) > 0 {
		next = 6 * w.every
	}
	for _, o := range w.orders.list(w.mine(Queued)) { // one that is paused is not looked at before its pause ends
		next = min(next, time.Until(w.paused[o.key()].until))
	}
	return max(next, w.every)
}

// pass moves every open order as far as the chain allows. Orders in flight come first: nothing new is sent behind them.
func (w *worker) pass(ctx context.Context) error {
	if bal, err := w.balanceNow(ctx); err == nil {
		w.mu.Lock()
		w.balance = bal
		w.mu.Unlock()
	}
	ending := w.useUp(ctx) // when it cannot yet, what is mined is followed all the same
	inFlight := w.sender.Resume(ctx)
	var refused *RefusedInFlightError
	if errors.As(inFlight, &refused) {
		inFlight = w.letGo(ctx, refused)
	}
	if err := w.settle(); err != nil {
		return err
	}
	w.watchFlight()
	if err := w.confirm(ctx); err != nil {
		return err
	}
	if ending != nil {
		return ending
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
		if time.Now().Before(w.paused[o.key()].until) {
			continue
		}
		if err := w.send(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

// watchFlight calls a person when an order has long been in flight: one provider that says it took a transaction and did nothing with
// it, or a refusal in words nobody knows, is enough to hold the key until the order's end time, which may be days away.
func (w *worker) watchFlight() {
	now, seen := time.Now(), map[string]time.Time{}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, o := range w.orders.list(w.mine(Sent)) {
		k := o.key()
		if seen[k] = w.flying[k]; seen[k].IsZero() {
			seen[k] = now
		}
		if since := now.Sub(seen[k]); since >= w.stuck && now.Sub(w.called[k]) >= w.stuck {
			w.called[k] = now
			w.logf("ALARM chain %d %s: order %s has been in flight for %s and the orders behind it wait; what was last said about it: %s",
				w.chain.id, w.job, o.ID, since.Round(time.Second), ethrpc.RedactText(w.lastErr))
		}
	}
	for k := range w.called {
		if seen[k].IsZero() {
			delete(w.called, k)
		}
	}
	w.flying = seen
}

// useUp ends the sending of an order that is in flight past its end time: an empty transfer takes its nonce, so that it and the
// orders behind it do not wait for ever. Not at once: for the time after which the sender calls a transaction stuck, what was
// sent last, or put back by a reorganisation, may still get into a block.
func (w *worker) useUp(ctx context.Context) error {
	for _, e := range w.sender.outbox.entries() {
		o := w.orders.get(e.Owner)
		if o == nil || w.ended(o) == "" {
			continue
		}
		since := time.Unix(o.NotAfter+1, 0)
		if o.Ended || o.Updated.After(since) { // written down as ended: the clock may have been ahead then, and the end time still to come
			since = o.Updated
		}
		if o.State != Queued && time.Since(since) < w.sender.stuckAfter { // queued: it was begun already
			continue
		}
		if err := w.seal(o, since); err != nil {
			return err
		}
		if err := w.replace(ctx, e, o); err != nil {
			return fmt.Errorf("order %s has ended, and its nonce %d is not used up yet: %w", o.ID, e.Nonce, err)
		}
	}
	return nil
}

// replace puts an empty transfer in the place of an order in flight, unless that is mined or its nonce is spent: then the sender
// finds the result. The order waits in the queue from then on. Should it run after all, its receipt is found there (earlier).
func (w *worker) replace(ctx context.Context, e *outboxEntry, o *Order) error {
	for _, h := range e.Hashes {
		if _, err := w.sender.client.TransactionReceipt(ctx, common.HexToHash(h)); err == nil {
			return nil
		} else if !errors.Is(err, ethereum.NotFound) {
			return err
		}
	}
	if n, err := w.sender.client.NonceAt(ctx, w.from, nil); err != nil || n > e.Nonce {
		return err
	}
	head, err := w.chain.latest(ctx)
	if err != nil {
		return err
	}
	var x *Order
	if l := w.orders.list(func(x *Order) bool { return w.mine(Queued)(x) && x.Frees != nil && *x.Frees == e.Nonce }); len(l) > 0 {
		x = l[0]
	} else if x, err = w.transfer(o, e.Nonce); err != nil {
		return err
	}
	if o.State != Queued {
		if err := w.wait(o, fmt.Sprintf("%snonce %d can still be used by what was signed for it", w.ended(o), e.Nonce), w.maxPause); err != nil {
			return err
		}
	}
	w.freeing = x.key()
	err = w.sender.useUp(ctx, e, x.key(), min(w.maxTxGas, head.GasLimit/100*99))
	w.freeing = ""
	if err != nil {
		return err
	}
	_, err = w.orders.change(x.key(), func(x *Order) { x.State, x.Nonce, x.Reason = Sent, &e.Nonce, "" })
	return err
}

// letGo puts an order in flight that every provider refuses back in the queue, as if its first sending had been refused: what was
// signed for it is remembered, and the next order may take the nonce. Below another one in flight that would leave a nonce nobody
// fills, so there an empty transfer takes it.
func (w *worker) letGo(ctx context.Context, r *RefusedInFlightError) error {
	for _, e := range w.sender.outbox.entries() {
		if e.Nonce != r.Nonce {
			continue
		}
		o := w.orders.get(e.Owner)
		if o == nil {
			return r
		}
		if w.sender.outbox.next() > r.Nonce+1 { // also above one that is mined: a reorganisation may have dropped that too
			if o.Frees != nil {
				return r
			}
			return w.replace(ctx, e, o)
		}
		if err := w.refused(o, r.Err); err != nil {
			return err
		}
		w.sender.outbox.delete(e.Nonce)
	}
	return nil
}

// noGood begins the reason of an order that no provider will ever take as it is.
const noGood = "every provider refuses it, and waiting does not change that: "

// refused puts an order back that no provider took. It is tried again ever more rarely: after a refused signature the longest pause
// is ten times the usual one, because each signature is looked up before every later try.
func (w *worker) refused(o *Order, why error) error {
	msg, most := why.Error(), w.maxPause
	if isDefinitiveRejection(strings.ToLower(msg)) {
		most *= 10
	}
	if isHopeless(w.chain.id, strings.ToLower(msg)) {
		msg = noGood + msg
		w.logf("ALARM chain %d %s: order %s: %s", w.chain.id, w.job, o.ID, msg)
	}
	return w.wait(o, msg, most)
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
		r, cost, err := w.chain.receiptAndCost(ctx, o.TxHash)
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
					o.Cost = Cost{}
				}); err != nil {
					return err
				}
				w.sender.outbox.reopen(*o.Nonce, o.key())
			}
			continue
		}
		delete(w.missing, o.key())
		if err != nil {
			return err
		}
		final := r.BlockNumber.Cmp(fin.Number) <= 0
		if cost.Unknown != "" && o.FeeWei != "" && o.BlockID == r.BlockHash { // known for this block before; it has not changed
			cost = o.Cost
		}
		if !final && o.BlockID == r.BlockHash && o.Cost == cost {
			continue
		}
		if _, err := w.orders.change(o.key(), func(o *Order) {
			ok := r.Status == 1
			o.Block, o.BlockID, o.GasUsed, o.Success = r.BlockNumber.Uint64(), r.BlockHash, r.GasUsed, &ok
			o.Cost = cost
			if final {
				o.State = Final
			}
		}); err != nil {
			return err
		}
	}
	return nil
}

// withoutCost: it is over, and nobody could say yet what it cost.
func (w *worker) withoutCost(o *Order) bool { return w.mine(Final)(o) && o.FeeWei == "" }

// askCost asks again what a final order cost: one order each time, with growing pauses for each, until it is known. Its block is
// final, so the cost can only become known, not change.
func (w *worker) askCost(ctx context.Context) {
	for _, o := range w.orders.list(w.withoutCost) {
		p := w.paused[o.key()]
		if time.Now().Before(p.until) {
			continue
		}
		p.wait = min(max(w.every, 2*p.wait), 10*w.maxPause)
		p.until = time.Now().Add(p.wait)
		w.paused[o.key()] = p
		r, cost, err := w.chain.receiptAndCost(ctx, o.TxHash)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			cost = Cost{Unknown: ethrpc.RedactText(err.Error())}
		case r.BlockHash != o.BlockID:
			cost = Cost{Unknown: "its receipt names another block than the final one"}
		}
		if cost.FeeWei != "" {
			delete(w.paused, o.key())
		} else if p.wait == 10*w.maxPause {
			w.logf("ALARM chain %d %s: order %s is final since %s and its cost is still unknown: %s", w.chain.id, w.job, o.ID, stamp(o.Updated), cost.Unknown)
		}
		if cost.FeeWei == "" && o.Unknown != "" { // the first reason stays
			return
		}
		if _, err := w.orders.change(o.key(), func(o *Order) { o.Cost = cost }); err != nil {
			w.logf("order %s: its cost could not be saved: %v", o.ID, err)
		}
		return
	}
}

// wait puts an order back in the queue with the reason it waits for, and leaves it alone for a while: twice as long each
// time, up to limit, and not past its end time.
func (w *worker) wait(o *Order, reason string, limit time.Duration) error {
	p, now, end := w.paused[o.key()], time.Now(), time.Unix(o.NotAfter+1, 0)
	p.wait = min(max(w.every, 2*p.wait), limit)
	if p.until = now.Add(p.wait); now.Before(end) && p.until.After(end) {
		p.until = end
	}
	w.paused[o.key()] = p
	if o.State == Queued && o.Reason == reason {
		return nil
	}
	_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Queued, nil, reason })
	return err
}

// end ends an order that never ran, unless something signed for it can still run: a provider may have kept what it refused.
// Then the order stays open until its nonce is used up, by the key's next order or by free. nonce is the key's next one; what was
// signed for an earlier one is known not to have run (earlier).
func (w *worker) end(o *Order, nonce uint64, reason string) error {
	for _, t := range o.Tries {
		if t.Nonce >= nonce {
			if err := w.free(o, nonce); err != nil {
				return err
			}
			return w.wait(o, fmt.Sprintf("ended (%s), but nonce %d can still be used by what was signed for it", reason, t.Nonce), w.maxPause)
		}
	}
	if len(w.orders.list(func(x *Order) bool { return x.For == o.key() && x.open() })) > 0 { // what it cost is not settled before
		return w.wait(o, fmt.Sprintf("ended (%s); the empty transfer for its nonce is not final yet", reason), w.maxPause)
	}
	delete(w.paused, o.key())
	_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Failed, nil, reason })
	return err
}

// free uses up a nonce that something signed for an ended order could still use: with an empty transfer to the key itself, when
// no other order is about to take that nonce. The transfer is an order like any other, so every rule for sending holds for it
// too, and of it and what was signed before only one can run. One transfer serves all orders that wait for the nonce.
func (w *worker) free(o *Order, nonce uint64) error {
	if o.Frees != nil {
		return nil
	}
	if len(w.orders.list(func(x *Order) bool {
		if x.Chain != w.chain.id || x.Job != w.job || x.key() == o.key() {
			return false
		}
		if x.Frees != nil {
			return *x.Frees == nonce && x.State != Failed // what took its nonce may have left the chain again
		}
		_, tried := w.paused[x.key()] // one that could not be sent may wait for days
		return x.State == Queued && !tried && w.ended(x) == ""
	})) > 0 {
		return nil
	}
	_, err := w.transfer(o, nonce)
	return err
}

// transfer makes the order for the empty transfer that uses up a nonce for another order.
func (w *worker) transfer(o *Order, nonce uint64) (*Order, error) {
	now := time.Now()
	w.logf("chain %d %s: an empty transfer uses up nonce %d, because order %s could still run with it and is not to", w.chain.id, w.job, nonce, o.ID)
	x := &Order{ID: fmt.Sprintf("free/%d/%s", nonce, o.ID), Chain: o.Chain, Job: o.Job, To: w.from, // no caller may use a "/"
		NotAfter: now.Add(maxAhead).Unix(), State: Queued, Frees: &nonce, For: o.key(), Created: now.UTC(),
		From: w.from} // what is signed for it is saved before it is marked as sent
	w.orders.mu.Lock()
	defer w.orders.mu.Unlock()
	return x.clone(), w.orders.write(x)
}

// note saves what was just signed in its order, before the transaction can leave this process. Its nonce finds the order of a
// replacement. An error means it is not broadcast.
func (w *worker) note(tx *types.Transaction) error {
	key := w.signing
	w.sender.outbox.mu.Lock()
	if e := w.sender.outbox.byN[tx.Nonce()]; w.freeing != "" {
		key = w.freeing
	} else if e != nil && !e.Resolved {
		key = e.Owner
	}
	w.sender.outbox.mu.Unlock()
	if o := w.orders.get(key); o != nil && slices.Contains(o.Tries, Try{tx.Nonce(), tx.Hash()}) {
		return nil // the same price gives the same transaction
	}
	_, err := w.orders.change(key, func(o *Order) { o.Tries = append(o.Tries, Try{tx.Nonce(), tx.Hash()}) })
	return err
}

// earlier looks for anything signed before for a queued order: on the chain, or still able to get there. A provider can keep
// a transaction it refused and use it later. go on is false while that is not settled: then nothing more is signed. It is true
// when everything signed for a nonce below the given one is known never to run.
func (w *worker) earlier(ctx context.Context, o *Order, nonce uint64) (goOn bool, err error) {
	if rec := w.sender.outbox.record(o.key()); rec != nil && rec.Outcome != "consumed elsewhere" {
		// The sender has it in flight or mined; the order's own state was not saved, or the record came back with a restart.
		_, err := w.orders.change(o.key(), func(o *Order) { o.State, o.Nonce, o.Reason = Sent, &rec.Nonce, "" })
		return false, err
	}
	if len(o.Tries) > 0 && w.ended(o) != "" { // its reason will say so, and that must stay true
		if err := w.seal(o, time.Now()); err != nil {
			return false, err
		}
	}
	spent := uint64(0) // the nonces below it are spent, as far as this order was signed for them
	for _, t := range o.Tries {
		_, err := w.chain.receipt(ctx, t.Hash)
		if err == nil {
			delete(w.spent, o.key())
			delete(w.paused, o.key())
			w.logf("chain %d %s: order %s was mined as %s, which had been refused", w.chain.id, w.job, o.ID, t.Hash)
			_, err = w.orders.change(o.key(), func(o *Order) { o.State, o.Reason, o.Nonce, o.TxHash = Mined, "", &t.Nonce, t.Hash })
			return false, err
		}
		if !errors.Is(err, ethereum.NotFound) {
			delete(w.spent, o.key()) // not an answer, so the wait below starts again
			return false, err
		}
		if t.Nonce > nonce { // it could still run after the new one
			if w.ended(o) != "" {
				if err := w.free(o, nonce); err != nil {
					return false, err
				}
			}
			return false, w.wait(o, w.ended(o)+signedAhead, w.maxPause)
		}
		if t.Nonce < nonce {
			spent = max(spent, t.Nonce+1)
		}
	}
	// A transaction of this order at the nonce now used cannot run beside the new one. One at a spent nonce can run after a
	// reorganisation, until the nonce is spent in a final block; and it may have run with its receipt not served yet, so from
	// then on "no receipt" must stand for the same time the sender asks for.
	if spent == 0 {
		delete(w.spent, o.key())
		return true, nil
	}
	final, err := w.sender.client.NonceAt(ctx, w.from, finalBlock)
	if err != nil {
		delete(w.spent, o.key())
		return false, err
	}
	if final < spent {
		delete(w.spent, o.key())
		return false, w.wait(o, w.ended(o)+fmt.Sprintf("nonce %d, for which it was signed, went to another transaction; it waits until that is final", spent-1), w.maxPause)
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

// ended is how the reason of an order past its end time begins. An empty transfer has none: its nonce must be used up.
func (w *worker) ended(o *Order) string {
	if o.Frees == nil && (o.Ended || w.now().Unix() > o.NotAfter) {
		return "ended, but "
	}
	return ""
}

func (w *worker) now() time.Time {
	if w.clock != nil {
		return w.clock()
	}
	return time.Now()
}

// seal keeps with an order that its end time has passed, before anything is done because of that. A clock can step back, by the second that a virtual machine corrects or by
// more: without this the order would not be over any more, and would be signed again behind the empty transfer that took its nonce.
func (w *worker) seal(o *Order, since time.Time) error {
	if o.Ended {
		return nil
	}
	err := w.orders.end(o.key(), since)
	if err == nil {
		o.Ended, o.Updated = true, since
	}
	return err
}

// grounded reports whether the nonce below this one stays spent. A transaction this gate has no record of (a refused one that
// a provider kept, or one from elsewhere) may leave the chain again, and nobody here could put it back: what had been sent
// above it would wait for ever. So it must be final. This gate's own are sent again by confirm.
func (w *worker) grounded(ctx context.Context, nonce uint64) (bool, error) {
	if nonce == 0 || w.sender.outbox.known(nonce-1) {
		return true, nil
	}
	if len(w.orders.list(func(o *Order) bool {
		return o.Chain == w.chain.id && o.From == w.from && o.State == Final && o.Nonce != nil && *o.Nonce == nonce-1
	})) > 0 {
		return true, nil
	}
	final, err := w.sender.client.NonceAt(ctx, w.from, finalBlock)
	return final >= nonce, err
}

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
	if o.Frees != nil && nonce < *o.Frees { // a reorganisation gave a lower one back, which gets a transfer of its own (earlier)
		return w.wait(o, fmt.Sprintf("nonce %d comes first", nonce), w.maxPause)
	}
	if o.Frees != nil && nonce > *o.Frees {
		return w.end(o, nonce, "not needed: another transaction used the nonce")
	}
	if w.ended(o) != "" {
		if err := w.seal(o, time.Now()); err != nil {
			return err
		}
		return w.end(o, nonce, "expired: it could not be sent before its end time")
	}
	if ok, err := w.grounded(ctx, nonce); err != nil {
		return err
	} else if !ok {
		return w.wait(o, fmt.Sprintf("nonce %d was used by a transaction this gate has no record of; it waits until that is final", nonce-1), w.maxPause)
	}
	head, err := w.chain.latest(ctx)
	if err != nil {
		return err
	}
	// For nothing but /health: at one block all must give the same count, so whoever lies about it is named.
	_, _ = w.chain.agreedState(ctx, "eth_getTransactionCount", []interface{}{w.from}, head.Hash())
	if o.To != w.from || len(o.Data) != 0 { // an empty transfer to itself moves an idle chain's clock
		code, err := w.chain.agreedState(ctx, "eth_getCode", []interface{}{o.To}, head.Hash())
		if err != nil {
			return err
		}
		if code == "0x" || code == "" {
			return w.end(o, nonce, "no code at the address: the call would do nothing")
		}
	}
	limit := min(w.maxTxGas, head.GasLimit/100*99)
	if o.GasCeiling > 0 {
		limit = min(limit, o.GasCeiling)
	}
	if o.GasFloor > limit {
		return w.end(o, nonce, fmt.Sprintf("gas: it asks for at least %d, the limit here is %d", o.GasFloor, limit))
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
	var again *RefusedInFlightError
	switch {
	case err == nil, errors.Is(err, ErrNonceConsumedElsewhere):
		delete(w.paused, o.key())
		return w.settle()
	case errors.As(err, &refused) && errors.As(err, &would):
		return w.end(o, nonce, "would fail: "+would.Reason)
	case errors.As(err, &refused) && errors.As(err, &gas):
		return w.end(o, nonce, "gas: "+gas.Error())
	case errors.As(err, &refused):
		return w.refused(o, refused.Err)
	case errors.As(err, &again):
		return w.letGo(ctx, again)
	case errors.As(err, &waiting):
		delete(w.paused, o.key())
		return nil // it stays sent; the next pass goes on with it
	}
	return err
}
