package chain

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The nodes are free ones that count requests for everything that runs at one address, the relayer too. So a chain has a rate: how many requests a second this program
// sends to one node of it. A read waits for its turn before its time begins to count, and a round that was given with Within stands still meanwhile. So a slow rate makes
// an answer late, and never makes it fail.

// DefaultRate is the rate of a chain for which the config names none. Adiri has one node, and nobody else here needs it.
func DefaultRate(id uint64) float64 {
	if id == Adiri {
		return 10
	}
	return 2
}

// lowestRate and highestRate are what a config may say. Below that a leg would take days.
const (
	lowestRate  = 0.1
	highestRate = 1000
	burst       = 10 // so many may go at once after a rest
)

// pace is the account of one node. What was sent is paid afterwards, for nobody knows before how many requests a read takes, with those that are sent again.
type pace struct {
	mu   sync.Mutex
	rate float64 // 0: no limit
	left float64 // below 0: more was sent than the rate allows
	at   time.Time
	turn chan struct{} // one waits, the others stand behind it
}

// paces are those of this process: a second Chain with the same node has no rate of its own.
var paces sync.Map

func paceOf(id uint64, u *url.URL) *pace {
	p, _ := paces.LoadOrStore(fmt.Sprintf("%d %s", id, strings.ToLower(u.Host)), &pace{turn: make(chan struct{}, 1)})
	return p.(*pace)
}

// Rate sets how many requests a second go to each node. Without it there is no limit.
func (c *Chain) Rate(perSecond float64) error {
	least := lowestRate
	if c.ID == Adiri { // it makes a block each second, and every header is read
		least = 2
	}
	if !(perSecond >= least && perSecond <= highestRate) {
		return fmt.Errorf("chain %d: requestsPerSecond is from %v to %v, and it is %v", c.ID, least, float64(highestRate), perSecond)
	}
	for _, n := range c.nodes {
		n.pace.mu.Lock()
		if n.pace.rate == 0 {
			n.pace.left, n.pace.at = burst, time.Now()
		}
		n.pace.rate = perSecond
		n.pace.mu.Unlock()
	}
	return nil
}

// pay takes n requests off, and gives how long it is until the account is even.
func (p *pace) pay(n float64) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rate == 0 {
		return 0
	}
	now := time.Now()
	p.left, p.at = min(burst, p.left+now.Sub(p.at).Seconds()*p.rate)-n, now
	if p.left >= 0 {
		return 0
	}
	return time.Duration(-p.left / p.rate * float64(time.Second))
}

// begin waits for a turn at a node and pays for one request. The context that it gives pays for every further one that is sent with it.
func (p *pace) begin(ctx context.Context) (context.Context, error) {
	if p == nil {
		return ctx, cmp.Or(first(ctx), ctx.Err())
	}
	if c, ok := ctx.Value(clockKey{}).(*clock); ok {
		c.stand()
		defer c.goOn()
	}
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx, ctx.Err()
	}
	defer func() { <-p.turn }()
	if wait := p.pay(1); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			p.pay(-1)
			return ctx, ctx.Err()
		}
	}
	if err := first(ctx); err != nil {
		p.pay(-1)
		return ctx, err
	}
	var sent atomic.Int64
	return httptrace.WithClientTrace(context.WithValue(ctx, paceKey{}, p), &httptrace.ClientTrace{GetConn: func(string) {
		if sent.Add(1) > 1 {
			count(ctx, 1)
			p.pay(1)
		}
	}}), nil
}

type paceKey struct{}

type countKey struct{}

type tally struct {
	n    atomic.Int64
	most int64 // 0: there is no limit
}

// ErrSpent says that a node was not asked, for the context allows no more questions. It says nothing about the node.
var ErrSpent = errors.New("no more requests are allowed now")

// Counting gives a context whose questions are counted, each as the nodes count it. most is after how many no further node is asked, and 0 is without end. One that is being asked is asked to the end,
// so what one question sends to one node may go beyond it.
func Counting(ctx context.Context, most int) (context.Context, *atomic.Int64) {
	c := &tally{most: int64(most)}
	return context.WithValue(ctx, countKey{}, c), &c.n
}

func count(ctx context.Context, n int) {
	if c, ok := ctx.Value(countKey{}).(*tally); ok {
		c.n.Add(int64(n))
	}
}

// first counts the first request to a node, unless no more are allowed.
func first(ctx context.Context) error {
	c, ok := ctx.Value(countKey{}).(*tally)
	if ok && c.n.Add(1) > c.most && c.most > 0 {
		c.n.Add(-1)
		return ErrSpent
	}
	return nil
}

// batch pays for a list of n questions that goes out as one request. The nodes count each of them.
func batch(ctx context.Context, n int) {
	count(ctx, n-1)
	if p, ok := ctx.Value(paceKey{}).(*pace); ok {
		p.pay(float64(n - 1))
	}
}

// clock is the time of a round. It stands while the round waits for a turn.
type clock struct {
	mu      sync.Mutex
	left    time.Duration
	since   time.Time
	waiting int
	stood   time.Time     // when it began to stand
	waited  time.Duration // how long it has stood in all
	over    bool
	timer   *time.Timer
	stop    context.CancelFunc
	alive   func(waited time.Duration)
}

type clockKey struct{}

// round is a context that ends when its clock has run out.
type round struct {
	context.Context
	c *clock
}

// Within is context.WithTimeout, but for the time that is spent waiting for a turn at the nodes. alive is called after each such wait, for it is no standstill,
// with the time that was spent so in all.
func Within(ctx context.Context, d time.Duration, alive func(waited time.Duration)) (context.Context, context.CancelFunc) {
	c := &clock{left: d, since: time.Now(), alive: alive}
	inner, stop := context.WithCancel(context.WithValue(ctx, clockKey{}, c))
	c.stop = stop
	c.mu.Lock()
	c.timer = time.AfterFunc(d, c.out)
	c.mu.Unlock()
	return round{inner, c}, func() { c.timer.Stop(); stop() }
}

func (c *clock) out() {
	c.mu.Lock()
	if c.waiting > 0 || c.left > time.Since(c.since) { // the wait began, or had begun and ended, when the timer went off
		c.mu.Unlock()
		return
	}
	c.over = true
	c.mu.Unlock()
	c.stop()
}

func (c *clock) stand() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting++; c.waiting == 1 {
		c.timer.Stop()
		c.stood = time.Now()
		c.left -= c.stood.Sub(c.since)
	}
}

func (c *clock) goOn() {
	c.mu.Lock()
	if c.waiting--; c.waiting == 0 {
		c.since = time.Now()
		c.waited += c.since.Sub(c.stood)
		c.timer.Reset(max(c.left, 0))
	}
	waited := c.waited
	c.mu.Unlock()
	if c.alive != nil {
		c.alive(waited)
	}
}

// Each gives a function for Within that calls say once for every d that was waited. When it is called at all, the rate of the chain is low for the work.
func Each(d time.Duration, say func(waited time.Duration)) func(waited time.Duration) {
	var told atomic.Int64
	return func(waited time.Duration) {
		if n, old := int64(waited/d), told.Load(); n > old && told.CompareAndSwap(old, n) {
			say(waited)
		}
	}
}

func (r round) Deadline() (time.Time, bool) {
	r.c.mu.Lock()
	end := time.Now().Add(r.c.left)
	if r.c.waiting == 0 {
		end = r.c.since.Add(r.c.left)
	}
	r.c.mu.Unlock()
	if outer, ok := r.Context.Deadline(); ok && outer.Before(end) {
		end = outer
	}
	return end, true
}

func (r round) Err() error {
	err := r.Context.Err()
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if err != nil && r.c.over {
		return context.DeadlineExceeded
	}
	return err
}
