package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rpc"
)

// counter is a node that counts what it is asked, and refuses the first `busy` requests as free nodes do.
type counter struct {
	mu      sync.Mutex
	n, busy int
}

func (s *counter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.n++
	no := s.busy > 0
	if no {
		s.busy--
	}
	s.mu.Unlock()
	if no {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	var q struct{ ID json.RawMessage }
	_ = json.NewDecoder(r.Body).Decode(&q)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"result":"0x1"}`))
}

func (s *counter) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

// counted opens a chain of such nodes.
func counted(t *testing.T, nodes ...*counter) (*Chain, []Provider) {
	t.Helper()
	var list []Provider
	for i, n := range nodes {
		at, err := net.Listen("tcp", fmt.Sprintf("127.0.0.%d:0", i+1)) // two names for one host are one operator
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(n)
		_ = s.Listener.Close()
		s.Listener = at
		s.Start()
		t.Cleanup(s.Close)
		list = append(list, Provider{Operator: fmt.Sprint("op", i), URL: s.URL})
	}
	return dialed(t, list), list
}

func dialed(t *testing.T, list []Provider) *Chain {
	t.Helper()
	c, err := Dial(context.Background(), 84532, &Pin{Hash: common.Hash{1}}, list)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func question(ctx context.Context, c *Chain) error {
	_, err := agree(ctx, c, "x", func(ctx context.Context, r *rpc.Client) (string, error) {
		var s string
		return s, r.CallContext(ctx, &s, "eth_chainId")
	})
	return err
}

// No node gets more than its rate, however many ask at once and through however many connections, and every question is answered.
func TestTheRateIsKept(t *testing.T) {
	a, b := &counter{}, &counter{}
	c, list := counted(t, a, b)
	other := dialed(t, list)
	const rate, all = 20, 50
	for _, x := range []*Chain{c, other} {
		if err := x.Rate(rate); err != nil {
			t.Fatal(err)
		}
	}
	start, wait := time.Now(), sync.WaitGroup{}
	for i := range all {
		wait.Go(func() {
			if err := question(context.Background(), []*Chain{c, other}[i%2]); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if least := time.Duration(float64(all-burst-1) / rate * float64(time.Second)); time.Since(start) < least || a.count() != all || b.count() != all {
		t.Fatalf("%d and %d requests in %s, and %s is the least", a.count(), b.count(), time.Since(start), least)
	}
}

// A request that is sent again counts again, and a list counts for each of its questions.
func TestWhatCountsForTheRate(t *testing.T) {
	a, b := &counter{busy: 1}, &counter{}
	c, _ := counted(t, a, b)
	if err := c.Rate(lowestRate); err != nil {
		t.Fatal(err)
	}
	if err := question(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	left := func(i int) int { c.nodes[i].pace.pay(0); return int(c.nodes[i].pace.left + 0.3) }
	if a.count() != 2 || left(0) != burst-2 || left(1) != burst-1 {
		t.Fatalf("%d requests, and %d and %d are left", a.count(), left(0), left(1))
	}
	ctx, err := c.nodes[1].pace.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all, asked := Counting(ctx, 0)
	if batch(all, 5); left(1) != burst-6 || asked.Load() != 4 { // the list itself is counted when it goes out
		t.Fatalf("%d are left after a list of 5", left(1))
	}
	c, _ = counted(t, &counter{}, &counter{})
	if err := c.Rate(lowestRate); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Headers(context.Background(), 1, 5); err == nil { // these nodes know no lists; what was sent counts all the same
		t.Fatal("headers from a node that has none")
	}
	if left(0) != burst-5 || left(1) != burst-5 {
		t.Fatalf("%d and %d are left after 5 headers", left(0), left(1))
	}
}

// A context that allows no more questions asks no further node, says so, and takes nothing off the rate for the ones that were not sent.
func TestNoMoreThanAreAllowed(t *testing.T) {
	t.Parallel()
	for most, sent := range map[int]int{0: 5, 3: 3} {
		for _, rate := range []float64{0, 10} {
			nodes := []*counter{{}, {}, {}, {}, {}}
			c, _ := counted(t, nodes...)
			if rate > 0 {
				if err := c.Rate(rate); err != nil {
					t.Fatal(err)
				}
			}
			ctx, asked := Counting(context.Background(), most)
			_, err := anyOf(ctx, c, "x", func(ctx context.Context, r *rpc.Client) (string, error) {
				var s string
				return s, errors.Join(r.CallContext(ctx, &s, "eth_x"), errors.New("it does not fit"))
			}, nil)
			total := 0
			for _, n := range nodes {
				total += n.count()
			}
			if err == nil || errors.Is(err, ErrSpent) != (most > 0) || total != sent || int(asked.Load()) != sent {
				t.Errorf("%d allowed at a rate of %v: %d are sent and %d counted, want %d: %v", most, rate, total, asked.Load(), sent, err)
			}
		}
	}
}

// A read that waits for its turn is not late and not slow: its own time begins after the wait, no other node is asked in its place, and the time of the round stands.
func TestAWaitIsNoFailure(t *testing.T) {
	a, b, spare := &counter{}, &counter{}, &counter{}
	c, _ := counted(t, a, b, spare)
	if err := c.Rate(1); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		c.nodes[i].pace.pay(burst + patience.Seconds()) // so it waits one second longer than the patience with a slow node
	}
	alive, waited := 0, time.Duration(0)
	var mu sync.Mutex
	ctx, stop := Within(context.Background(), time.Second, func(d time.Duration) { mu.Lock(); alive++; waited = max(waited, d); mu.Unlock() })
	defer stop()
	start := time.Now()
	_, err := agree(ctx, c, "x", func(ctx context.Context, r *rpc.Client) (int, error) {
		if _, ok := ctx.Deadline(); !ok {
			return 0, errors.New("a read without an end")
		}
		var s string
		return 1, r.CallContext(ctx, &s, "eth_chainId")
	})
	if took := time.Since(start); err != nil || took < patience || spare.count() != 0 || alive != 2 || waited < patience || waited > took {
		t.Fatalf("after %s: %v; the third node was asked %d times, alive %d", took, err, spare.count(), alive)
	}
	if end, ok := ctx.Deadline(); !ok || time.Until(end) < time.Second/2 {
		t.Fatalf("the wait was taken off the round: %s are left", time.Until(end))
	}
	select { // the rest of its time runs
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the round has no end")
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal(ctx.Err())
	}
	child, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if child.Err() == nil {
		<-child.Done()
	}
}

// A timer that went off just as a wait began finds a round with time left, when the wait has ended meanwhile. The round goes on, and still has an end.
func TestTheTimerComesTooEarly(t *testing.T) {
	ctx, stop := Within(context.Background(), time.Hour, nil)
	defer stop()
	c := ctx.(round).c
	c.stand()
	c.goOn()
	if c.out(); ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	c.left = 0
	if c.out(); !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal(ctx.Err())
	}
}

// Who gives up while he waits has taken nothing.
func TestAWaitThatIsGivenUp(t *testing.T) {
	c, _ := counted(t, &counter{}, &counter{})
	if err := c.Rate(1); err != nil {
		t.Fatal(err)
	}
	p := c.nodes[0].pace
	p.pay(burst + 5)
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if _, err := p.begin(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if p.pay(0); p.left < -5 {
		t.Fatal(p.left)
	}
}

func TestRateOfTheConfig(t *testing.T) {
	c, _ := counted(t, &counter{}, &counter{})
	for _, x := range []float64{0, -1, 0.01, 1e9} {
		if c.Rate(x) == nil {
			t.Error(x, "was taken")
		}
	}
	adiri := &Chain{ID: Adiri, nodes: []node{{pace: &pace{}}}} // a block each second, and every header is read
	if adiri.Rate(1.9) == nil || adiri.Rate(2) != nil {
		t.Error("a rate at which Adiri is never caught up")
	}
	for id := range ahead {
		if err := c.Rate(DefaultRate(id)); err != nil {
			t.Error(err)
		}
	}
}
