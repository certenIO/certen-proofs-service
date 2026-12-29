package chaingate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

// =============================================================================
// The gate is stopped at every point where something has just reached the disk or the chain, or is about to
// =============================================================================

var errDead = errors.New("this process is dead")

// stopper counts the points before and after each write and each send of one gate. From the target on, nothing the gate does
// reaches the disk; nor the chain, unless only the disk is full.
type stopper struct {
	mu       sync.Mutex
	on, dead bool
	diskOnly bool
	target   int
	trace    []string
	refuse   int    // how many sends of a call every provider refuses
	why      string // and with what words
	kept     string // the first transaction refused
}

func (s *stopper) point(what string, send bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if send && s.diskOnly {
		return false
	}
	if s.on && !s.dead {
		s.trace = append(s.trace, what)
		s.dead = len(s.trace) == s.target
	}
	return s.dead
}

func (s *stopper) isDead() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.dead }
func (s *stopper) revive()      { s.mu.Lock(); defer s.mu.Unlock(); s.on, s.dead = false, false }

// stoppedClient is the sender's client of such a gate.
type stoppedClient struct {
	senderBackend
	s *stopper
}

func (c *stoppedClient) EstimateGas(ctx context.Context, m ethereum.CallMsg) (uint64, error) {
	return c.senderBackend.(gasEstimator).EstimateGas(ctx, m)
}

func (c *stoppedClient) SendTransaction(ctx context.Context, tx *types.Transaction) error {
	if c.s.point("before send", true) {
		return errDead
	}
	c.s.mu.Lock()
	no := c.s.refuse > 0 && len(tx.Data()) > 0
	if no {
		c.s.refuse--
		if c.s.kept == "" {
			b, _ := tx.MarshalBinary()
			c.s.kept = hexutil.Encode(b)
		}
	}
	c.s.mu.Unlock()
	err := errors.New(c.s.why)
	if !no {
		err = c.senderBackend.SendTransaction(ctx, tx)
	}
	if c.s.point("after send", true) {
		return errDead
	}
	return err
}

// stoppers are the stopper of each gate, by its state folder. A gate without one writes as usual.
var stoppers sync.Map

func init() { writeFile = stoppedWrite }

func stoppedWrite(path string, b []byte) error {
	var s *stopper
	stoppers.Range(func(dir, v any) bool {
		if strings.HasPrefix(path, dir.(string)) {
			s = v.(*stopper)
		}
		return s == nil
	})
	if s == nil {
		return writeSynced(path, b)
	}
	if s.point("before write", false) {
		return errDead
	}
	if err := writeSynced(path, b); err != nil {
		return err
	}
	if s.point("after write", false) {
		return errDead
	}
	return nil
}

// Whatever the point, the order runs once and becomes final: after a restart when the process was killed there, and in the
// same process when the disk was full for a time from there on. One that every provider refuses until its end time never runs, and one
// empty transfer uses up the nonce it was signed for.
func TestStoppedAtEveryPoint(t *testing.T) {
	t.Parallel()
	for _, story := range []string{"replaced", "refused", "refused and kept", "reorganised", "ended", "ended in flight"} {
		for _, full := range []bool{false, true} {
			what := map[bool]string{false: ", killed", true: ", disk full"}[full]
			t.Run(story+what, func(t *testing.T) {
				t.Parallel()
				epoch := "1"
				if story == "reorganised" {
					epoch = "8"
				}
				const lanes = 3 // each its own node, and every third point
				var points atomic.Int64
				t.Cleanup(func() {
					t.Logf("%d points", points.Load())
					if points.Load() < 12 {
						t.Error("too few points: the case is not what it says")
					}
				})
				for lane := 1; lane <= lanes; lane++ {
					t.Run(fmt.Sprint("from ", lane), func(t *testing.T) {
						t.Parallel()
						n := startNode(t, "--no-mining", "--slots-in-an-epoch", epoch)
						for target := lane; stopAt(t, n, story, full, target); target += lanes {
							if points.Add(1) > 150 {
								t.Fatal("no end to the points")
							}
						}
					})
				}
			})
		}
	}
}

// stopAt plays one story with the gate stopped at one point. false: the story has no such point.
func stopAt(t *testing.T, n *node, story string, full bool, target int) bool {
	s := &stopper{target: target, diskOnly: full, why: "insufficient funds"}
	if strings.HasPrefix(story, "refused") {
		s.refuse = 2
	}
	ended := strings.HasPrefix(story, "ended")
	if ended {
		s.refuse = 1 << 30
	}
	if story == "ended in flight" {
		s.why = "internal error" // so it counts as in flight until its end time
	}
	r := newRig(t, n, "relayer")
	tune := func(w *worker) {
		w.sender.poll, w.sender.grace, w.sender.resumeWait = 20*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
		w.sender.sendWait, w.sender.stuckAfter, w.every = 600*time.Millisecond, 150*time.Millisecond, 20*time.Millisecond
		w.maxPause = 100 * time.Millisecond
		if ended {
			w.every = 300 * time.Millisecond // fewer sends before the end time
		}
		w.sender.client = &stoppedClient{w.sender.client, s}
	}
	block := func(fee string) {
		n.do("anvil_setNextBlockBaseFeePerGas", fee)
		n.do("anvil_mine", "0x1")
	}
	block("0x77359400") // 2 gwei
	g, stop := r.open(tune)
	defer func() { stop() }()
	stoppers.Store(r.cfg.StateDir, s)
	defer stoppers.Delete(r.cfg.StateDir)
	i := 1000 + target
	s.mu.Lock()
	s.on = true
	s.mu.Unlock()
	ask := func() *Order {
		o := order("a", i)
		if ended {
			o.NotAfter = time.Now().Add(time.Second).Unix()
		}
		return o
	}
	_, _ = g.Place(ask()) // it may fail: then its owner asks again
	var snap json.RawMessage
	var deadAt time.Time
	reorged, used := story != "reorganised", story != "refused and kept"
	reached := false
	for k, end := 0, time.Now().Add(40*time.Second); time.Now().Before(end); k++ {
		time.Sleep(30 * time.Millisecond)
		if s.isDead() {
			reached = true
			if deadAt.IsZero() {
				deadAt = time.Now()
			}
			if !full {
				stop()
				s.revive()
				g, stop = r.open(tune)
			} else if time.Since(deadAt) > time.Second { // there is room on the disk again
				s.revive()
			}
		}
		o := named(g, "a")
		if o == nil {
			_, err := g.Place(ask())
			var no *RefusedError
			if ended && errors.As(err, &no) && no.Code == "BAD_END" {
				continue // its end time is a second away at most, and a busy machine took longer: its owner asks again
			}
			if err != nil && !errors.Is(err, errDead) {
				t.Fatal(err)
			}
			continue
		}
		if o.State == Final || ended && o.State == Failed {
			break
		}
		s.mu.Lock()
		kept := s.kept
		s.mu.Unlock()
		if kept != "" && !used && k%7 == 6 {
			used = true
			var h string
			_ = n.c.Call(&h, "eth_sendRawTransaction", kept) // refused when the other one is in the pool
		}
		if !reorged {
			if snap == nil && len(o.Tries) > 0 {
				snap = n.do("evm_snapshot")
			} else if snap != nil && o.State == Mined && o.Block > 0 {
				n.do("evm_revert", snap)
				n.do("anvil_mine", "0x1")
				reorged = true
				continue
			}
		}
		if k%3 == 2 {
			fee := "0x77359400"
			if story == "replaced" {
				fee = "0x2540be400" // 10 gwei: what was signed at 2 cannot be mined
			}
			block(fee)
		}
	}
	o, runs := named(g, "a"), n.times(i)
	s.mu.Lock()
	trace := s.trace
	s.mu.Unlock()
	if ended {
		used, want := n.num("eth_getTransactionCount", r.from["relayer"], "latest"), uint64(0)
		if o != nil && len(o.Tries) > 0 {
			want = 1
		}
		if f := freedBy(t, g, "a"); o == nil || o.State != Failed || runs != 0 || used != want || uint64(len(f)) != want || (want == 1 && f[0].State != Final) {
			t.Errorf("stopped at point %d (%v): ran %d times, %d nonces used; %+v %v", target, trace[max(0, len(trace)-3):], runs, used, o, f)
		}
	} else if o == nil || o.State != Final || runs != 1 {
		t.Errorf("stopped at point %d (%v): ran %d times; %s", target, trace[max(0, len(trace)-3):], runs, fmt.Sprintf("%+v", o))
	}
	if story == "replaced" && !reached && o != nil && len(o.Tries) < 2 {
		t.Errorf("it was not replaced: %v", o.Tries)
	}
	return reached
}
