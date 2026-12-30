package finality

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
)

// logNode answers the question for logs after a while, or not at all.
type logNode struct {
	*fakeL1
	after time.Duration
	err   error
	asked int
}

func (n *logNode) Logs(ctx context.Context, addr common.Address, topics [][]common.Hash, from, to uint64) ([]arbbuild.Log, error) {
	n.asked++
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(n.after):
	}
	if n.err != nil {
		return nil, n.err
	}
	return n.fakeL1.Logs(ctx, addr, topics, from, to)
}

// logsOver gives Arbitrum's view over these nodes, and the question for the confirmation.
func logsOver(w *arbWorld, patience time.Duration, nodes ...*logNode) (*arbL1, func() ([]arbbuild.Log, error)) {
	var each []arbbuild.L1
	for _, n := range nodes {
		each = append(each, n)
	}
	arbOver(w.p, nil, []*fakeL1{w.l1})
	a := w.p.L1.(*arbL1)
	a.L1.(*quickestArb).whole = newRow(patience, each)
	return a, func() ([]arbbuild.Log, error) {
		return a.Logs(context.Background(), common.Address{}, [][]common.Hash{w.l1.logs[1].Topics[:1]}, wK-1, wK+1)
	}
}

// T-513, L6: an empty list fits everything. That of a node that lags behind was taken after five seconds, while the first node was still about to name the confirmation,
// and at each attempt again.
func TestAnEmptyListOfLogsIsTakenLast(t *testing.T) {
	const wait = 200 * time.Millisecond
	for name, c := range map[string]struct {
		nodes func(has, none *fakeL1) []*logNode
		found bool
		most  time.Duration
		asked []int
	}{
		"the slow first one has it": {func(has, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: has, after: 2*wait + wait/2}, {fakeL1: none}}
		}, true, 4 * wait, []int{1, 1}},
		"the third has it, the first hangs": {func(has, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: has, after: time.Hour}, {fakeL1: none}, {fakeL1: has}}
		}, true, 4 * wait, []int{1, 1, 1}},
		"the first hangs, nobody has it": {func(_, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: none, after: time.Hour}, {fakeL1: none}}
		}, false, 8 * wait, []int{1, 1}},
		"the first ends with an error after the empty one": {func(has, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: has, after: 2*wait + wait/2, err: errors.New("no")}, {fakeL1: none}}
		}, false, 4 * wait, []int{1, 1}},
		"the first has none, at once": {func(has, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: none}, {fakeL1: has}}
		}, false, wait, []int{1, 0}},
		"the first refuses, the second has none": {func(has, none *fakeL1) []*logNode {
			return []*logNode{{fakeL1: has, err: errors.New("no")}, {fakeL1: none}, {fakeL1: has}}
		}, false, wait, []int{1, 1, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newArbWorld(t)
			nodes := c.nodes(w.l1, &fakeL1{})
			_, ask := logsOver(w, wait, nodes...)
			start := time.Now()
			logs, err := ask()
			if took := time.Since(start); err != nil || (len(logs) == 1) != c.found || took > c.most {
				t.Fatalf("%d logs, %v, after %s", len(logs), err, took)
			}
			for i, n := range nodes {
				if n.asked != c.asked[i] {
					t.Errorf("node %d was asked %d times, not %d", i, n.asked, c.asked[i])
				}
			}
		})
	}
}

// A proof asks for the logs of many ranges, most of them empty, and has five minutes for all: a node that hangs costs the long wait once.
func TestANodeThatHangsCostsTheLongWaitOnce(t *testing.T) {
	const wait = 100 * time.Millisecond
	w := newArbWorld(t)
	_, ask := logsOver(w, wait, &logNode{fakeL1: w.l1, after: time.Hour}, &logNode{fakeL1: &fakeL1{}})
	for i, most := range []time.Duration{(enough + 2) * wait, 2 * wait, 2 * wait} {
		start := time.Now()
		if logs, err := ask(); err != nil || len(logs) > 0 || time.Since(start) > most {
			t.Fatalf("question %d: %v %v after %s", i, logs, err, time.Since(start))
		}
	}
}

// T-513, L7: a confirmation in whose block nothing fitted is taken only when no other node names another one. An empty list is not another one, and when all are in
// doubt it begins anew, so that a doubt that was wrong is not one for ever.
func TestAConfirmationInDoubtIsTakenLast(t *testing.T) {
	w := newArbWorld(t)
	stray := w.strayFrom(t, wK)
	right, wrong := crypto.Keccak256Hash(w.l1.headers[wK]), crypto.Keccak256Hash(stray.headers[wK])
	a, ask := logsOver(w, time.Second, &logNode{fakeL1: stray}, &logNode{fakeL1: &fakeL1{}}, &logNode{fakeL1: w.l1})
	is := func(what string, want common.Hash) {
		t.Helper()
		if logs, err := ask(); err != nil || len(logs) != 1 || logs[0].BlockHash != want {
			t.Fatalf("%s: %v %v", what, logs, err)
		}
	}
	doubt := func(of *fakeL1) { // the headers of one, the blocks of the other
		t.Helper()
		other := map[bool]*fakeL1{true: w.l1, false: stray}[of == stray]
		a.given.put(wK, of.headers[wK])
		q := a.L1.(*quickestArb)
		was := q.whole.settings
		q.whole.settings = []arbbuild.L1{other}
		if _, err := a.Block(context.Background(), wK); err == nil {
			t.Fatal("another block")
		}
		q.whole.settings = was
	}
	is("at first the order of the settings", wrong)
	doubt(stray)
	is("the other one", right)
	is("and again", right)
	doubt(w.l1)
	is("both in doubt", wrong)
	doubt(stray)
	is("not for ever", right)

	// the right one needs longer than the one in doubt
	slow, ask := logsOver(w, 100*time.Millisecond, &logNode{fakeL1: w.l1, after: 250 * time.Millisecond}, &logNode{fakeL1: stray})
	is("the first that came", wrong)
	slow.doubted.put(wrong, true)
	is("it is waited for", right)

	// but not for ever
	slow, ask = logsOver(w, 100*time.Millisecond, &logNode{fakeL1: w.l1, after: 5 * time.Second}, &logNode{fakeL1: stray})
	slow.doubted.put(wrong, true)
	start := time.Now()
	is("the other node hangs", wrong)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("it took %s", took)
	}

	// a doubt that was wrong, and the others have nothing
	b, ask := logsOver(w, time.Second, &logNode{fakeL1: w.l1}, &logNode{fakeL1: &fakeL1{}}, &logNode{fakeL1: &fakeL1{}, err: errors.New("no")})
	a = b
	doubt(w.l1)
	if logs, err := ask(); err != nil || len(logs) != 1 {
		t.Fatalf("an empty list in place of a confirmation in doubt: %v %v", logs, err)
	}
}
