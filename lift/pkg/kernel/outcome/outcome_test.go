// Made by tools/lift from pkg/kernel/outcome/outcome_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package outcome

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
)

type fakeChain struct {
	fin, finTime uint64
	used         map[[32]byte]bool
	epoch        [32]byte
	logs         []SettledLog
	err          error
}

func (f *fakeChain) Finalized(context.Context) (uint64, uint64, error) {
	return f.fin, f.finTime, f.err
}

func (f *fakeChain) IsUsed(_ context.Context, _ [20]byte, _ uint8, h [32]byte, _ uint64) (bool, error) {
	return f.used[h], nil
}

func (f *fakeChain) Epoch(context.Context, [20]byte, uint64) ([32]byte, error) { return f.epoch, nil }

func (f *fakeChain) SettledLogs(context.Context, [20]byte, uint8, [32]byte, uint64) ([]SettledLog, error) {
	return f.logs, nil
}

var (
	tx    = [32]byte{0x11}
	prior = [32]byte{0x22}
	leaf  = [32]byte{0x33}
	ep    = [32]byte{0x44}
)

func openLeg() LegRecord {
	return LegRecord{TxHash: tx, Index: 0, Leaf: leaf, State: Settling, Leg: derivation.Leg{
		ChainID: big.NewInt(11155111), Kind: derivation.KindExecute, Epoch: ep, NotBefore: 1000, NotAfter: 2000}}
}

func chainAt(finTime uint64) *fakeChain {
	return &fakeChain{fin: 50, finTime: finTime, used: map[[32]byte]bool{}, epoch: ep}
}

func TestSettledOnlyOnTheLocalLeafInAFinalizedBlock(t *testing.T) {
	c := chainAt(1500)
	c.logs = []SettledLog{{EVMTx: [32]byte{9}, Block: 49, Leaf: leaf}}
	c.used[tx] = true
	got, err := Evaluate(context.Background(), c, openLeg())
	if err != nil || got.State != Settled || got.SettledBlock != 49 || got.SettledTx != ([32]byte{9}) {
		t.Fatalf("%+v %v", got, err)
	}
	// A log past the finalized block or removed by a reorg does not settle.
	c.logs = []SettledLog{{Block: 51, Leaf: leaf}, {Block: 40, Leaf: leaf, Removed: true}}
	got, _ = Evaluate(context.Background(), c, openLeg())
	if got.State != Settling {
		t.Fatalf("settled on an unfinalized or removed log: %+v", got)
	}
	// Another leaf under the same txHash is an error, never a settlement.
	c.logs = []SettledLog{{Block: 49, Leaf: [32]byte{0xff}}}
	if _, err := Evaluate(context.Background(), c, openLeg()); !errors.Is(err, ErrForeignLeaf) {
		t.Fatalf("foreign leaf: %v", err)
	}
}

func TestUsedWithoutALogNeverExpires(t *testing.T) {
	c := chainAt(5000) // far past notAfter
	c.used[tx] = true
	c.epoch = [32]byte{0x99}
	got, err := Evaluate(context.Background(), c, openLeg())
	if err != nil || got.State != Settling {
		t.Fatalf("%+v %v", got, err)
	}
}

func rec(i int, chain int64, state, reason string) LegRecord {
	return LegRecord{Index: i, State: state, Reason: reason, Leg: derivation.Leg{ChainID: big.NewInt(chain)}}
}

func TestLifecycleSummaryTable(t *testing.T) {
	cases := []struct {
		name   string
		legs   []LegRecord
		status string
		class  string
		msg    string
	}{
		{"certifying", []LegRecord{rec(0, 1, Certifying, ""), rec(1, 2, Settled, "")}, "in_process", "", ""},
		{"settling", []LegRecord{rec(0, 1, Certifying, ""), rec(1, 2, Settling, "")}, "settling", "", ""},
		{"all settled", []LegRecord{rec(0, 1, Settled, ""), rec(1, 2, Settled, "")}, "complete", "", ""},
		{"all refused", []LegRecord{rec(1, 2, Refused, "kernel_rule:D-7: b"), rec(0, 1, Refused, "kernel_rule:D-7: a")}, "failed", "refused", "kernel_rule:D-7: a"},
		{"expired, none settled", []LegRecord{rec(0, 1, Expired, ReasonWindowPassed), rec(1, 2, Expired, ReasonEpochMoved)},
			"expired", "", "kernel_expired: leg0@1=window_passed; leg1@2=epoch_moved"},
		{"expired and refused, none settled", []LegRecord{rec(0, 1, Refused, "kernel_rule:D-7: a"), rec(1, 2, Expired, ReasonAfterTxUnused)},
			"expired", "", "kernel_expired: leg1@2=after_tx_unused"},
		{"some settled, some expired", []LegRecord{rec(0, 1, Settled, ""), rec(1, 2, Expired, ReasonWindowPassed)},
			"complete_partial", "", "kernel_partial: leg1@2=expired:window_passed"},
		{"some settled, some refused", []LegRecord{rec(0, 1, Settled, ""), rec(1, 2, Refused, "kernel_rule:D-7: x")},
			"complete_partial", "", "kernel_partial: leg1@2=refused:kernel_rule:D-7: x"},
	}
	for _, c := range cases {
		s := Summarize(c.legs)
		if s.Status != c.status || s.FailureClass != c.class || s.ErrorMessage != c.msg {
			t.Errorf("%s: got %+v", c.name, s)
		}
	}
}

func TestSummaryArgsSetTheRightTimestamps(t *testing.T) {
	now := time.Unix(1_780_000_000, 0)
	s, args := SummaryArgs(tx, []LegRecord{rec(0, 1, Refused, "kernel_rule:D-9: x")}, now)
	if s.Status != "failed" || args[4] != "refused" || args[12] != now || args[11] != nil {
		t.Fatalf("failed: %v", args)
	}
	if args[0] != IntentID(tx) || !strings.HasPrefix(args[0].(string), "kernel:") || args[5] != "{1}" {
		t.Fatalf("ids: %v", args)
	}
	_, args = SummaryArgs(tx, []LegRecord{rec(0, 1, Expired, ReasonWindowPassed)}, now)
	if args[4] != nil || args[11] != now || args[12] != nil {
		t.Fatalf("expired: class must be NULL (00014 constraint) and completed_at set: %v", args)
	}
	_, args = SummaryArgs(tx, []LegRecord{rec(0, 1, Settling, ""), rec(1, 2, Settled, "")}, now)
	if args[10] != now || args[11] != nil || args[7] != 1 || args[5] != "{1,2}" {
		t.Fatalf("settling: %v", args)
	}
}

type recordingDB struct {
	queries []string
	args    [][]interface{}
}

func (r *recordingDB) ExecContext(_ context.Context, q string, a ...interface{}) (sql.Result, error) {
	r.queries = append(r.queries, q)
	r.args = append(r.args, a)
	return nil, nil
}

func (r *recordingDB) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, errors.New("not used")
}

// countingChain records whether the settlement logs were asked for.
type countingChain struct {
	*fakeChain
	logQueries int
}

func (c *countingChain) SettledLogs(ctx context.Context, k [20]byte, kind uint8, h [32]byte, b uint64) ([]SettledLog, error) {
	c.logQueries++
	return c.fakeChain.SettledLogs(ctx, k, kind, h, b)
}

func TestAnUnusedLegAsksForNoLogs(t *testing.T) {
	c := &countingChain{fakeChain: chainAt(1500)}
	got, err := Evaluate(context.Background(), c, openLeg())
	if err != nil || got.State != Settling || c.logQueries != 0 {
		t.Fatalf("%+v %v, %d log queries", got, err, c.logQueries)
	}
	c.used[tx] = true
	c.logs = []SettledLog{{EVMTx: [32]byte{9}, Block: 49, Leaf: leaf}}
	if got, err = Evaluate(context.Background(), c, openLeg()); err != nil || got.State != Settled || c.logQueries != 1 {
		t.Fatalf("%+v %v, %d log queries", got, err, c.logQueries)
	}
}
