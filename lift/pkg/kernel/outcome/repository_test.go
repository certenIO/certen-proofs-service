package outcome

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// Not lifted: two of the source's tests make a row with FromCertified, which takes the validator's observation type. Here
// the row that function returns is written out; the rest is the source's text.
func TestRepositoryWritesFollowTheMigrationConstraints(t *testing.T) {
	db := &recordingDB{}
	repo := &Repository{DB: db}
	ctx := context.Background()
	l := openLeg()
	l.State = Settled
	l.SettledTx, l.SettledBlock = [32]byte{1}, 49
	if err := repo.SaveLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	a := db.args[0]
	if a[11] != Settled || a[12] != nil || a[13] == nil || a[14] != int64(49) || a[10] != nil {
		t.Fatalf("settled row: %v", a)
	}
	r := LegRecord{TxHash: tx, State: Refused, Reason: "kernel_rule:D-4: x"}
	_ = repo.SaveLeg(ctx, r)
	a = db.args[1]
	if a[3] != nil || a[6] != nil || a[11] != Refused || a[12] != "kernel_rule:D-4: x" {
		t.Fatalf("refused row: %v", a)
	}
	_ = repo.RecordAttempt(ctx, Attempt{TxHash: tx, ChainID: big.NewInt(1), Outcome: AttemptEstimateReverted, Error: "execution reverted"})
	a = db.args[2]
	if a[3] != AttemptEstimateReverted || a[4] != nil || a[6] != "execution reverted" {
		t.Fatalf("attempt row: %v", a)
	}
	if !strings.Contains(db.queries[0], "WHERE kernel_intent_legs.state IN ('certifying', 'settling')") {
		t.Fatal("terminal legs must never be rewritten")
	}
}

func TestEachExpiryReasonIsReadFromTheChain(t *testing.T) {
	// window_passed: unused at a finalized block whose time is past notAfter.
	got, _ := Evaluate(context.Background(), chainAt(2001), openLeg())
	if got.State != Expired || got.Reason != ReasonWindowPassed {
		t.Fatalf("window: %+v", got)
	}
	// Exactly at notAfter the leg can still run.
	got, _ = Evaluate(context.Background(), chainAt(2000), openLeg())
	if got.State != Settling {
		t.Fatalf("at notAfter: %+v", got)
	}
	// epoch_moved: even inside the window.
	c := chainAt(1500)
	c.epoch = [32]byte{0x55}
	got, _ = Evaluate(context.Background(), c, openLeg())
	if got.State != Expired || got.Reason != ReasonEpochMoved {
		t.Fatalf("epoch: %+v", got)
	}
	// after_tx_unused: the window passed and the leg's afterTx never ran.
	l := openLeg()
	l.Leg.AfterTx = prior
	got, _ = Evaluate(context.Background(), chainAt(2001), l)
	if got.State != Expired || got.Reason != ReasonAfterTxUnused {
		t.Fatalf("afterTx: %+v", got)
	}
	// afterTx ran but this one did not: window_passed.
	c = chainAt(2001)
	c.used[prior] = true
	got, _ = Evaluate(context.Background(), c, l)
	if got.State != Expired || got.Reason != ReasonWindowPassed {
		t.Fatalf("afterTx ran: %+v", got)
	}
	// executed_after_window is set at certification (section 2) and carried through.
	recs := []LegRecord{{TxHash: tx, State: Expired, Reason: ReasonExecutedAfterWindow, Leg: openLeg().Leg}}
	// A terminal leg is not re-read.
	if g, err := Evaluate(context.Background(), &fakeChain{err: errors.New("unreachable")}, recs[0]); err != nil || g.State != Expired {
		t.Fatal("terminal leg re-read")
	}
}
