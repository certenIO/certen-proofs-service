package worker

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func TestExecutionsThatNoLegExplains(t *testing.T) {
	w, c, l := alone(t)
	now := time.Unix(1797300000, 0)
	w.Now = func() time.Time { return now }
	var heard []string
	w.Log = func(f string, a ...any) {
		if s := fmt.Sprintf(f, a...); strings.HasPrefix(s, "ALARM") {
			heard = append(heard, s)
		}
	}
	kernel := common.HexToAddress(l.Kernel)
	log := func(block uint64, tx byte, topic common.Hash, of string) types.Log {
		return types.Log{Address: kernel, BlockNumber: block, TxHash: common.Hash{tx}, Topics: []common.Hash{topic, common.HexToHash(of), {}}, Data: make([]byte, 32)}
	}
	at := lights.Cursor{}
	more := func(to uint64, logs ...types.Log) {
		t.Helper()
		next := lights.Cursor{Number: to, Hash: common.Hash{byte(to)}}
		if err := w.Store.AddLogs(ctx, base, []common.Address{kernel}, at, next, logs); err != nil {
			t.Fatal(err)
		}
		at = next
	}
	look := func(want int) {
		t.Helper()
		for range 3 {
			if err := w.strange(ctx, c, nil); err != nil {
				t.Fatal(err)
			}
			now = now.Add(40 * time.Minute)
		}
		if len(heard) != want {
			t.Fatalf("%d alarms, want %d: %s", len(heard), want, strings.Join(heard, "\n"))
		}
	}
	mine := l.TxHash
	other := common.Hash{0x99}
	twin := log(8, 3, executed, "0x77")
	twin.Index = 1
	more(10, log(5, 1, kernelCreated, mine), log(6, 2, executed, mine), log(8, 3, executed, other.Hex()), twin)
	look(1)
	for _, want := range []string{"ALARM transaction " + common.Hash{3}.Hex() + " in block 8 on chain 84532, of kernel " + l.Kernel, unexplained, other.Hex()} {
		if !strings.Contains(heard[0], want) {
			t.Errorf("the alarm does not say %s: %s", want, heard[0])
		}
	}
	now = now.Add(100 * time.Hour)
	look(1) // once, and not every day
	c.odd, c.explained, c.lookedBack = nil, nil, false
	look(1) // nor after a start

	// The same payment under the other kind is not what the leg says.
	more(20, log(15, 4, controlApplied, mine))
	look(2)

	// A person has looked at it.
	if err := w.Store.CloseAlarm(ctx, strangeSubject(l.Kernel, common.Hash{4}.Hex(), 15, base), "eva", "known", false); err != nil {
		t.Fatal(err)
	}
	look(2)

	// The logs are thrown away and read again: it is not a new one.
	if err := w.Store.DropLogs(ctx, base, kernel); err != nil {
		t.Fatal(err)
	}
	legs := []store.Leg{l}
	if err := w.strange(ctx, c, legs); err != nil {
		t.Fatal(err)
	}
	at = lights.Cursor{}
	more(20, log(6, 2, executed, mine), log(8, 3, executed, other.Hex()), log(15, 4, controlApplied, mine))
	if err := w.strange(ctx, c, legs); err != nil {
		t.Fatal(err)
	}
	look(2)

	// Its leg comes late, and the trouble is over.
	late := l
	late.TxHash = other.Hex()
	if err := w.Store.AddLeg(ctx, late); err != nil {
		t.Fatal(err)
	}
	look(2)
	if all, _ := w.Store.Troubles(ctx); len(all) != 0 {
		t.Errorf("%+v", all)
	}
}

// One whose leg comes within the hour is nobody's business.
func TestAnExecutionBeforeItsLeg(t *testing.T) {
	w, c, l := alone(t)
	now := time.Unix(1797300000, 0)
	w.Now = func() time.Time { return now }
	kernel, tx := common.HexToAddress(l.Kernel), common.Hash{0x99}
	if err := w.Store.AddLogs(ctx, base, []common.Address{kernel}, lights.Cursor{}, lights.Cursor{Number: 10, Hash: common.Hash{1}},
		[]types.Log{{Address: kernel, BlockNumber: 5, TxHash: common.Hash{3}, Topics: []common.Hash{executed, tx, {}}}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := w.strange(ctx, c, nil); err != nil {
			t.Fatal(err)
		}
		now = now.Add(50 * time.Minute)
		late := l
		late.TxHash = tx.Hex()
		if err := w.Store.AddLeg(ctx, late); err != nil {
			t.Fatal(err)
		}
	}
	if all, _ := w.Store.Alarms(ctx); len(all) != 0 {
		t.Errorf("%+v", all)
	}
}

// The whole round, on a chain with the history of a kernel: one of its executions has no leg here. The nodes are asked nothing more for it.
func TestTheRoundTellsAnUnexplainedExecution(t *testing.T) {
	w := start(t)
	block := w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cff7, cff7Time)
	if other := w.leg(cfdc, cfdcTime); other.Kernel != l.Kernel {
		t.Fatal("two kernels")
	}
	add(t, x, l)
	look(t, x, l)
	later(x, 2*time.Hour)
	if err := x.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := x.Store.Alarms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, logs, err := x.Store.Logs(ctx, base, common.HexToAddress(l.Kernel))
	if err != nil {
		t.Fatal(err)
	}
	want, got := map[string]bool{}, map[string]bool{} // every run of the kernel but the leg's own
	for _, r := range logs {
		if (r.Topics[0] == executed || r.Topics[0] == controlApplied) && r.Topics[1].Hex() != l.TxHash {
			want[strangeSubject(l.Kernel, r.TxHash.Hex(), r.BlockNumber, base)] = true
		}
	}
	for _, a := range all {
		if a.Kind == unexplained {
			got[a.Subject] = true
		}
	}
	mine := slices.ContainsFunc(slices.Collect(maps.Keys(got)), func(s string) bool {
		return strings.Contains(s, fmt.Sprintf(" in block %d on chain %d, of kernel %s", block, base, l.Kernel))
	})
	if !mine || !maps.Equal(want, got) {
		t.Fatalf("%v\nwant %v", got, want)
	}
}
