package worker

import (
	"errors"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// The leg is known, and what is recorded of it does not explain the run: it is recorded as not executed, or by another transaction, or it has run twice.
func TestARunAgainstTheRecord(t *testing.T) {
	t.Parallel()
	ran := func(tx byte) store.State {
		return store.State{Phase: store.Verified, Status: "executed", Tx: common.Hash{tx}.Hex(), Block: 6, BlockHash: "0xa6", Evidence: "0x01", File: "0x02"}
	}
	not := store.State{Phase: store.Verified, Status: "not_executed", Reason: "window_passed", Block: 4, BlockHash: "0xa4", Evidence: "0x03", File: "0x04"}
	type run struct {
		block uint64
		index uint
		tx    byte
	}
	for name, x := range map[string]struct {
		own  store.State
		now  *store.State // a correction
		gone bool         // the block is replaced, and nobody knows by what
		runs []run
		want string // the transactions of which somebody is told
	}{
		"as it is recorded":               {ran(2), nil, false, []run{{6, 0, 2}}, ""},
		"not executed":                    {not, nil, false, []run{{6, 0, 2}}, "2"},
		"twice":                           {ran(2), nil, false, []run{{6, 0, 2}, {16, 0, 3}}, "3"},
		"twice in one transaction":        {ran(2), nil, false, []run{{6, 0, 2}, {6, 1, 2}}, "2"},
		"nothing is known yet":            {store.State{}, nil, false, []run{{6, 0, 2}}, ""},
		"corrected to executed":           {not, new(ran(2)), false, []run{{6, 0, 2}}, ""},
		"corrected to not executed":       {ran(2), &not, false, []run{{6, 0, 2}}, "2"},
		"it is being judged once more":    {not, nil, true, []run{{6, 0, 2}}, ""},
		"another transaction is recorded": {ran(9), nil, false, []run{{6, 0, 2}}, "2"},
	} {
		w, c, l := alone(t)
		now := time.Unix(1797300000, 0)
		w.Now = func() time.Time { return now }
		set(t, w, l, x.own)
		if x.now != nil || x.gone {
			if err := w.Store.Correct(ctx, store.Correction{Key: l.Key, About: store.Replaced, Number: x.own.Block, Hash: x.own.BlockHash, Found: "0xff"}); err != nil {
				t.Fatal(err)
			}
		}
		if x.now != nil {
			if err := errors.Join(w.Store.PutFile(ctx, x.now.File, []byte("x")), w.Store.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: x.now.Block, Hash: x.now.BlockHash, State: x.now})); err != nil {
				t.Fatal(err)
			}
		}
		kernel := common.HexToAddress(l.Kernel)
		var logs []types.Log
		for _, r := range x.runs {
			logs = append(logs, types.Log{Address: kernel, BlockNumber: r.block, Index: r.index, TxHash: common.Hash{r.tx}, Topics: []common.Hash{executed, common.HexToHash(l.TxHash), {}}, Data: make([]byte, 32)})
		}
		if err := w.Store.AddLogs(ctx, base, []common.Address{kernel}, lights.Cursor{}, lights.Cursor{Number: 20, Hash: common.Hash{20}}, logs); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			if err := w.strange(ctx, c, []store.Leg{l}); err != nil {
				t.Fatal(err)
			}
			now = now.Add(40 * time.Minute)
		}
		got := ""
		all, _ := w.Store.Alarms(ctx)
		for _, a := range all {
			for tx := byte(1); tx < 10; tx++ {
				if a.Kind == unexplained && strings.Contains(a.Subject, common.Hash{tx}.Hex()) {
					got += fmt.Sprint(tx)
				}
			}
		}
		if got != x.want || len(all) != len(x.want) {
			t.Errorf("%s: %q %+v, want %q", name, got, all, x.want)
		}
	}
}
