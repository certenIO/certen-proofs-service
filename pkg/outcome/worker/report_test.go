package worker

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The report has what a person was called for and what is not over. Its time is that of the chain which is furthest behind.
func TestReport(t *testing.T) {
	t.Parallel()
	now := time.Unix(1797000000, 0)
	w := &Worker{Store: store.NewMemory(), Now: func() time.Time { return now }, Log: t.Logf}
	for _, x := range [][2]string{{"a", "log_gap"}, {"b", "kernel_not_deployed"}, {"c", stillHeld}, {"d", stillFinal + ":77"}, {"e", reset}} {
		if err := w.trouble(ctx, x[0], x[1], "why"); err != nil {
			t.Fatal(err)
		}
	}
	got := func() (at int64, out map[string][3]string) {
		t.Helper()
		raw, err := w.Report(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			At     int64
			Alarms map[string][3]string
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r.At, r.Alarms
	}
	const step = "docker logs of the outcome worker, the lines with this name"
	first := map[string][3]string{"e: " + reset: {"urgent", "e: " + reset + ", since 2026-12-11 14:40 UTC", step}}
	if at, a := got(); at != now.Unix() || !reflect.DeepEqual(a, first) {
		t.Errorf("at once: %d %v", at, a)
	}
	one, two := new(Chain), new(Chain)
	w.beats.Store(one, now.Add(-time.Minute))
	w.beats.Store(two, now.Add(-time.Hour))
	named := &Worker{Now: w.Now}
	named.Beat("gate")
	named.beats.Store((*Chain)(nil), now)
	named.beats.Store(&Chain{Chain: &chain.Chain{ID: 84532}}, now.Add(-time.Minute))
	if b := named.Beats(); !reflect.DeepEqual(b, map[string]time.Time{"gate": now, "legs of no chain": now, "chain 84532": now.Add(-time.Minute)}) {
		t.Error(b)
	}
	began := now
	now = now.Add(25 * time.Hour)
	for _, x := range [][2]string{{"a", "log_gap"}, {"b", "kernel_not_deployed"}, {"c", stillHeld}, {"d", stillFinal + ":77"}} {
		if err := w.trouble(ctx, x[0], x[1], "why"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Store.TroubleOver(ctx, "e"); err != nil {
		t.Fatal(err)
	}
	since := ", since 2026-12-11 14:40 UTC"
	if at, a := got(); at != began.Add(-time.Hour).Unix() || !reflect.DeepEqual(a, map[string][3]string{
		"a: log_gap": {"urgent", "a: log_gap" + since, step}, "b: kernel_not_deployed": {"warn", "b: kernel_not_deployed" + since, step},
		"c: " + stillHeld: {"urgent", "c: " + stillHeld + since, step}, "d: " + stillFinal: {"urgent", "d: " + stillFinal + ":77" + since, step}}) {
		t.Errorf("a day later: %d %v", at, a)
	}
}
