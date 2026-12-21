package chaingate

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The alarm for an order that is long in flight comes once, and again only after the same time.
func TestAlarmForALongFlightIsNotRepeatedAtEachPass(t *testing.T) {
	o := &Order{ID: "a", Job: "relay", Chain: 1, State: Sent}
	var said []string
	w := &worker{chain: &chain{id: 1}, job: "relay", orders: &orderStore{byKey: map[string]*Order{o.key(): o}}, stuck: time.Hour,
		flying: map[string]time.Time{o.key(): time.Now().Add(-2 * time.Hour)}, called: map[string]time.Time{},
		logf: func(f string, a ...interface{}) { said = append(said, fmt.Sprintf(f, a...)) }}
	for i := 0; i < 3; i++ {
		w.watchFlight()
	}
	if len(said) != 1 || !strings.HasPrefix(said[0], "ALARM chain 1 relay: order a ") {
		t.Fatalf("%d alarms: %q", len(said), said)
	}
	w.called[o.key()] = time.Now().Add(-time.Hour)
	if w.watchFlight(); len(said) != 2 {
		t.Fatalf("%d alarms after another hour", len(said))
	}
	o.State = Mined
	w.watchFlight()
	if len(w.flying) != 0 || len(w.called) != 0 {
		t.Fatalf("what is no longer in flight is kept: %v %v", w.flying, w.called)
	}
}
