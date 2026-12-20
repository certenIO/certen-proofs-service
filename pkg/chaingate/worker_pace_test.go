package chaingate

import (
	"testing"
	"time"
)

// An idle wallet asks the providers seldom, one with a payment under way as often as before.
func TestPaceFollowsTheWork(t *testing.T) {
	orders := &orderStore{byKey: map[string]*Order{}}
	w := &worker{chain: &chain{id: 84532}, job: "relay", every: time.Second, orders: orders, sender: &txSender{outbox: &txOutbox{}}}
	put := func(id, job string, chain int64, s State) {
		o := &Order{ID: id, Job: job, Chain: chain, State: s}
		orders.byKey[o.key()] = o
	}
	is := func(what string, want time.Duration) {
		t.Helper()
		if got := w.pace(); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	is("nothing to do", 12*time.Second)
	put("a", "relay", 84532, Final)
	put("b", "deploy", 84532, Queued)
	put("c", "relay", 2017, Sent)
	is("only what is over or belongs to others", 12*time.Second)
	put("d", "relay", 84532, Mined)
	is("one has to become final", 6*time.Second)
	put("e", "relay", 84532, Sent)
	is("one is in flight", time.Second)
	delete(orders.byKey, "relay/e")
	put("f", "relay", 84532, Queued)
	is("one waits", time.Second)
}
