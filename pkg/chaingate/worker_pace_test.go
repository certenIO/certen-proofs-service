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
	is("one can go now", time.Second)
	w.paused = map[string]pause{"relay/f": {until: time.Now().Add(time.Hour)}}
	is("one is paused for long, another has to become final", 6*time.Second)
	delete(orders.byKey, "relay/d")
	is("one is paused for long", 12*time.Second)
	w.paused["relay/f"] = pause{until: time.Now().Add(5 * time.Second)}
	if got := w.pace(); got <= 4*time.Second || got > 5*time.Second {
		t.Errorf("until its pause ends: %s", got)
	}
	put("g", "relay", 84532, Queued)
	is("another one can go now", time.Second)
	delete(orders.byKey, "relay/g")
	w.sender.outbox.byN = map[uint64]*outboxEntry{7: {Nonce: 7}}
	is("a transaction without an order is in flight", time.Second)
}
