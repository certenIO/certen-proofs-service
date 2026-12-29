package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// Accumulate's library panics when it writes some bodies again that it has read. Such a body is none, as for the SDK, and the reading goes on.
func TestABodyThatAccumulatesLibraryCannotWriteIsNone(t *testing.T) {
	for _, b := range []protocol.TransactionBody{&protocol.UpdateAccountAuth{}, &protocol.NetworkMaintenance{}} {
		raw, err := b.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeBody(raw); err != nil {
			t.Errorf("the honest %v: %v", b.Type(), err)
		}
		if _, err := decodeBody(append(raw, 2, 1, 0)); err == nil { // an operation without a kind
			t.Errorf("a %v with an operation of no kind is taken", b.Type())
		}
	}
}

// An id is a hash and an account. On the chain of a page, a delegate's vote for the same hash on another account is no vote for this transaction.
func TestADelegatesVoteForTheSameHashOfAnotherAccountIsNone(t *testing.T) {
	tx := [32]byte{1, 2, 3}
	page := &account{url: "acc://a.acme/book/1"}
	c := &checker{f: Facts{Account: "acc://a.acme/data", Tx: tx}}
	for id, want := range map[string]bool{
		"acc://" + hexed(tx[:]) + "@a.acme/data": true,
		"acc://" + hexed(tx[:]) + "@b.acme/data": false,
	} {
		b, ok, err := c.ballot(page, item{value: one{"type": uint64(authorityVote), "txID": id, "vote": uint64(1), "authority": "acc://d.acme/book", "delegator": []any{page.url}}}, nil)
		if err != nil || ok != want || ok && b.who.delegate != "acc://d.acme/book" {
			t.Errorf("%s: %v %+v %v", id, ok, b, err)
		}
	}
}

// The builder follows no such vote either: on the principal's chain only a vote for this transaction leads to a page.
func TestTheBuilderFollowsOnlyVotesForThisTransaction(t *testing.T) {
	k := newKermit(t)
	x := oneBook
	f := x.facts(t, k, commitAt(t, x.commit))
	var records []json.RawMessage
	for i := uint64(0); k.chains[x.account]["signature"][i] != nil; i++ {
		records = append(records, k.chains[x.account]["signature"][i])
	}
	if len(records) != 3 {
		t.Fatal(len(records), " entries were recorded, and the last is the vote")
	}
	elsewhere := bytes.ReplaceAll(records[2], []byte(x.tx+"@zklc-kt-79009d.acme/dl-kernel"), []byte(x.tx+"@zklc-kt-79009d.acme/another"))
	for name, c := range map[string]struct {
		vote json.RawMessage
		page bool
	}{"for this": {records[2], true}, "for the same hash on another account": {elsewhere, false}} {
		followed := false
		b := &builder{by: map[string]*draft{}, own: &place{id: "acc://bvn-BVN1.acme", block: x.height - 1}, c: &checker{f: f}, s: func(_ context.Context, scope string, _ map[string]any) (json.RawMessage, error) {
			followed = followed || lower(scope) == "acc://zklc-kt-79009d.acme/dlbook/1"
			return nil, errors.New("away")
		}}
		d := &draft{b: b, account: account{url: lower(x.account), chains: map[string]*opened{}}}
		signature := &series{d: d, name: "signature", count: 3, known: map[uint64]*known{}, want: map[uint64]*item{}}
		for i, raw := range []json.RawMessage{records[0], records[1], c.vote} {
			var r struct {
				Value struct{ Message json.RawMessage }
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			whole, err := messageBytes(r.Value.Message)
			if err != nil {
				t.Fatal(err)
			}
			var it item
			if err := it.openMessage(whole); err != nil {
				t.Fatal(err)
			}
			value, _ := json.Marshal(r.Value)
			signature.known[uint64(i)] = &known{hash: it.hash, value: value, expanded: true}
		}
		if v := signature.contents(2).value; v.num("type") != authorityVote || v.num("vote") != 0 {
			t.Fatal(name, ": no vote: ", v)
		}
		d.all = []*series{signature, {d: d, name: "signature-index", count: 1, known: map[uint64]*known{0: {hash: indexEntry(2, x.height-1)}}, want: map[uint64]*item{}},
			{d: d, name: "main", count: x.index + 1, known: map[uint64]*known{x.index: {hash: f.Tx}}, want: map[uint64]*item{}}}
		b.by[d.url] = d
		if err := b.principal(context.Background()); followed != c.page || (err == nil) == c.page {
			t.Errorf("a vote %s: the page is read: %v, %v", name, followed, err)
		}
	}
}

// Bytes that Accumulate's library does not know make a body none wherever they stand, also inside a value of the body.
func TestUnknownBytesInsideAValueMakeABodyNone(t *testing.T) {
	recipient, err := (&protocol.TokenRecipient{Url: protocol.AccountUrl("a.acme", "tokens")}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, more := range [][]byte{nil, {9, 1}} {
		value := append(bytes.Clone(recipient), more...)
		raw := append([]byte{1, byte(protocol.TransactionTypeSendTokens), 4, byte(len(value))}, value...)
		if _, err := decodeBody(raw); (err == nil) != (more == nil) {
			t.Errorf("a recipient with % x behind it: %v", more, err)
		}
	}
}
