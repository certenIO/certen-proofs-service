package authority

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// Bytes that Accumulate's library carries along without knowing them make no body and no ledger: the SDK takes none.
func TestUnknownBytesAreNoBodyAndNoLedger(t *testing.T) {
	body, err := (&protocol.SendTokens{To: []*protocol.TokenRecipient{{Url: url.MustParse("acc://a.acme/tokens")}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := (&protocol.SystemLedger{Url: url.MustParse("acc://dn.acme/ledger"), Index: 5}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeBody(body); err != nil {
		t.Fatal("the honest body: ", err)
	}
	if _, _, _, _, err := systemAccount(ledger); err != nil {
		t.Fatal("the honest ledger: ", err)
	}
	for _, more := range [][]byte{{0x1e, 0x05}, {0x1f, 0x03, 0x61, 0x62, 0x63}} {
		if _, err := decodeBody(append(body[:len(body):len(body)], more...)); err == nil {
			t.Errorf("a body with %x behind it is taken", more)
		}
		if _, _, _, _, err := systemAccount(append(ledger[:len(ledger):len(ledger)], more...)); err == nil {
			t.Errorf("a ledger with %x behind it is taken", more)
		}
	}
}

func finding(err error) string {
	var f *Finding
	if errors.As(err, &f) {
		return f.Name
	}
	return fmt.Sprint(err)
}

// A delegated signature around a vote, or one delegated more often than Accumulate takes, on the signature chain of a page: the SDK refuses the chain.
func TestASignatureThatIsNoKeyOnAPagesChainIsRefused(t *testing.T) {
	vote := one{"type": uint64(authorityVote)}
	deep := one{"type": uint64(2)}
	for range deepest + 1 {
		deep = one{"type": uint64(delegated), "delegator": "acc://a.acme/book/1", "signature": deep}
	}
	for name, v := range map[string]one{
		"around a vote": {"type": uint64(delegated), "delegator": "acc://a.acme/book/1", "signature": vote},
		"too deep":      deep,
	} {
		c := &checker{}
		_, ok, err := c.ballot(&account{url: "acc://a.acme/book/1"}, item{value: v}, nil)
		if ok || finding(err) != "authority_chain" {
			t.Errorf("%s: %v %s", name, ok, finding(err))
		}
	}
}

// A transaction's id is its hash and its principal: the SDK compares all of it.
func TestAVoteForTheSameHashOfAnotherAccountIsNoVoteForThis(t *testing.T) {
	tx := [32]byte{1, 2, 3}
	here, elsewhere := fmt.Sprintf("acc://%x@a.acme/data", tx), fmt.Sprintf("acc://%x@b.acme/data", tx)
	for name, x := range map[string]struct{ paid, voted, want string }{
		"the payment": {elsewhere, elsewhere, "authority_start"},
		"the vote":    {here, elsewhere, "authority_missing"},
	} {
		chain := func(name string, e ...item) *opened { return &opened{name: name, count: uint64(len(e)), entries: e} }
		principal := &account{url: "acc://a.acme/data", kind: dataAccount, chains: map[string]*opened{
			"main":            chain("main", item{hash: tx}),
			"signature-index": chain("signature-index", item{source: 1, block: 9}),
			"signature": chain("signature",
				item{message: true, value: one{"type": uint64(creditPayment), "initiator": true, "txID": x.paid}},
				item{at: 1, value: one{"type": uint64(authorityVote), "txID": x.voted, "vote": uint64(1), "authority": "acc://a.acme/book"}}),
		}}
		c := &checker{f: Facts{Account: principal.url, Tx: tx, Height: 10}, accounts: []*account{principal}}
		if _, err := c.votes(); finding(err) != x.want {
			t.Errorf("%s of another account: %s, not %s", name, finding(err), x.want)
		}
	}
}

// Go's decoder takes a member whose name differs in case for the one it knows. Here no such name is taken, on any level: not even one that keeps the order of the names.
func TestNoMemberOfAnAdditionIsTakenUnderAnotherSpelling(t *testing.T) {
	h := "0x" + strings.Repeat("ab", 32)
	a := &evidence.Authority{Core: h, Header: evidence.AuthorityHeader{AppHash: h, Aunts: []string{h, h, h, h}, Height: "7"}, Roots: []evidence.AuthorityRoot{},
		Accounts: []evidence.AuthorityAccount{{E1: h, E3: h, State: "0x01", Path: []evidence.AuthorityHop{{Hash: h, Right: true}}, Chains: []evidence.AuthorityChain{{Name: "main",
			Nodes: []evidence.AuthorityNode{{Hash: h, Height: 1}, {Data: "0x02"}, {Body: "0x03", Header: "0x04"}, {Body: "0x03", Header: "0x04", Signature: "0x05"}}}}}}}
	raw, err := evidence.Bytes(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(raw, h); err != nil {
		t.Fatal("the honest addition: ", err)
	}
	names := regexp.MustCompile(`"[A-Za-z0-9]+":`).FindAllIndex(raw, -1)
	if len(names) != 29 {
		t.Fatalf("only %d names in %s", len(names), raw)
	}
	for _, at := range names {
		name := string(raw[at[0]:at[1]])
		for _, other := range []string{strings.ToUpper(name), strings.ToUpper(name[:2]) + name[2:], name[:len(name)-3] + strings.ToUpper(name[len(name)-3:])} {
			if other == name {
				continue
			}
			if _, err := parse([]byte(string(raw[:at[0]])+other+string(raw[at[1]:])), h); finding(err) != "authority_form" {
				t.Errorf("%s spelled %s at %d: %v", name, other, at[0], err)
			}
		}
	}
}
