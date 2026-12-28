package accumulate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Four entries of main chains on Kermit, as its API gave them on 2026-12-24: the creation of a data account, whose header has 64 bytes, an entry of
// one item, an entry of many, and a change of the authorities.
//
//go:embed testdata/ledger.json
var ledger []byte

//go:embed testdata/hash_locks.txt
var hashLocks string

const narrow = "0fea01949e0e95b697993005b9aa49bb80d0e9abfc23fe94d32ec5ed4b9e314f"

// chainOf serves records as the main chain of any account, page by page. edit changes an answer.
func chainOf(t *testing.T, records []json.RawMessage, page int, edit func(asked int, answer map[string]any)) Node {
	t.Helper()
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Params struct {
				Query struct {
					Range struct {
						Start, Count int
						Expand       bool
					}
				}
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		g := q.Params.Query.Range
		out := []any{}
		for i := g.Start; i < min(g.Start+min(g.Count, page), len(records)); i++ {
			var m map[string]any
			_ = json.Unmarshal(records[i], &m)
			if m["index"] = i; i == 0 {
				delete(m, "index")
			}
			if !g.Expand {
				delete(m, "value")
			}
			out = append(out, m)
		}
		a := map[string]any{"records": out, "start": g.Start, "total": len(records), "lastBlockTime": "2026-12-24T12:54:05Z"}
		if edit != nil {
			edit(asked, a)
		}
		asked++
		_ = json.NewEncoder(w).Encode(map[string]any{"result": a})
	}))
	t.Cleanup(srv.Close)
	return Node{"a", srv.URL, nil}
}

func kermitLedger(t *testing.T) (list []json.RawMessage, pinned map[[32]byte]bool) {
	t.Helper()
	if err := json.Unmarshal(ledger, &list); err != nil || len(list) != 4 {
		t.Fatal(len(list), err)
	}
	h, _ := hex.DecodeString(narrow)
	return list, map[[32]byte]bool{[32]byte(h): true}
}

func TestMain4(t *testing.T) {
	list, pinned := kermitLedger(t)
	ctx := context.Background()
	for _, page := range []int{50, 1, 3} {
		got, at, err := chainOf(t, list, page, nil).Main(ctx, "acc://a.acme/x", 0, pinned)
		if err != nil || len(got) != 4 || at.Unix() != 1798116845 {
			t.Fatal(len(got), at.Unix(), err)
		}
		for i, x := range got {
			var r struct{ Entry string }
			_ = json.Unmarshal(list[i], &r)
			if hex.EncodeToString(x.Hash[:]) != r.Entry {
				t.Errorf("entry %d", i)
			}
			if want := []int{0, 1, 38, 0}[i]; (len(x.Data) == 1) != (want == 1) || (x.Data == nil) != (want == 0) {
				t.Errorf("entry %d has %d items", i, len(x.Data))
			}
			if !x.Shown || len(x.Signatures) == 0 {
				t.Errorf("entry %d: who began it is not shown: %+v", i, x.Signatures)
			}
		}
		// the key that MA's writer has on its page
		if s := got[1].Signatures; len(s) != 1 || s[0].Signer != "acc://certen-mnattest-wb.acme/book/2" || hex.EncodeToString(s[0].KeyHash[:4]) != "8db7de22" {
			t.Errorf("%+v", s)
		}
	}
	if got, _, err := chainOf(t, list, 50, nil).Main(ctx, "acc://a.acme/x", 3, nil); err != nil || len(got) != 1 {
		t.Error("from the third on: ", len(got), err)
	}
	if got, _, err := chainOf(t, list, 50, nil).Main(ctx, "acc://a.acme/x", 4, nil); err != nil || len(got) != 0 {
		t.Error("nothing new: ", len(got), err)
	}
	records := func(a map[string]any) []any { return a["records"].([]any) }
	in := func(v any, path ...string) map[string]any {
		for _, p := range path {
			v = v.(map[string]any)[p]
		}
		return v.(map[string]any)
	}
	for name, x := range map[string]struct {
		pinned map[[32]byte]bool
		edit   func(asked int, a map[string]any)
		want   string
	}{
		"a header of 64 bytes": {nil, nil, "64 bytes"},
		"a part from a node that is behind": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				a["lastBlockTime"] = "2026-12-24T12:54:04Z"
			}
		}, "behind"},
		"no time":         {pinned, func(_ int, a map[string]any) { delete(a, "lastBlockTime") }, "how far"},
		"fewer than said": {pinned, func(_ int, a map[string]any) { a["total"] = 5 }, "of 5 entries"},
		"more than said":  {pinned, func(_ int, a map[string]any) { a["total"] = 3 }, "of 3 entries"},
		"one left out": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				a["records"], a["total"] = append(records(a)[:1:1], records(a)[2:]...), 3
			}
		}, "another place"},
		"another hash": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				records(a)[1].(map[string]any)["entry"] = strings.Repeat("ab", 32)
			}
		}, "another hash"},
		"another item": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				in(records(a)[1], "value", "message", "transaction", "body", "entry")["data"] = []string{"00"}
			}
		}, "another hash"},
		"another authority": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				in(records(a)[3], "value", "message", "transaction", "body")["operations"] = []any{map[string]any{"type": "addAuthority", "authority": "acc://b.acme/book"}}
			}
		}, "another hash"},
		"no transaction": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				records(a)[2].(map[string]any)["value"] = map[string]any{"recordType": "error"}
			}
		}, "no transaction"},
		"a kind that nobody knows": {pinned, func(n int, a map[string]any) {
			if n > 0 {
				in(records(a)[1], "value", "message", "transaction", "body")["type"] = "burnCredits"
			}
		}, "not known here"},
	} {
		if got, _, err := chainOf(t, list, 50, x.edit).Main(ctx, "acc://a.acme/x", 0, x.pinned); err == nil || got != nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %d entries, %v", name, len(got), err)
		}
	}
}

// Main trusts one node, so that it takes no entry of 64 bytes that nobody has pinned, also when it is a data write; and nothing is read of an unknown one but a whole hash.
func TestWhatIsNotTaken(t *testing.T) {
	list, _ := kermitLedger(t)
	head := map[string]any{"principal": "acc://" + strings.Repeat("a", 23), "initiator": strings.Repeat("11", 32)}
	tx := map[string]any{"header": head, "body": map[string]any{"type": "writeData", "entry": map[string]any{"type": "doubleHash", "data": []string{"aa"}}}}
	raw, _ := json.Marshal(tx)
	x, _, err := identify(raw)
	if err != nil || !x.narrow {
		t.Fatal(x, err)
	}
	put := func(hash string, tx any) Node {
		return chainOf(t, list, 50, func(asked int, a map[string]any) {
			if asked%2 == 1 {
				r := a["records"].([]any)[0].(map[string]any)
				r["entry"], r["value"] = hash, map[string]any{"message": map[string]any{"transaction": tx}}
			}
		})
	}
	n := put(hex.EncodeToString(x.Hash[:]), tx)
	if _, _, err := n.Main(context.Background(), "acc://a.acme/x", 1, nil); err == nil || !strings.Contains(err.Error(), "64 bytes") {
		t.Error("a data write with a header of 64 bytes: ", err)
	}
	if got, _, err := n.Main(context.Background(), "acc://a.acme/x", 1, map[[32]byte]bool{x.Hash: true}); err != nil || len(got) != 3 {
		t.Error("pinned: ", len(got), err)
	}
	strange := map[string]any{"header": head, "body": map[string]any{"type": "burnCredits"}}
	for hash, good := range map[string]bool{strings.Repeat("ab", 32): true, strings.Repeat("ab", 31): false, strings.Repeat("ab", 33): false, "": false, "zz": false} {
		if got, err := put(hash, strange).Shown(context.Background(), "acc://a.acme/x", 1); (err == nil) != good || good && got[0].Unread == "" {
			t.Errorf("an unknown one with the hash %q: %v", hash, err)
		}
	}
}

// The vectors are of Accumulate's own code (protocol.Transaction at 3236228f2): a lock does not hinder a data write, so a reader of the chain must be able to name it.
func TestAHashLock(t *testing.T) {
	for _, line := range strings.Split(strings.TrimSpace(hashLocks), "\n") {
		hash, raw, _ := strings.Cut(strings.TrimSpace(line), " ")
		x, _, err := identify([]byte(raw))
		if err != nil || hex.EncodeToString(x.Hash[:]) != hash || len(x.Data) != 1 {
			t.Errorf("%x %v: %s", x.Hash, err, raw)
		}
		if _, err := encode([]byte(raw)); !errors.Is(err, errLock) {
			t.Errorf("as a payment: %v", err)
		}
	}
	if _, _, err := identify([]byte(`{"header":{"principal":"acc://a.acme/l","hashLock":{"hashAlgorithm":"md5"}},"body":{"type":"writeData","entry":{"type":"doubleHash","data":["01"]}}}`)); err == nil || !strings.Contains(err.Error(), "md5") {
		t.Error("an unknown algorithm: ", err)
	}
}

// Several operators are asked by whoever takes a header of 64 bytes and a kind that is not known.
func TestShown(t *testing.T) {
	list, _ := kermitLedger(t)
	for _, x := range []struct {
		body  string
		entry bool
	}{
		{`{"type":"burnCredits"}`, false},
		{`{"type":"updateAccountAuth","operations":[{"type":"new"}]}`, false},
		{`{"type":"writeData","entry":{"type":"factom","data":["aa"]}}`, true},
		{`{"type":"writeData","entry":{"type":"doubleHash"}}`, true},
	} {
		n := chainOf(t, list, 50, func(asked int, a map[string]any) {
			if asked%2 == 1 {
				m := a["records"].([]any)[1].(map[string]any)["value"].(map[string]any)["message"].(map[string]any)["transaction"].(map[string]any)
				_ = json.Unmarshal([]byte(x.body), &m)
				m["body"] = json.RawMessage(x.body)
			}
		})
		got, err := n.Shown(context.Background(), "acc://a.acme/x", 0)
		var r struct{ Entry string }
		_ = json.Unmarshal(list[1], &r)
		if err != nil || len(got) != 4 || got[1].Unread == "" || got[1].Entry != x.entry || got[1].Data != nil || hex.EncodeToString(got[1].Hash[:]) != r.Entry || got[2].Unread != "" || len(got[2].Data) < 2 {
			t.Errorf("%s: %+v, %v", x.body, got, err)
		}
		if got, _, err := n.Main(context.Background(), "acc://a.acme/x", 1, nil); err == nil || got != nil {
			t.Errorf("%s: Main takes it: %+v", x.body, got)
		}
	}
}

// A header of 64 bytes: nothing of ours is written with one, and none is an intent, though the bytes are in order.
func TestAHeaderOf64Bytes(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	for name, narrow := range map[string]bool{"acc://a234567890.acme": true, "acc://a2345678901.acme": false} { // with an end the header has 43 bytes and the name
		_, _, err := Sign(Write{Account: name, Page: "acc://a.acme/book/1", Version: 1, Timestamp: 1, Expire: 1 << 32, Data: []byte("x")}, key)
		if (err != nil) != narrow {
			t.Errorf("%d letters: %v", len(name), err)
		}
	}
	for letters, narrow := range map[int]bool{28: false, 29: true, 30: false} {
		head := field(nil, 1, []byte("acc://"+strings.Repeat("a", letters-6)))
		head = append(append(head, 2), make([]byte, 32)...)
		raw := field(field(nil, 1, head), 2, field([]byte{1, 5}, 2, field([]byte{1, 3}, 2, []byte("x"))))
		if _, _, is, err := open(raw); err != nil || is != narrow || (len(head) == 64) != narrow {
			t.Fatal(letters, len(head), is, err)
		}
		if _, _, err := intent(raw); errors.Is(err, errForm) != narrow {
			t.Errorf("an intent, %d letters: %v", letters, err)
		}
	}
}

// Who signed is not in the hash. A signature that does not hold is none, and without the one in the header the node has not shown who began it.
func TestSignaturesAreChecked(t *testing.T) {
	list, _ := kermitLedger(t)
	whole := string(list[1])
	for name, x := range map[string]struct {
		old, new string
		count    int
		shown    bool
	}{
		"as it is":        {"", "", 1, true},
		"another key":     {`"publicKey": "0711ba`, `"publicKey": "0811ba`, 0, false},
		"another page":    {`"signer": "acc://certen-mnattest-wb.acme/book/2"`, `"signer": "acc://certen-mnattest-wb.acme/book/1"`, 0, false},
		"another time":    {`"timestamp": 1`, `"timestamp": 2`, 0, false},
		"another version": {`"signerVersion": 1`, `"signerVersion": 2`, 0, false},
		"left out":        {`"type": "ed25519"`, `"type": "other"`, 0, false},
	} {
		if !strings.Contains(whole, x.old) {
			t.Fatal(name)
		}
		got, err := written([]byte(strings.Replace(whole, x.old, x.new, 1)), 1)
		if err != nil || len(got.Signatures) != x.count || got.Shown != x.shown {
			t.Errorf("%s: %+v %v", name, got.Signatures, err)
		}
	}
	// a true signature that did not begin the transaction
	got, err := written(list[1], 1)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	s := signature{Type: "ed25519", PublicKey: hex.EncodeToString(key[32:]), Signer: "acc://b.acme/book/1", SignerVersion: 1, Timestamp: 7}
	s.Signature = hex.EncodeToString(ed25519.Sign(key, s.digest(key[32:], got.Hash)))
	raw, _ := json.Marshal(s)
	var m struct {
		Value struct{ Message, Signatures json.RawMessage }
	}
	_ = json.Unmarshal(list[1], &m)
	line := fmt.Sprintf(`{"index":1,"entry":"%x","value":{"message":%s,"signatures":{"records":[{"signatures":{"records":[{"message":{"signature":%s}}]}}]}}}`, got.Hash, m.Value.Message, raw)
	if got, err = written([]byte(line), 1); err != nil || len(got.Signatures) != 1 || got.Shown {
		t.Errorf("%+v %v", got, err)
	}
}

func TestSign(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	w := Write{Account: "acc://a.acme/results", Page: "acc://a.acme/book/2", Version: 3, Timestamp: 1797851438617741, Expire: 1797852000, Data: []byte(`{"a":1}`)}
	raw, hash, err := Sign(w, key)
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := Sign(w, key)
	if !bytes.Equal(raw, again) {
		t.Error("the same write gives other bytes")
	}
	var e struct {
		Signatures  []json.RawMessage
		Transaction []json.RawMessage
	}
	if err := json.Unmarshal(raw, &e); err != nil || len(e.Transaction) != 1 || len(e.Signatures) != 1 {
		t.Fatal(string(raw), err)
	}
	line := fmt.Sprintf(`{"entry":"%x","value":{"message":{"transaction":%s},"signatures":{"records":[{"signatures":{"records":[{"message":{"signature":%s}}]}}]}}}`, hash, e.Transaction[0], e.Signatures[0])
	x, err := written([]byte(line), 0)
	if err != nil || !x.Shown || x.Signatures[0] != (Signature{w.Page, sha256.Sum256(key[32:])}) || string(x.Data[0]) != string(w.Data) || x.Principal != w.Account {
		t.Fatalf("%+v %v", x, err)
	}
	other := w
	other.Expire++
	if _, h, _ := Sign(other, key); h == hash {
		t.Error("the end is not in the hash")
	}
	for _, bad := range []Write{{}, {w.Account, w.Page, 0, 1, 1, w.Data}, {w.Account, w.Page, 1, 0, 1, w.Data}, {w.Account, w.Page, 1, 1, 0, w.Data}, {w.Account, w.Page, 1, 1, 1, nil}} {
		if _, _, err := Sign(bad, key); err == nil {
			t.Errorf("signed: %+v", bad)
		}
	}
	if _, _, err := Sign(w, nil); err == nil {
		t.Error("signed without a key")
	}
}

func TestSubmitAndAccount(t *testing.T) {
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) }))
	defer srv.Close()
	n, ctx := Node{"a", srv.URL, nil}, context.Background()
	for a, good := range map[string]bool{
		`{"result":[{"success":true,"status":{"code":"pending"}}]}`:                           true,
		`{"result":[{"success":false,"message":"no"}]}`:                                       false,
		`{"result":[{"success":true,"status":{"error":{"message":"insufficient credits"}}}]}`: false,
		`{"result":[{"success":true},{"success":false,"message":"the second"}]}`:              false,
		`{"result":[]}`: false,
		`{"error":{"code":-33400,"message":"bad"}}`: false,
		`not json`: false,
	} {
		answer = a
		if err := n.Submit(ctx, []byte(`{}`)); (err == nil) != good {
			t.Errorf("%s: %v", a, err)
		}
	}
	answer = `{"result":{"account":{"type":"keyPage","url":"acc://A.acme/book/2","creditBalance":12,"version":1,"keys":[{"publicKeyHash":"aa","lastUsedOn":5}]}}}`
	if a, err := n.Account(ctx, "acc://a.acme/book/2"); err != nil || a.CreditBalance != 12 || a.Keys[0].LastUsedOn != 5 {
		t.Error(a, err)
	}
	if _, err := n.Account(ctx, "acc://a.acme/book/1"); err == nil {
		t.Error("another account")
	}
	srv.Close()
	start := time.Now()
	if err := n.Submit(ctx, []byte(`{}`)); err == nil || time.Since(start) > 10*time.Second {
		t.Error("a node that is away")
	}
}

// Before the alarm of a payment is ended for good: every node must say that there is no such intent.
func TestNoIntent(t *testing.T) {
	say := map[string]string{
		"none":   `{"error":{"code":-33404,"message":"not found"}}`,
		"broken": `{"error":{"code":-32000,"message":"busy"}}`,
		"tokens": `{"result":{"message":{"transaction":{"header":{"principal":"acc://a.acme/t","hashLock":{"hash":"00"}},"body":{"type":"sendTokens"}}},"status":"delivered"}}`,
		"locked": `{"result":{"message":{"transaction":{"header":{"principal":"acc://a.acme/kernel","hashLock":{"hash":"00"}},"body":{"type":"writeData","entry":{"type":"doubleHash","data":["00"]}}}},"status":"delivered"}}`,
	}
	node := func(operator, what string) Node {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, say[what]) }))
		t.Cleanup(s.Close)
		return Node{Operator: operator, API: s.URL}
	}
	for name, x := range map[string]struct {
		nodes []Node
		want  int
	}{
		"two operators":            {[]Node{node("a", "none"), node("b", "none")}, 2},
		"one operator, two nodes":  {[]Node{node("a", "none"), node("a", "none")}, 1},
		"a node that says nothing": {[]Node{node("a", "none"), node("b", "broken")}, 1},
		"another kind":             {[]Node{node("a", "none"), node("b", "tokens")}, 2},
		"a write with a lock":      {[]Node{node("a", "none"), node("b", "locked")}, 1}, // it may be a payment
	} {
		if n, err := NoIntent(context.Background(), x.nodes, [32]byte{1}); n != x.want || err != nil {
			t.Errorf("%s: %d %v", name, n, err)
		}
	}
}
