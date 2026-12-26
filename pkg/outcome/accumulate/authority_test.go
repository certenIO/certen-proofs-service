package accumulate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	tIdentity = "acc://certen-kernel-t1.acme"
	tPage     = "acc://certen-kernel-t1.acme/book/1"
	tKey      = "9e313f078f6d2aa645818463e6efcaa113b45086e2312abc266844b9953af0ac"
)

// The two answers that Kermit gave on 2026-12-24, without the parts that are not read.
const (
	kermitIdentity = `{"result":{"recordType":"account","account":{"type":"identity","url":"acc://certen-kernel-t1.acme","authorities":[{"url":"acc://certen-kernel-t1.acme/book"}]}}}`
	kermitPage     = `{"result":{"recordType":"account","account":{"type":"keyPage","keyBook":"acc://certen-kernel-t1.acme/book","url":"acc://certen-kernel-t1.acme/book/1","creditBalance":99975000,"acceptThreshold":1,"threshold":1,"version":1,"keys":[{"publicKeyHash":"9e313f078f6d2aa645818463e6efcaa113b45086e2312abc266844b9953af0ac","publicKey":"9e313f078f6d2aa645818463e6efcaa113b45086e2312abc266844b9953af0ac","lastUsedOn":1796434632923444}]}}}`
)

// pageNode is a node that gives these two answers, edited.
func pageNode(t *testing.T, operator string, edit ...string) Node {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Params struct{ Scope string } }
		_ = json.NewDecoder(r.Body).Decode(&q)
		answer := map[string]string{tIdentity: kermitIdentity, tPage: kermitPage}[q.Params.Scope]
		if answer == "" {
			answer = `{"error":{"code":-33404,"message":"not found"}}`
		}
		_, _ = w.Write([]byte(strings.NewReplacer(edit...).Replace(answer)))
	}))
	t.Cleanup(srv.Close)
	return Node{Operator: operator, API: srv.URL}
}

func TestAKeyStandsForTheIdentityOnlyFromAPageThatGovernsIt(t *testing.T) {
	good, second := pageNode(t, "a"), pageNode(t, "b")
	newer := func(operator string) Node { return pageNode(t, operator, `"version":1`, `"version":3`) }
	down := Node{Operator: "down", API: "http://127.0.0.1:1"}
	for _, c := range []struct {
		name  string
		nodes []Node
		page  string
		key   string
		seen  uint64
		want  error // nil: accepted; errAny: not refused, and not accepted
	}{
		{"as two operators give it", []Node{good, second}, tPage, tKey, 0, nil},
		{"a third node that is down has no say", []Node{down, good, second}, tPage, tKey, 0, nil},
		{"one node alone", []Node{good}, tPage, tKey, 0, errAny},
		{"one node, and the other is down", []Node{down, good}, tPage, tKey, 0, errAny},
		{"one node, and the other is behind", []Node{good, newer("b")}, tPage, tKey, 2, errAny},
		{"two nodes of one operator", []Node{good, pageNode(t, "a")}, tPage, tKey, 0, errAny},
		{"one node knows of a newer version", []Node{newer("c"), good, second}, tPage, tKey, 0, nil}, // the version that two know is given
		{"another key", []Node{good}, tPage, strings.Repeat("0", 64), 0, ErrKeyNotOnPage},
		{"one of two nodes says that the key is gone", []Node{good, pageNode(t, "b", tKey, strings.Repeat("1", 64))}, tPage, tKey, 0, ErrKeyNotOnPage},
		{"no such page", []Node{good}, "acc://certen-kernel-t1.acme/book/2", tKey, 0, ErrNoSuchPage},
		{"the book is no authority", []Node{pageNode(t, "a", `[{"url":"acc://certen-kernel-t1.acme/book"}]`, `[{"url":"acc://certen-kernel-t1.acme/other"}]`)}, tPage, tKey, 0, ErrNotAuthority},
		{"the authority is disabled", []Node{pageNode(t, "a", `[{"url":"acc://certen-kernel-t1.acme/book"}]`, `[{"url":"acc://certen-kernel-t1.acme/book","disabled":true}]`)}, tPage, tKey, 0, ErrNotAuthority},
		{"a book of another identity", []Node{pageNode(t, "a", "acc://certen-kernel-t1.acme/book\"", "acc://certen-kernel-t1.acme.evil/book\"")}, tPage, tKey, 0, ErrNotAuthority},
		{"no key page", []Node{pageNode(t, "a", `"keyPage"`, `"dataAccount"`)}, tPage, tKey, 0, ErrNoSuchPage},
		{"a node that is behind", []Node{good}, tPage, tKey, 2, errAny},
		{"another account than asked for", []Node{pageNode(t, "a", `"url":"acc://certen-kernel-t1.acme/book/1"`, `"url":"acc://x.acme/book/1"`)}, tPage, tKey, 0, errAny},
		{"no node answers", []Node{down}, tPage, tKey, 0, errAny},
		{"no nodes", nil, tPage, tKey, 0, errAny},
	} {
		v, err := KeyOn(context.Background(), c.nodes, tIdentity, c.page, c.key, c.seen)
		switch {
		case c.want == nil:
			if err != nil || v != 1 {
				t.Errorf("%s: %d %v", c.name, v, err)
			}
		case c.want == errAny:
			if err == nil || Refused(err) {
				t.Errorf("%s: it is not known, and the answer was %d %v", c.name, v, err)
			}
		case !errors.Is(err, c.want) || !Refused(err):
			t.Errorf("%s: %d %v", c.name, v, err)
		}
	}
}

var errAny = errors.New("any")

// On a test network that one operator runs, two of its machines do for two operators, and one when no second one is known. The nodes must say themselves that
// they are of that network.
func TestOneOperatorIsEnoughOnlyOnANamedTestNetwork(t *testing.T) {
	node := func(peer, network string) Node {
		n := pageNode(t, "a")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), `"node-info"`) {
				_, _ = w.Write([]byte(`{"result":{"peerID":"` + peer + `","network":"` + network + `"}}`))
				return
			}
			res, err := http.Post(n.API, "application/json", bytes.NewReader(raw))
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			_, _ = io.Copy(w, res.Body)
		}))
		t.Cleanup(srv.Close)
		return Node{Operator: "a", API: srv.URL}
	}
	one, two, down := node("p1", "DevNet"), node("p2", "DevNet"), Node{Operator: "a", API: "http://127.0.0.1:1"}
	for _, c := range []struct {
		name    string
		nodes   []Node
		network string
		ok      bool
	}{
		{"one node, and no other is known", []Node{one}, "DevNet", true},
		{"two machines", []Node{one, two}, "DevNet", true},
		{"two are known, and one is down", []Node{one, down}, "DevNet", false},
		{"two addresses of one machine", []Node{one, node("p1", "DevNet")}, "DevNet", false},
		{"another network", []Node{node("p1", "MainNet")}, "DevNet", false},
		{"no name of the machine", []Node{node("", "DevNet")}, "DevNet", false},
		{"the main network is never one of these", []Node{node("p1", "MainNet")}, "MainNet", false},
		{"no such network is set", []Node{one, two}, "", false},
	} {
		v, err := KeyOnNetwork(context.Background(), c.nodes, c.network, tIdentity, tPage, tKey, 0)
		if c.ok != (err == nil) || c.ok != (v == 1) || Refused(err) {
			t.Errorf("%s: %d %v", c.name, v, err)
		}
	}
	gone := pageNode(t, "a", tKey, strings.Repeat("1", 64))
	if _, err := KeyOnNetwork(context.Background(), []Node{gone}, "DevNet", tIdentity, tPage, tKey, 0); err == nil || Refused(err) {
		t.Errorf("a node that does not say its network ended a proof: %v", err)
	}
}
