package accumulate

import (
	"context"
	"encoding/json"
	"errors"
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
	good := pageNode(t, "a")
	down := Node{Operator: "down", API: "http://127.0.0.1:1"}
	for _, c := range []struct {
		name  string
		nodes []Node
		page  string
		key   string
		seen  uint64
		want  error // nil: accepted; errAny: not refused, and not accepted
	}{
		{"as Kermit gives it", []Node{good}, tPage, tKey, 0, nil},
		{"a node that is down has no say", []Node{down, good}, tPage, tKey, 0, nil},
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
