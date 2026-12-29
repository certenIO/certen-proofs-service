package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/authority"
)

// The savers of the config are asked, in each capture anew, and an address that is none is refused at the start.
func TestTheConfigNamesSavers(t *testing.T) {
	commit, err := os.ReadFile("../../pkg/outcome/authority/testdata/commit-20511107.json")
	if err != nil {
		t.Fatal(err)
	}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/commit") {
			w.Write(commit)
			return
		}
		var q struct {
			Params struct {
				Query struct {
					QueryType      string
					IncludeReceipt any
				}
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		if q.Params.Query.QueryType == "chain" {
			w.Write([]byte(`{"result":{"index":1}}`))
			return
		}
		if q.Params.Query.IncludeReceipt == true {
			w.Write([]byte(`{"result":{"receipt":{"partition":"BVN1"}}}`))
			return
		}
		w.Write([]byte(`{"error":{"code":-33414,"message":"no BPT history retained"}}`))
	}))
	defer node.Close()
	asked := &atomic.Int64{}
	saver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked.Add(1); w.WriteHeader(500) }))
	defer saver.Close()
	c := Config{Accumulate: []accumulate.Node{{Operator: "a", API: node.URL, Comet: []string{node.URL}}}, ApproversFrom: []string{saver.URL}}
	take := approvals(c)
	for i := range int64(3) {
		_, err := take(context.Background(), authority.Want{Account: "acc://a.acme/data", Block: 20511106}, []authority.Head{{Height: 20511107}})
		if err == nil || !strings.Contains(err.Error(), "no BPT history") || asked.Load() != i+1 {
			t.Fatalf("%d questions, %v", asked.Load(), err)
		}
	}
	for from, want := range map[string]string{`["file:///x"]`: "approversFrom", `"http://a"`: "approversFrom", `["http://a:8093"]`: ""} {
		p := filepath.Join(t.TempDir(), "c.json")
		doc := `{"accumulate":[{"operator":"a","api":"http://127.0.0.1:1/v3","comet":["http://127.0.0.1:1"]},{"operator":"b","api":"http://127.0.0.2:1/v3","comet":["http://127.0.0.2:1"]}],"approversFrom":` + from + `}`
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		err := command(context.Background(), []string{"run", "--config", p}, &bytes.Buffer{}, 1)
		if refused := err != nil && strings.HasPrefix(err.Error(), "the config: "); refused != (want != "") || refused && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", from, err)
		}
	}
}

// A node's consensus addresses are of several partitions, in any order, and their heights are near each other. The header is that of the paying account's partition.
func TestTheHeaderIsOfTheAccountsPartition(t *testing.T) {
	right, err := os.ReadFile("../../pkg/outcome/authority/testdata/commit-20506999.json") // of BVN2
	if err != nil || !strings.Contains(string(right), `"DevNet.BVN2"`) {
		t.Fatal(err)
	}
	comet := func(raw string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(raw)) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"result":{"account":{"type":"dataAccount"},"receipt":{"partition":"BVN2"}}}`))
	}))
	defer api.Close()
	other := comet(strings.Replace(string(right), "DevNet.BVN2", "DevNet.BVN1", 1))
	for name, at := range map[string][]string{"last": {other, comet(string(right))}, "first": {comet(string(right)), other}} {
		n := approverNodes([]accumulate.Node{{Operator: "a", API: api.URL, Comet: at}}, "acc://a.acme/data")[0]
		raw, err := n.Commit(context.Background(), 20506999)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := authority.ReadCommit(raw); err != nil || c.ChainID != "DevNet.BVN2" {
			t.Errorf("%s: a header of %s, %v", name, c.ChainID, err)
		}
	}
	n := approverNodes([]accumulate.Node{{Operator: "a", API: api.URL, Comet: []string{other}}}, "acc://a.acme/data")[0]
	if raw, err := n.Commit(context.Background(), 20506999); err == nil {
		t.Errorf("another partition's header was taken: %.60s", raw)
	}
}
