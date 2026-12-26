package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/feed"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A leg of another writer stays in the report over a start of the program, although no list names its payment any more and the store has no row of it.
// A report that cannot be read is told of, and stops nothing.
func TestTheReportIsKeptOverAStart(t *testing.T) {
	dir := t.TempDir()
	list, names := filepath.Join(dir, "list.json"), filepath.Join(dir, "payments.json")
	const tx = "cfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	if err := os.WriteFile(list, simchain.Releases, 0o600); err != nil {
		t.Fatal(err)
	}
	one, two := node(t, "127.0.0.1"), node(t, "127.0.0.2")
	c := Config{ReleaseList: list, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}, {Operator: "b", API: two + "/v3", Comet: []string{two}}},
		Payments: []feed.List{{Name: "file", From: names}}, Report: filepath.Join(dir, "report.json"), ServedElsewhere: []feed.Other{{ChainID: 84532, By: "another"}}}
	if err := json.Unmarshal([]byte(`[{"chainId":421614,"from":1,"pin":{"number":1,"hash":"0x`+strings.Repeat("11", 32)+`"},"providers":[{"operator":"x","url":"http://127.0.0.1:1"},{"operator":"y","url":"http://127.0.0.2:1"}]}]`), &c.Chains); err != nil {
		t.Fatal(err)
	}
	const named, none = `"servedElsewhere":[{"tx":"` + tx + `","leg":0,"chainId":84532,"by":"another"}]`, `"servedElsewhere":[]`
	m := store.NewMemory()
	for i, x := range []struct{ payments, report, said string }{
		{`{"tx":"` + tx + `"}`, named, "0 legs taken"}, {"", named, "0 legs taken"}, {"", named, "0 legs taken"}, {"", none, "the report of the last run cannot be read"}} {
		if err := os.WriteFile(names, []byte(`{"payments":[`+x.payments+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if x.report == none {
			if err := os.WriteFile(c.Report, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		out, done := &lockedBuffer{}, make(chan error, 1)
		go func() { done <- run(ctx, c, m, out, 10*time.Millisecond) }()
		for ctx.Err() == nil && !(strings.Contains(read(c.Report), x.report) && strings.Contains(out.String(), x.said)) {
			time.Sleep(10 * time.Millisecond)
		}
		if ctx.Err() != nil {
			t.Errorf("start %d: the report is %s\n%s", i, read(c.Report), out.String())
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestBefore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "report.json")
	good := strings.Repeat("ab", 32)
	for _, x := range []struct {
		text string
		n    int
		ok   bool
	}{
		{`{"at":1,"alarms":{}}`, 0, true}, // of a version that names none
		{`{"at":1,"alarms":{},"servedElsewhere":[{"tx":"` + good + `","leg":1,"chainId":6436001,"by":"x"}]}`, 1, true},
		{`{"servedElsewhere":[{"tx":"ab"}]}`, 0, false},
		{`{"servedElsewhere":[{"tx":"` + strings.ToUpper(good) + `"}]}`, 0, false},
		{`{"servedElsewhere":[{"tx":"` + good + `"},{"tx":"` + strings.Repeat("zz", 32) + `"}]}`, 0, false},
		{``, 0, false},
	} {
		if err := os.WriteFile(p, []byte(x.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := before(p); len(got) != x.n || (err == nil) != x.ok {
			t.Errorf("%s: %v %v", x.text, got, err)
		}
	}
	for _, none := range []string{"", p + "x"} {
		if got, err := before(none); err != nil || len(got) != 0 {
			t.Errorf("%q: %v %v", none, got, err)
		}
	}
	if _, err := before(t.TempDir()); err == nil {
		t.Error("a folder")
	}
}
