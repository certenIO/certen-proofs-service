package status

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The bytes that the gateway gets: they are the contract, version 2.
func TestTheMessageOfACorrection(t *testing.T) {
	now := store.Change{State: not, Number: 42, Hash: hash("b1"), Found: hash("b9")}
	about := `"txHash":"` + strings.Repeat("aa", 32) + `","legIndex":1,"legCount":2,"chainId":84532,"kernel":"0x` + strings.Repeat("5a", 20) + `","kind":"EXECUTE","payloadHash":"0xab` + strings.Repeat("0", 62) + `","notAfter":1797811199,`
	h := func(b string) string { return strings.Repeat(b, 32) }
	first := `{` + about + `"phase":"corrected","outcome":"not_executed","reason":"window_passed","blockNumber":43,"blockHash":"0x` + h("b2") + `","evidenceSha256":"` + h("e2") + `",`
	rest := `"version":2,"correction":1,"was":{"outcome":"executed","blockNumber":42,"blockHash":"0x` + h("b1") + `","executeTx":"0x` + h("c1") + `","evidenceSha256":"` + h("e1") +
		`"},"replacedBlock":{"number":42,"hash":"0x` + h("b1") + `","foundHash":"0x` + h("b9") + `"}}`
	for entry, want := range map[string]string{"": first + rest, hash("f1"): first + `"entryTx":"` + h("f1") + `",` + rest} {
		if got := Correction(leg("aa"), legs, ran, now, 1, entry); len(got) != 1 || string(got[0]) != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	far := append(legs[:1:1], legs[1])
	far[1].NotAfter = MaxNumber + 1
	if Correction(leg("aa"), far, ran, now, 1, "") != nil {
		t.Error("a number that the gateway cannot read")
	}
}

// A gateway that knows version 1 only answers 400. The correction stays and is sent again, everything else goes on, and nobody is called for a day.
func TestAGatewayWithoutCorrections(t *testing.T) {
	g := &gateway{codes: map[string]int{"aa corrected": 400}, seen: map[string]bool{}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	s, now, alarms := store.NewMemory(), time.Now(), 0
	x, err := NewSender(srv.URL, "k", s, func(f string, a ...any) {
		if strings.HasPrefix(f, "ALARM") {
			alarms++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	x.now = func() time.Time { return now }
	pass := func(want string) {
		t.Helper()
		g.got = nil
		if err := x.Pass(ctx); err != nil || strings.Join(g.got, ",") != want {
			t.Fatalf("%q %v, want %q", g.got, err, want)
		}
	}
	l := leg("aa")
	verified := ran
	verified.Phase = store.Verified
	put(t, s, l, ran, verified)
	is := not
	is.Phase, is.File = store.Verified, hash("f0")
	if err := s.PutFile(ctx, is.File, []byte("x")); err != nil {
		t.Fatal(err)
	}
	correct := func(n int) {
		news := Correction(l, legs, ran, store.Change{State: is, Number: 42, Hash: hash("b1"), Found: hash("b9")}, n, "")
		if err := s.Correct(ctx, store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash, State: &is}, news...); err != nil {
			t.Fatal(err)
		}
	}
	correct(1)
	correct(2) // it waits behind the first
	pass("aa seen,aa observed,aa evidence_built,aa verified,aa corrected")
	// what the leg itself has to say does not wait, and knows nothing of the correction
	written := verified
	written.Phase, written.EntryTx, written.EntryHash = store.Written, hash("d1"), hash("d2")
	put2 := func(x store.State) {
		before, _ := s.Pushes(ctx, l.Key)
		news, err := News(l, legs, x, before)
		if err != nil || len(news) != 1 {
			t.Fatalf("%q %v", news, err)
		}
		if err := s.SetState(ctx, l.Key, x, news...); err != nil {
			t.Fatal(err)
		}
	}
	put2(written)
	pass("aa written")
	for range 23 * 60 {
		now = now.Add(time.Minute)
		_ = x.Pass(ctx)
	}
	if alarms != 0 {
		t.Fatal("a person is called on the first day")
	}
	for range 3 * 60 {
		now = now.Add(time.Minute)
		_ = x.Pass(ctx)
	}
	if list, _ := s.Alarms(ctx); alarms != 1 || len(list) != 1 || list[0].Kind != "correction_untold" {
		t.Fatal(alarms, list)
	}
	g.codes, now = nil, now.Add(longest)
	pass("aa corrected,aa corrected")
	if list, _ := s.Alarms(ctx); len(list) != 0 {
		t.Fatal(list)
	}
}
