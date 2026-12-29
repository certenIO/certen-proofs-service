package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serve gives a saver's states as approvers_live.py does. spoil may change an answer.
func (k *saver) serve(t *testing.T, spoil func(path string, raw []byte) []byte) (string, *atomic.Int64) {
	t.Helper()
	asked := &atomic.Int64{}
	at := map[string][]byte{}
	for url, roots := range k.roots {
		list := []map[string]any{}
		for _, r := range roots {
			list = append(list, map[string]any{"root": hexOf(r), "block": 7})
			if raw := k.raw[url+hexOf(r)]; raw != nil {
				at[saverPath(url)+"/"+hexOf(r)] = raw
			}
		}
		at[saverPath(url)], _ = json.Marshal(map[string]any{"format": "certen-approver-states/1", "states": list})
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		raw := at[r.URL.Path]
		if spoil != nil {
			raw = spoil(r.URL.Path, raw)
		}
		if raw == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(raw)
	}))
	t.Cleanup(s.Close)
	return s.URL, asked
}

// The way from a saver's server to the names, with nodes that keep no past state. Of two savers one has half, or gives false states.
func TestSaversServeTheStates(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	n.history = false
	good, _ := n.saved().serve(t, nil)
	false_, _ := n.saved().serve(t, func(path string, raw []byte) []byte {
		if strings.Count(path, "/") == 3 {
			return []byte(strings.Replace(string(raw), `"hash":"`, `"hash":"00`, 1))
		}
		return raw
	})
	none, _ := (&saver{}).serve(t, nil)
	for name, from := range map[string][]string{"one": {good}, "a false one first": {false_, good}, "an empty one first": {none + "/", good}} {
		got, _, err := withKept(t, n, Savers(from), f, head)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := onOnePartition(t, twoOfTwo); got != want {
			t.Fatalf("%s: %s, and on one partition %s", name, got, want)
		}
	}
	if got, _, err := withKept(t, n, Savers([]string{false_}), f, head); err == nil {
		t.Fatalf("a false state gave %s", got)
	}
}

// A saver that fails is left alone, and the nodes answer.
func TestASaverThatFails(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	big := strings.Repeat("x", saverBytes+2)
	for name, h := range map[string]http.HandlerFunc{
		"an error":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"too much":      func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, big) },
		"another place": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/else", 302) },
	} {
		asked := &atomic.Int64{}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1); h(w, r) }))
		_, _, err := withKept(t, n, Savers([]string{s.URL}), f, head)
		s.Close()
		if err != nil || asked.Load() != saverFails {
			t.Errorf("%s: %d questions, %v", name, asked.Load(), err)
		}
	}
	if Savers(nil) != nil {
		t.Error("no saver is something to ask")
	}
}

// A saver that hangs costs its few tries and no more, and ends with the capture.
func TestASaverThatHangs(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	began := time.Now()
	k := Savers([]string{s.URL})
	if k.Roots(ctx, "acc://a.acme") != nil || k.State(ctx, "acc://a.acme", sum("r")) != nil || time.Since(began) > 3*time.Second {
		t.Fatal(time.Since(began))
	}
	if saverClient.Timeout == 0 || saverClient.Timeout*saverFails*mostSavers > 2*time.Minute {
		t.Fatal("savers that hang could take the time of the nodes")
	}
}

func TestCheckSavers(t *testing.T) {
	for from, ok := range map[string]bool{"": true, "http://a:8093": true, "https://a/x http://b": true, "a:8093": false, "file:///x": false, "http://": false,
		"http://u:p@a": false, "http://a?x=1": false, "http://a http://a": false, "http://1 http://2 http://3 http://4 http://5 http://6 http://7 http://8 http://9": false} {
		if err := CheckSavers(strings.Fields(from)); (err == nil) != ok {
			t.Errorf("%q: %v", from, err)
		}
	}
}

// One saver with a long list, true or not, leaves the roots of another one among those that are tried.
func TestALongListOfOneSaverHidesNoOther(t *testing.T) {
	const account = "acc://a.acme"
	long, short := &saver{roots: map[string][][32]byte{}}, &saver{roots: map[string][][32]byte{account: {sum("first"), sum("second")}}}
	for i := range 500 {
		long.roots[account] = append(long.roots[account], sum(fmt.Sprint(i)))
	}
	a, _ := long.serve(t, nil)
	b, _ := short.serve(t, nil)
	got := Savers([]string{a, b}).Roots(context.Background(), account)
	if len(got) != 502 {
		t.Fatalf("%d roots", len(got))
	}
	for _, r := range short.roots[account] {
		if !slices.Contains(got[:mostKept], r) {
			t.Errorf("%x is not tried", r[:4])
		}
	}
}

// A list without an end does not cost the nodes a question for each root in it.
func TestOnlySoManyKeptRootsAreTried(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	k := n.saved()
	n.history = false
	for url := range k.roots {
		if n.at[url].partition == "BVN2" {
			for _, r := range k.roots[url] {
				delete(k.raw, url+hexOf(r))
			}
			k.roots[url] = nil
			for i := range 5 * mostKept {
				k.roots[url] = append(k.roots[url], sum(fmt.Sprint(i)))
			}
		}
	}
	tried := 0
	_, err := BuildKept(context.Background(), func(ctx context.Context, scope string, q map[string]any) (json.RawMessage, error) {
		if q["entry"] != nil {
			tried++
		}
		return n.source(ctx, scope, q)
	}, k, f, head, nil)
	if !errors.Is(err, ErrState) || tried != mostKept {
		t.Fatalf("%d roots tried, %v", tried, err)
	}
}
