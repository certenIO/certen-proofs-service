package authority

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// simulated is what Accumulate's simulator, built from the release's source, answered while transactions were pending on a paying account, on the page of
// its approvers and on their book (testdata/pending-*.jsonl.gz: before and after the state tree was changed by KourouPatch2). The node stands at one
// moment and keeps no past state.
type simulated struct {
	t       *testing.T
	now     string
	history bool                                  // it gives past states, without what was pending, as Accumulate does
	states  map[string]map[string]json.RawMessage // by moment, by question
	chains  map[string][]json.RawMessage
	paid    map[string]simulatedPayment
	asked   int
	change  func(scope string, q map[string]any, answer json.RawMessage) json.RawMessage
}

type simulatedPayment struct{ Payment, Account, Tx, Raw string }

func simulate(t *testing.T, file string) *simulated {
	t.Helper()
	f, err := os.Open("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := &simulated{t: t, states: map[string]map[string]json.RawMessage{}, chains: map[string][]json.RawMessage{}, paid: map[string]simulatedPayment{}}
	s := bufio.NewScanner(z)
	s.Buffer(nil, 16<<20)
	for s.Scan() {
		var x struct {
			simulatedPayment
			Moment, Scope string
			Query         struct {
				QueryType, Name string
				Range           struct{ Start uint64 }
			}
			Result json.RawMessage
		}
		if err := json.Unmarshal(s.Bytes(), &x); err != nil {
			t.Fatal(err)
		}
		if x.Payment != "" {
			n.paid[x.Payment] = x.simulatedPayment
			continue
		}
		if x.Query.Name != "" {
			var in struct{ Records []json.RawMessage }
			if err := json.Unmarshal(x.Result, &in); err != nil {
				t.Fatal(err)
			}
			n.chains[x.Scope+" "+x.Query.Name] = append(n.chains[x.Scope+" "+x.Query.Name], in.Records...)
			continue
		}
		if n.states[x.Moment] == nil {
			n.states[x.Moment] = map[string]json.RawMessage{}
		}
		key := x.Scope + " " + x.Query.QueryType
		if x.Query.QueryType == "pending" && x.Query.Range.Start > 0 {
			key += " more"
		}
		n.states[x.Moment][key] = x.Result
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *simulated) source(_ context.Context, scope string, q map[string]any) (json.RawMessage, error) {
	n.asked++
	raw, err := n.answer(scope, q)
	if err == nil && n.change != nil {
		raw = n.change(scope, q, raw)
	}
	return raw, err
}

func (n *simulated) answer(scope string, q map[string]any) (json.RawMessage, error) {
	if !strings.Contains(scope, "://") {
		scope = "acc://" + scope
	}
	get := func(key string) (json.RawMessage, error) {
		if raw := n.states[n.now][key]; raw != nil {
			return raw, nil
		}
		return nil, errors.New("not recorded: " + key)
	}
	switch q["queryType"] {
	case "default":
		past, ok := q["includeReceipt"].(map[string]any)
		if !ok {
			return get(scope + " default")
		}
		if n.history {
			for _, l := range n.states {
				var in map[string]any
				if json.Unmarshal(l[scope+" default"], &in) == nil && in["receipt"].(map[string]any)["localBlock"] == float64(past["forHeight"].(uint64)) {
					delete(in, "pending")
					return json.Marshal(in)
				}
			}
		}
		return nil, errors.New("the state of that block is not kept")
	case "pending":
		if q["range"].(map[string]any)["start"].(uint64) > 0 {
			return get(scope + " pending more")
		}
		return get(scope + " pending")
	case "chain":
		list, err := get(scope + " chain")
		if err != nil || q["name"] == nil {
			return list, err
		}
		var in struct {
			Records []struct {
				Name  string
				Count int
			}
		}
		if err := json.Unmarshal(list, &in); err != nil {
			return nil, err
		}
		var all []json.RawMessage
		for _, r := range in.Records {
			if r.Name == q["name"] {
				all = n.chains[scope+" "+r.Name][:r.Count]
			}
		}
		if hash, ok := q["entry"].(string); ok {
			for _, raw := range all {
				var e struct{ Entry string }
				if json.Unmarshal(raw, &e) == nil && e.Entry == strings.TrimPrefix(hash, "0x") {
					return raw, nil
				}
			}
			return nil, errors.New("no such entry")
		}
		r := q["range"].(map[string]any)
		from := min(r["start"].(uint64), uint64(len(all)))
		return json.Marshal(map[string]any{"records": all[from:min(from+r["count"].(uint64), uint64(len(all)))], "total": len(all)})
	}
	return nil, errors.New("not asked before")
}

// keep is what a saver has that read the accounts at one moment.
func (n *simulated) keep(moment string) *saver {
	n.t.Helper()
	k := &saver{roots: map[string][][32]byte{}, raw: map[string]json.RawMessage{}}
	for key, raw := range n.states[moment] {
		if url, ok := strings.CutSuffix(key, " default"); ok && !strings.Contains(url, "@") {
			k.put(url, n.root(moment), raw)
		}
	}
	return k
}

func (n *simulated) root(moment string) [32]byte {
	n.t.Helper()
	x := n.receipt(moment)
	return hashOf(x.Anchor)
}

func (n *simulated) receipt(moment string) (x struct {
	Anchor     string
	LocalBlock uint64
}) {
	n.t.Helper()
	var in struct{ Receipt json.RawMessage }
	raw := n.states[moment]["acc://alice.acme/pay default"]
	if err := errors.Join(json.Unmarshal(raw, &in), json.Unmarshal(in.Receipt, &x)); err != nil {
		n.t.Fatal(err)
	}
	return x
}

// facts are those of a payment, and the header over the state of the moment when it had been made.
func (n *simulated) facts(moment string) (Facts, Commit) {
	n.t.Helper()
	n.now = moment
	p, at := n.paid[moment], n.receipt(moment)
	head := Commit{Height: at.LocalBlock + 1, ChainID: "DevNet.BVN0", AppHash: hashOf(at.Anchor), aunts: [4][32]byte{sum("a"), sum("b"), sum("c"), sum("d")}}
	head.Hash = madeHead(head)
	f := Facts{Core: "0x" + strings.Repeat("11", 32), Account: p.Account, Tx: hashOf(p.Tx), Raw: unhex(p.Raw), Height: head.Height, ChainID: head.ChainID,
		Headers: map[uint64][32]byte{head.Height: head.Hash}}
	raw, err := n.answer(p.Account, map[string]any{"queryType": "chain", "name": "main", "entry": p.Tx})
	if err != nil {
		n.t.Fatal(err)
	}
	var in struct{ Index uint64 }
	if err := json.Unmarshal(raw, &in); err != nil {
		n.t.Fatal(err)
	}
	f.Index = in.Index
	return f, head
}

func (n *simulated) build(k Kept, f Facts, head Commit) (*evidence.Authority, *Approvers, error) {
	n.t.Helper()
	a, err := BuildKept(context.Background(), n.source, k, f, head, nil)
	if err != nil {
		return nil, nil, err
	}
	raw, err := evidence.Bytes(a)
	if err != nil {
		n.t.Fatal(err)
	}
	got, err := Check(raw, f)
	if err != nil {
		n.t.Fatal(err)
	}
	return a, got, nil
}

func (n *simulated) approvers(k Kept, moment string) (*evidence.Authority, []Approval) {
	n.t.Helper()
	now := n.now
	f, head := n.facts(moment)
	n.now = now
	a, got, err := n.build(k, f, head)
	if err != nil {
		n.t.Fatalf("%s, seen at %q: %v", moment, n.now, err)
	}
	return a, got.Authorities
}

var simulations = []string{"pending-old-tree.jsonl.gz", "pending-new-tree.jsonl.gz"}

// What changes between the block and the question: some end, some begin, some are signed again, and the page itself changes.
var moments = []struct {
	paid  string
	later []string
}{
	{"several", []string{"several, idle", "several, later", "changed page", "three authorities, later", "last"}},
	{"changed page", []string{"changed page, later", "three authorities", "last"}},
	{"three authorities", []string{"three authorities, later", "many", "last"}},
	{"many", []string{"last"}},
}

func TestApproversWhileOthersArePending(t *testing.T) {
	for _, file := range simulations {
		t.Run(file, func(t *testing.T) {
			n := simulate(t, file)
			for _, m := range moments {
				n.now = m.paid
				a, want := n.approvers(nil, m.paid)
				held := 0
				for _, x := range a.Accounts {
					if hashOf(x.E3) != ([32]byte{}) {
						held++
					}
				}
				if len(want) == 0 || held < 2 {
					t.Fatalf("%s: %d authorities, something pending on %d accounts", m.paid, len(want), held)
				}
				for _, later := range m.later {
					n.now = later
					if _, got := n.approvers(n.keep(m.paid), m.paid); !reflect.DeepEqual(got, want) {
						t.Errorf("%s, seen at %q: %v, at once %v", m.paid, later, got, want)
					}
				}
			}
		})
	}
}

// A node with history does not say what was pending, and neither does a saver that did not read the book: it is found from what is pending now and what
// came since. One case is left, and it ends in an error: the book's other page ended one that this page had signed, and nothing on this page says so.
func TestPendingIsFoundWithoutTheListOfTheBlock(t *testing.T) {
	for _, file := range simulations {
		n := simulate(t, file)
		for _, m := range moments {
			f, head := n.facts(m.paid)
			for _, later := range m.later {
				n.now = later
				k := n.keep(m.paid)
				for key := range k.raw {
					if strings.HasPrefix(key, "acc://alice.acme/book"+hexOf(n.root(m.paid))) || strings.HasPrefix(key, "acc://bob.acme/book"+hexOf(n.root(m.paid))) {
						delete(k.raw, key)
					}
				}
				for _, history := range []bool{false, true} {
					n.history = history
					var kept Kept = k
					if history {
						kept = nil
					}
					_, _, err := n.build(kept, f, head)
					if other := m.paid == "many"; other != errors.Is(err, errPending) || !other && err != nil {
						t.Errorf("%s: %s, seen at %q (history: %v): %v", file, m.paid, later, history, err)
					}
				}
				n.history = false
			}
		}
	}
}

// What the node says of the pending ones cannot make another file: the proven state judges it, and one that hides or adds something gives none.
func TestAFalseListOfPending(t *testing.T) {
	n := simulate(t, simulations[1])
	n.now = "several"
	f, head := n.facts("several")
	edit := func(raw json.RawMessage, change func(in map[string]any)) json.RawMessage {
		var in map[string]any
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		change(in)
		out, _ := json.Marshal(in)
		return out
	}
	hits := 0
	for name, change := range map[string]func(string, map[string]any, json.RawMessage) json.RawMessage{
		"one is hidden": func(scope string, q map[string]any, raw json.RawMessage) json.RawMessage {
			if lower(scope) != "acc://alice.acme/pay" || q["queryType"] != "default" {
				return raw
			}
			return edit(raw, func(in map[string]any) {
				p := in["pending"].(map[string]any)
				p["records"], p["total"] = p["records"].([]any)[1:], p["total"].(float64)-1
				hits++
			})
		},
		"a signature is hidden": func(scope string, q map[string]any, raw json.RawMessage) json.RawMessage {
			if !strings.Contains(scope, "@alice.acme/pay") {
				return raw
			}
			return edit(raw, func(in map[string]any) {
				for _, r := range in["signatures"].(map[string]any)["records"].([]any) {
					l := r.(map[string]any)["signatures"].(map[string]any)
					l["records"], l["total"] = l["records"].([]any)[1:], l["total"].(float64)-1
					hits++
				}
			})
		},
	} {
		n.change = change
		if _, _, err := n.build(nil, f, head); !errors.Is(err, errPending) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if hits < 2 {
		t.Fatal("nothing was changed")
	}
}

// A saver may hold the book of another state under a root. It is not taken for the book of this one.
func TestAPendingListOfAnotherState(t *testing.T) {
	n := simulate(t, simulations[1])
	k, book := n.keep("several"), "acc://alice.acme/book"
	k.put(book, n.root("several"), n.states["changed page"][book+" default"])
	n.now = "several, later"
	n.approvers(k, "several")
}

// Someone may fill an account with pending ones or signatures: that ends in an error, not in questions without end.
func TestOnlySoManyPendingAreLookedAt(t *testing.T) {
	n := simulate(t, simulations[1])
	f, head := n.facts("several")
	if _, _, err := n.build(nil, f, head); err != nil {
		t.Fatal(err)
	}
	usual := n.asked
	list := func(total, start uint64) json.RawMessage {
		l := []map[string]string{}
		for i := start; i < min(total, start+pendingPage); i++ {
			l = append(l, map[string]string{"value": fmt.Sprintf("acc://%064x@alice.acme/pay", i)})
		}
		out, _ := json.Marshal(map[string]any{"records": l, "total": total})
		return out
	}
	for name, change := range map[string]func(scope string, q map[string]any, raw json.RawMessage) json.RawMessage{
		"one long list": func(_ string, q map[string]any, raw json.RawMessage) json.RawMessage {
			if q["queryType"] != "pending" {
				return raw
			}
			return list(1000000, q["range"].(map[string]any)["start"].(uint64))
		},
		"two lists that are long together": func(scope string, q map[string]any, raw json.RawMessage) json.RawMessage {
			if q["queryType"] == "pending" {
				return list(1, 0)
			}
			var in map[string]any
			if !strings.Contains(scope, "alice.acme/book") || strings.Contains(scope, "@") || q["queryType"] != "default" || json.Unmarshal(raw, &in) != nil {
				return raw
			}
			var l struct {
				Records []map[string]string
				Total   int
			}
			for i := range mostPending/2 + 1 {
				l.Records = append(l.Records, map[string]string{"value": fmt.Sprintf("acc://%064x@alice.acme/%x", i, len(scope))})
			}
			l.Total = len(l.Records)
			in["pending"] = map[string]any{"records": l.Records, "total": l.Total}
			out, _ := json.Marshal(in)
			return out
		},
		"signatures since": func(scope string, q map[string]any, raw json.RawMessage) json.RawMessage {
			var in struct{ Records []map[string]any }
			if q["queryType"] != "chain" || q["name"] != nil || json.Unmarshal(raw, &in) != nil {
				return raw
			}
			for _, r := range in.Records {
				if r["name"] == "signature" {
					r["count"] = r["count"].(float64) + mostSince + 1
				}
			}
			out, _ := json.Marshal(in)
			return out
		},
	} {
		n.asked, n.change = 0, change
		var kept Kept
		if strings.HasPrefix(name, "two") { // the book's list comes from a saver
			k := n.keep("several")
			key := "acc://alice.acme/book" + hexOf(n.root("several"))
			k.raw[key] = change("acc://alice.acme/book", map[string]any{"queryType": "default"}, k.raw[key])
			kept = k
		}
		if _, _, err := n.build(kept, f, head); err == nil || !strings.Contains(err.Error(), "at most") && !strings.Contains(err.Error(), "too many") || n.asked > usual {
			t.Errorf("%s: %d questions, usually %d: %v", name, n.asked, usual, err)
		}
	}
}

// Two ways to the same: to count the signatures as Accumulate does, and to take the node's marks. They differ only where another page of the book voted.
func TestPendingSignaturesAreCountedAsAccumulateDoes(t *testing.T) {
	compared, differ := 0, map[string]bool{}
	for _, file := range simulations {
		n := simulate(t, file)
		for _, m := range moments {
			f, head := n.facts(m.paid)
			n.now = m.paid
			b := &builder{s: n.source, c: &checker{f: f, network: "DevNet"}, by: map[string]*draft{}}
			at := &place{id: "acc://bvn-bvn0.acme", hash: head.AppHash, block: head.Height - 1}
			b.own, b.places = at, map[string][]*place{at.id: {at}}
			if err := b.principal(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, d := range b.drafts {
				for key := range n.states[m.paid] {
					id, ok := strings.CutSuffix(key, " default")
					if !ok || !strings.Contains(id, "@") {
						continue
					}
					h, err := d.holds(context.Background(), id, nil)
					if err != nil {
						t.Fatal(err)
					}
					marked, err := d.leaves(context.Background(), h, true)
					if err != nil {
						t.Fatal(err)
					}
					counted, err := d.leaves(context.Background(), h, false)
					if err != nil {
						t.Fatal(err)
					}
					if d.kind == keyPage {
						compared += len(counted)
						if !reflect.DeepEqual(marked, counted) {
							hash, _ := txOf(id)
							differ[file+hexOf(hash)] = true
						}
					}
				}
			}
		}
	}
	if compared < 100 || len(differ) != 2*len(simulations) {
		t.Fatalf("%d compared, %d transactions differ, and it is known of two in each network", compared, len(differ))
	}
}

// The payments are a set, kept by their hashes.
func TestPendingPaymentsAreSorted(t *testing.T) {
	d := &draft{account: account{url: "acc://a.acme/b"}}
	x, y := item{message: true, hash: sum("x")}, item{message: true, hash: sum("y")}
	one, _ := d.leaves(context.Background(), holding{list: []item{x, y}}, false)
	other, err := d.leaves(context.Background(), holding{list: []item{y, x}}, false)
	if err != nil || len(one) != 2 || !reflect.DeepEqual(one, other) {
		t.Fatal(one, other, err)
	}
}
