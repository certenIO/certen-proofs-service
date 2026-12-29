package served

import (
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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// The cases of the relayer and the gateway, byte for byte: made by services/intents/test_served_list.py of certen-zk-kernel-adapter.
//
//go:embed testdata/served_list_vectors.json
var vectorFile []byte

const vectorHash = "2908dc4a6d725864d16513511f0210ce24a0b3bcac52dbe2b1ecf3cc1d1622e8"

type caseFile struct {
	Account   string
	Documents []struct {
		Name, Hex string
		OK        bool
	}
	Entries []struct {
		Data *string
		Time uint64
		Tx   string
	}
	Versions []struct {
		Entry   int
		Version uint64
		SHA256  string
		Begins  uint64
	}
	Void    []int
	Between []struct {
		First, Last uint64
		Versions    []*uint64
	}
	Refusals []struct {
		Now                   uint64
		Chain, Verifier, Code string
		Control               []any
		Want                  *string
	}
}

func cases(t *testing.T) (c caseFile) {
	t.Helper()
	if sum := sha256.Sum256(vectorFile); hex.EncodeToString(sum[:]) != vectorHash {
		t.Fatalf("the vectors are not the ones of the relayer: %x", sum)
	}
	if err := json.Unmarshal(vectorFile, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheVectors(t *testing.T) {
	c := cases(t)
	if len(c.Documents) < 40 || len(c.Refusals) < 30 || len(c.Versions) != 4 {
		t.Fatal(len(c.Documents), len(c.Refusals), len(c.Versions))
	}
	for _, d := range c.Documents {
		if _, err := Parse(unhex(t, d.Hex)); (err == nil) != d.OK {
			t.Errorf("%s: %v", d.Name, err)
		}
	}
	var l List
	void := []int{}
	for i, e := range c.Entries {
		if e.Data == nil {
			continue
		}
		var err error
		if l, err = l.Add(c.Account, unhex(t, *e.Data), e.Time, e.Tx); err != nil {
			void = append(void, i)
		}
	}
	if fmt.Sprint(void) != fmt.Sprint(c.Void) || len(l) != len(c.Versions) {
		t.Fatalf("void %v, %d versions", void, len(l))
	}
	for i, v := range c.Versions {
		if x := l[i]; x.Number != v.Version || x.SHA256 != v.SHA256 || x.Begins != v.Begins || x.Tx != c.Entries[v.Entry].Tx {
			t.Errorf("%+v, want %+v", x, v)
		}
	}
	for _, b := range c.Between {
		var got, want []string
		for _, v := range l.Between(b.First, b.Last) {
			if v == nil {
				got = append(got, "none")
			} else {
				got = append(got, fmt.Sprint(v.Number))
			}
		}
		for _, v := range b.Versions {
			if v == nil {
				want = append(want, "none")
			} else {
				want = append(want, fmt.Sprint(*v))
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%+v: %v, want %v", b, got, want)
		}
	}
	// This worker does not refuse, but it answers the question on which the refusals of the others stand.
	asked := 0
	for _, q := range c.Refusals {
		v := l.InForce(q.Now)
		if v == nil || q.Control != nil || q.Want != nil && *q.Want != "verifier_not_served" {
			continue
		}
		asked++
		if got := v.Lists(q.Chain, q.Verifier, q.Code); got != (q.Want == nil) {
			t.Errorf("%+v: %v", q, got)
		}
	}
	if asked < 5 {
		t.Fatal(asked)
	}
}

// chain is the main chain of the list's account, as the nodes show it. The first entry made the account, and its header has 64 bytes.
type mainChain struct {
	name    string
	records []map[string]any
	times   map[string]time.Time
}

func newChain(t *testing.T, name string) *mainChain {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "accumulate", "testdata", "ledger.json"))
	var all []map[string]any
	if err := errors.Join(err, json.Unmarshal(raw, &all)); err != nil {
		t.Fatal(err)
	}
	return &mainChain{name, all[:1], map[string]time.Time{}}
}

func (c *mainChain) write(t *testing.T, data []byte, at uint64) (tx string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	envelope, hash, err := accumulate.Sign(accumulate.Write{Account: c.name, Page: "acc://a.acme/book/1", Version: 1, Timestamp: uint64(len(c.records)), Expire: 1 << 32, Data: data}, key)
	if err != nil {
		t.Fatal(err)
	}
	var e struct{ Transaction []any }
	if err := json.Unmarshal(envelope, &e); err != nil || len(e.Transaction) != 1 {
		t.Fatal(err, string(envelope))
	}
	tx = hex.EncodeToString(hash[:])
	c.records = append(c.records, map[string]any{"entry": tx, "value": map[string]any{"message": map[string]any{"type": "transaction", "transaction": e.Transaction[0]}, "signatures": map[string]any{}}})
	c.times[tx] = time.Unix(int64(at), 250e6).UTC()
	return tx
}

// node is one operator's; edit changes what it says.
func (c *mainChain) node(t *testing.T, operator string, edit func(query, answer map[string]any)) accumulate.Node {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Params struct{ Query map[string]any }
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		a := map[string]any{}
		if tx, ok := q.Params.Query["entry"].(string); ok {
			sibling := sha256.Sum256(nil)
			sum := sha256.Sum256(append(unhex(t, tx), sibling[:]...))
			a = map[string]any{"entry": tx, "receipt": map[string]any{"start": tx, "anchor": hex.EncodeToString(sum[:]), "localBlock": 7, "localBlockTime": c.times[tx],
				"entries": []any{map[string]any{"right": true, "hash": hex.EncodeToString(sibling[:])}}}}
		} else {
			g := q.Params.Query["range"].(map[string]any)
			out := []any{}
			for i := int(g["start"].(float64)); i < min(len(c.records), int(g["start"].(float64)+g["count"].(float64))); i++ {
				m := map[string]any{"entry": c.records[i]["entry"], "value": c.records[i]["value"]}
				if i > 0 {
					m["index"] = i
				}
				out = append(out, m)
			}
			a = map[string]any{"records": out, "total": len(c.records), "lastBlockTime": "2026-12-27T00:00:00Z"}
		}
		if edit != nil {
			edit(q.Params.Query, a)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": a})
	}))
	t.Cleanup(srv.Close)
	return accumulate.Node{Operator: operator, API: srv.URL}
}

func numbers(l List) string {
	out := []string{}
	for _, v := range l {
		out = append(out, fmt.Sprint(v.Number, "@", v.Begins))
	}
	return strings.Join(out, " ")
}

func TestReader(t *testing.T) {
	c := cases(t)
	acc := newChain(t, c.Account)
	first, second := unhex(t, *c.Entries[c.Versions[0].Entry].Data), unhex(t, *c.Entries[c.Versions[1].Entry].Data)
	at := c.Versions[0].Begins + 100 // after its own `from`, so its block counts
	conf := Config{Account: c.Account, File: filepath.Join(t.TempDir(), "deep", "served.json")}
	a, b := acc.node(t, "a", nil), acc.node(t, "b", nil)
	nothing := New(conf, []accumulate.Node{a, b}, 2, t.Logf)
	nothing.Look(context.Background())
	if l, _, err := nothing.List(); len(l) != 0 || err != nil {
		t.Fatal(l, err)
	}
	void := acc.write(t, []byte("hello"), at)
	acc.write(t, first, at)
	r := New(conf, []accumulate.Node{a, b}, 2, t.Logf)
	r.Look(context.Background())
	want := fmt.Sprint("1@", at)
	if l, v, err := r.List(); numbers(l) != want || len(v) != 1 || v[0].Tx != void || err != nil {
		t.Fatal(numbers(l), v, err)
	}

	// Accumulate is silent, also at a start: the list stays.
	away := accumulate.Node{Operator: "a", API: "http://127.0.0.1:1"}
	r = New(conf, []accumulate.Node{away, away}, 1, t.Logf)
	r.Look(context.Background())
	if l, v, err := r.List(); numbers(l) != want || len(v) != 1 || err == nil {
		t.Fatal(numbers(l), v, err)
	}
	// One operator alone is not believed, nor two nodes of one, nor two that show different entries or times.
	acc.write(t, second, at+50)
	other := func(query, answer map[string]any) {
		if x, ok := answer["records"].([]any); ok && len(x) > 0 && answer["total"] == 4 {
			answer["records"], answer["total"] = x[:len(x)-1], 3
		}
	}
	late := func(query, answer map[string]any) {
		if x, ok := answer["receipt"].(map[string]any); ok {
			x["localBlockTime"] = time.Unix(int64(at)+51, 0).UTC()
		}
	}
	for name, nodes := range map[string][]accumulate.Node{"one answers": {a, away}, "one operator twice": {a, acc.node(t, "a", nil)}, "one shows less": {a, acc.node(t, "b", other)}, "another time": {a, acc.node(t, "b", late)}} {
		r = New(conf, nodes, 2, t.Logf)
		r.Look(context.Background())
		if l, _, err := r.List(); numbers(l) != want || err == nil {
			t.Errorf("%s: %s, %v", name, numbers(l), err)
		}
	}
	r = New(conf, []accumulate.Node{a, acc.node(t, "b", late), acc.node(t, "c", nil)}, 2, t.Logf)
	r.Look(context.Background())
	if l, _, err := r.List(); len(l) != 2 || l[1].At != at+50 || err != nil {
		t.Fatal(numbers(l), err)
	}

	// A kept file that somebody changed is not believed, and the list is read anew.
	kept, err := os.ReadFile(conf.File)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{`paused`, `on`}, {conf.Account, "acc://else.acme/list"}, {`"next": 4`, `"next": 1`}, {"{", "["}} {
		wrong := strings.Replace(string(kept), change[0], change[1], 1)
		if wrong == string(kept) {
			t.Fatal(change)
		}
		if err := os.WriteFile(conf.File, []byte(wrong), 0o600); err != nil {
			t.Fatal(err)
		}
		r = New(conf, []accumulate.Node{a, b}, 2, t.Logf)
		if l, _, _ := r.List(); len(l) != 0 {
			t.Errorf("%v: %s", change, numbers(l))
		}
		r.Look(context.Background())
		if l, v, err := r.List(); len(l) != 2 || len(v) != 1 || err != nil {
			t.Errorf("%v: %s, %v", change, numbers(l), err)
		}
	}

	// That there is nothing new is an answer only from as many operators, and so is an entry that changes nothing.
	r = New(conf, []accumulate.Node{a, away}, 2, t.Logf)
	r.Look(context.Background())
	if l, _, err := r.List(); len(l) != 2 || err == nil {
		t.Fatal(numbers(l), err)
	}
	empty := acc.node(t, "b", func(_, answer map[string]any) { answer["records"], answer["total"] = []any{}, 4 })
	acc.write(t, []byte("hello again"), at+60)
	r = New(conf, []accumulate.Node{a, empty}, 2, t.Logf)
	r.Look(context.Background())
	if l, v, err := r.List(); len(l) != 2 || len(v) != 1 || err == nil {
		t.Fatal(numbers(l), v, err)
	}

	// The same bytes, written to another account that somebody serves under this one's name.
	foreign := newChain(t, "acc://else.acme/list")
	foreign.write(t, first, at)
	r = New(Config{Account: c.Account, File: filepath.Join(t.TempDir(), "served.json")}, []accumulate.Node{foreign.node(t, "a", nil), foreign.node(t, "b", nil)}, 2, t.Logf)
	r.Look(context.Background())
	if l, v, err := r.List(); len(l) != 0 || len(v) != 0 || err == nil {
		t.Fatal(numbers(l), v, err)
	}
}

// plain makes the last entry one without an end, as wallets write it: a principal and an initiator, no more.
func (c *mainChain) plain(t *testing.T) int {
	t.Helper()
	m := c.records[len(c.records)-1]
	tx := m["value"].(map[string]any)["message"].(map[string]any)["transaction"].(map[string]any)
	h := tx["header"].(map[string]any)
	delete(h, "expire")
	head := append([]byte{1, byte(len(c.name))}, c.name...)
	head = append(append(head, 2), unhex(t, h["initiator"].(string))...)
	hash := derivation.TxHash(head, []byte{1, 5}, derivation.EntryHash([][]byte{unhex(t, tx["body"].(map[string]any)["entry"].(map[string]any)["data"].([]any)[0].(string))}))
	old := m["entry"].(string)
	m["entry"] = hex.EncodeToString(hash[:])
	c.times[m["entry"].(string)] = c.times[old]
	return len(head)
}

// The header of a plain entry has 64 bytes when the account's name has 29 letters, as the one of the vectors has.
func TestAPlainEntry(t *testing.T) {
	c := cases(t)
	for name, bytes := range map[string]int{c.Account: 64, c.Account + "s": 65} {
		acc := newChain(t, name)
		acc.write(t, []byte(strings.ReplaceAll(string(unhex(t, *c.Entries[c.Versions[0].Entry].Data)), c.Account, name)), c.Versions[0].Begins+100)
		if got := acc.plain(t); got != bytes {
			t.Fatal(got)
		}
		r := New(Config{Account: name, File: filepath.Join(t.TempDir(), "s.json")}, []accumulate.Node{acc.node(t, "a", nil), acc.node(t, "b", nil)}, 2, t.Logf)
		r.Look(context.Background())
		if l, v, err := r.List(); len(l) != 1 || len(v) != 0 || err != nil {
			t.Errorf("%s: %s %v %v", name, numbers(l), v, err)
		}
	}
}

// An entry of another kind changes nothing, and what comes after it is read. When only one operator says that it is of another kind, the bytes of the other decide.
func TestAnEntryOfAnotherKind(t *testing.T) {
	c := cases(t)
	first, second := unhex(t, *c.Entries[c.Versions[0].Entry].Data), unhex(t, *c.Entries[c.Versions[1].Entry].Data)
	for body, voids := range map[string]int{`{"type":"writeData","entry":{"type":"factom","data":["aa"]}}`: 1, `{"type":"writeData","entry":{"type":"accumulate","data":["aa"]}}`: 1,
		`{"type":"writeData","entry":{"type":"doubleHash"}}`: 1, `{"type":"burnCredits"}`: 0} {
		acc := newChain(t, c.Account)
		acc.write(t, first, c.Versions[0].Begins+100)
		acc.write(t, []byte("x"), c.Versions[0].Begins+110)
		acc.write(t, second, c.Versions[0].Begins+120)
		at := 2
		odd := func(_, answer map[string]any) {
			for _, x := range append([]any{}, answer["records"].([]any)...) {
				m := x.(map[string]any)
				if v, ok := m["value"].(map[string]any); ok && m["index"] == at {
					tx := v["message"].(map[string]any)["transaction"].(map[string]any)
					v["message"] = map[string]any{"transaction": map[string]any{"header": tx["header"], "body": json.RawMessage(body)}}
				}
			}
		}
		// the answers are made from the same maps, so each operator gets its own copy
		node := func(operator string, edit bool) accumulate.Node {
			raw, _ := json.Marshal(acc.records)
			mine := &mainChain{acc.name, nil, acc.times}
			_ = json.Unmarshal(raw, &mine.records)
			return mine.node(t, operator, func(q, a map[string]any) {
				if edit && a["records"] != nil {
					odd(q, a)
				}
			})
		}
		look := func(nodes ...accumulate.Node) (List, []Void, error) {
			r := New(Config{Account: c.Account, File: filepath.Join(t.TempDir(), "s.json")}, nodes, 2, t.Logf)
			r.Look(context.Background())
			return r.List()
		}
		if l, v, err := look(node("a", true), node("b", true)); len(l) != 2 || len(v) != voids || err != nil {
			t.Errorf("%s: %s %v %v", body, numbers(l), v, err)
		}
		at = 1
		for _, nodes := range [][]accumulate.Node{{node("a", true), node("b", false)}, {node("a", false), node("b", true)}} {
			if l, v, err := look(nodes...); len(l) != 2 || len(v) != 1 || v[0].Why != "it is no JSON" || err != nil {
				t.Errorf("%s: one operator hides the first version: %s %v %v", body, numbers(l), v, err)
			}
		}
	}
}

// With one operator wanted and two that show different things, neither is believed.
func TestTwoAnswersAreNone(t *testing.T) {
	c := cases(t)
	first := unhex(t, *c.Entries[c.Versions[0].Entry].Data)
	x, y := newChain(t, c.Account), newChain(t, c.Account)
	x.write(t, first, c.Versions[0].Begins+100)
	y.write(t, []byte("forged"), c.Versions[0].Begins+100)
	late := x.node(t, "b", func(_, answer map[string]any) {
		if r, ok := answer["receipt"].(map[string]any); ok {
			r["localBlockTime"] = time.Unix(int64(c.Versions[0].Begins)+101, 0).UTC()
		}
	})
	for i := range 20 {
		for name, other := range map[string]accumulate.Node{"entry": y.node(t, "b", nil), "time": late} {
			r := New(Config{Account: c.Account, File: filepath.Join(t.TempDir(), "s.json")}, []accumulate.Node{x.node(t, "a", nil), other}, 1, func(string, ...any) {})
			r.Look(context.Background())
			if l, v, err := r.List(); len(l) != 0 || len(v) != 0 || err == nil {
				t.Fatalf("%s, %d: %s %v %v", name, i, numbers(l), v, err)
			}
		}
	}
}

func TestConfig(t *testing.T) {
	tx := strings.Repeat("ab", 32)
	k := "0x" + strings.Repeat("Cd", 20)
	good := Config{"acc://a.acme/list", "f", []Accepted{{1, k, tx, "looked at"}}}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{{}, {"acc://a.acme/list", "", nil}, {"a.acme/list", "f", nil}, {"acc://A.acme/list", "f", nil},
		{good.Account, "f", []Accepted{{0, k, tx, "w"}}}, {good.Account, "f", []Accepted{{1, k, tx, " "}}}, {good.Account, "f", []Accepted{{1, k, tx[2:], "w"}}}, {good.Account, "f", []Accepted{{1, k, "0x" + tx[2:], "w"}}},
		{good.Account, "f", []Accepted{{1, k, strings.ToUpper(tx), "w"}}}, {good.Account, "f", []Accepted{{1, "", tx, "w"}}},
		{good.Account, "f", []Accepted{{1, k[2:], tx, "w"}}}, {good.Account, "f", []Accepted{{1, k[:40], tx, "w"}}}} {
		if c.Check() == nil {
			t.Errorf("%+v", c)
		}
	}
}
