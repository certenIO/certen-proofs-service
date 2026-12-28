package accumulate

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Two transactions as Kermit's API and CometBFT gave them.
//
//go:embed testdata/kermit.json
var kermit []byte

type sample struct {
	Message json.RawMessage
	Entry   struct {
		Entry   string
		Receipt json.RawMessage
	}
	Commits map[string]json.RawMessage
}

func samples(t *testing.T) []sample {
	t.Helper()
	var s []sample
	if err := json.Unmarshal(kermit, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// serve is a node. edit changes an answer: what is asked, and the text of the answer.
func serve(t *testing.T, s sample, edit func(ask, answer string) string) (api, comet string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ask, answer := "", ""
		if r.Method == http.MethodGet {
			ask = r.URL.Query().Get("height")
			if answer = string(s.Commits[ask]); answer == "" {
				answer = `{"error":{"code":-32603,"message":"height is not available"}}`
			}
		} else {
			var q struct {
				Params struct{ Query map[string]any }
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			ask, answer = "message", `{"result":`+string(s.Message)+`}`
			if q.Params.Query["queryType"] == "chain" {
				raw, _ := json.Marshal(map[string]any{"entry": s.Entry.Entry, "receipt": s.Entry.Receipt})
				ask, answer = "chain", `{"result":`+string(raw)+`}`
			}
		}
		if edit != nil {
			answer = edit(ask, answer)
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v3", srv.URL
}

func TestRead(t *testing.T) {
	all := samples(t)
	_, elsewhere := serve(t, all[1], nil)
	for i, s := range all {
		api, comet := serve(t, s, nil)
		// The partition is found among others.
		good := Node{"a", api, []string{elsewhere, comet}}
		if i == 1 {
			good.Comet = []string{comet}
		}
		var hash [32]byte
		_, _ = hex.Decode(hash[:], []byte(s.Entry.Entry))
		want := []uint64{1796859032, 1796867014}[i]
		r, n, err := Read(context.Background(), []Node{good, {"b", api, []string{comet}}}, hash)
		if err != nil || n != 2 || r.Time != want {
			t.Fatalf("%+v from %d operators: %v", r, n, err)
		}
		in, err := Open(r.Transaction)
		if err != nil || in.TxHash != hash || len(in.Legs) != 1 || !strings.HasPrefix(in.Principal, "acc://zklc-kt-79009d.acme/") {
			t.Fatalf("%+v %v", in, err)
		}
		if _, n, err := Read(context.Background(), []Node{good, {"a", api, []string{comet}}}, hash); err != nil || n != 1 {
			t.Errorf("one operator with two nodes counts as %d: %v", n, err)
		}
		if raw, err := Transaction(context.Background(), []Node{{"none", "http://127.0.0.1:1", nil}, good}, hash); err != nil || !bytes.Equal(raw, r.Transaction) {
			t.Errorf("the transaction alone: %v", err)
		}
		if _, err := NoIntent(context.Background(), []Node{{"none", "http://127.0.0.1:1", nil}, good}, hash); err == nil {
			t.Error("an intent is called none")
		}
		if _, err := Transaction(context.Background(), []Node{good}, [32]byte{1}); err == nil {
			t.Error("another transaction than asked for")
		}
		if i == 0 { // a second partition has a block of this height and time, and goes on otherwise
			_, fork := serve(t, s, func(ask, a string) string { return strings.Replace(a, ":32.486685213Z", ":52.486685213Z", 1) })
			if _, _, err := Read(context.Background(), []Node{{"a", api, []string{comet, fork}}}, hash); err == nil || !strings.Contains(err.Error(), "two partitions") {
				t.Errorf("two partitions fit: %v", err)
			}
		}
		for name, x := range map[string]struct {
			edit func(ask, answer string) string
			want error // nil: the node does not count
		}{
			"another time of the header": {func(ask, a string) string {
				return strings.Replace(a, ":32.486685213Z", ":52.486685213Z", 1)
			}, ErrDisagree},
			"a changed item":          {func(ask, a string) string { return strings.Replace(a, "43455254", "43455255", 1) }, nil},
			"a memo that is not real": {func(ask, a string) string { return strings.Replace(a, `"memo": "`, `"memo": "x`, 1) }, nil},
			"a changed receipt": {func(ask, a string) string {
				if ask == "chain" {
					return strings.Replace(a, `"right":true`, `"right":false`, 1)
				}
				return a
			}, nil},
			"no such record": {func(string, string) string { return `{"error":{"code":-33404,"message":"not found"}}` }, nil},
			"waits for signatures": {func(ask, a string) string {
				if ask == "message" {
					return strings.Replace(a, `"delivered"`, `"pending"`, 1)
				}
				return `{"error":{"code":-33404,"message":"not found"}}`
			}, nil},
			"failed": {func(ask, a string) string {
				if ask == "message" {
					return strings.Replace(a, `"delivered"`, `"unauthorized"`, 1)
				}
				return `{"error":{"code":-33404,"message":"not found"}}`
			}, nil},
			"no answer": {func(string, string) string { return `<html>` }, nil},
		} {
			if i == 1 && x.want != nil {
				continue // the text to change is the first sample's
			}
			api2, comet2 := serve(t, s, x.edit)
			bad := Node{"b", api2, []string{comet2}}
			_, n, err := Read(context.Background(), []Node{good, bad}, hash)
			if x.want != nil && !errors.Is(err, x.want) || x.want == nil && (err != nil || n != 1) {
				t.Errorf("%s: %d operators, %v", name, n, err)
			}
			_, _, err = Read(context.Background(), []Node{bad}, hash)
			if not := name == "no such record" || name == "failed" || name == "waits for signatures"; not != errors.Is(err, ErrNotOnMainChain) {
				t.Errorf("%s alone: %v", name, err)
			}
			if (name == "waits for signatures") != errors.Is(err, ErrPending) {
				t.Errorf("%s alone: is it pending? %v", name, err)
			}
		}
	}
}

// A transaction with a payload too many is no intent that anybody can prove, and its hash proves its bytes all the same: the salt of a CONTROL may stand
// in it.
func TestTransactionIsProvenByItsHash(t *testing.T) {
	s := samples(t)[0]
	var m map[string]any
	if err := json.Unmarshal(s.Message, &m); err != nil {
		t.Fatal(err)
	}
	whole := m["message"].(map[string]any)
	entry := whole["transaction"].(map[string]any)["body"].(map[string]any)["entry"].(map[string]any)
	entry["data"] = append(entry["data"].([]any), "aabb")
	s.Message, _ = json.Marshal(m)
	tx, _ := json.Marshal(whole["transaction"])
	want, err := encode(tx)
	if err != nil {
		t.Fatal(err)
	}
	in, err := Open(want)
	if err != nil || in.Payloads != len(in.Legs)+1 {
		t.Fatalf("%+v %v", in, err)
	}
	api, _ := serve(t, s, nil)
	if raw, err := Transaction(context.Background(), []Node{{"a", api, nil}}, in.TxHash); err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
	// and one that is no intent at all
	entry["data"] = []any{"aabb"}
	s.Message, _ = json.Marshal(m)
	tx, _ = json.Marshal(whole["transaction"])
	want, _ = encode(tx)
	in, _, err = intent(want)
	if err != nil {
		t.Fatal(err)
	}
	api, _ = serve(t, s, nil)
	if raw, err := Transaction(context.Background(), []Node{{"a", api, nil}}, in.TxHash); err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
}

// Every byte counts: what Open takes has one hash, and a change of any byte gives another or none.
func TestOpen(t *testing.T) {
	for _, s := range samples(t) {
		var m struct {
			Message struct{ Transaction json.RawMessage }
		}
		if err := json.Unmarshal(s.Message, &m); err != nil {
			t.Fatal(err)
		}
		raw, err := encode(m.Message.Transaction)
		if err != nil {
			t.Fatal(err)
		}
		in, err := Open(raw)
		if err != nil || hex.EncodeToString(in.TxHash[:]) != s.Entry.Entry {
			t.Fatalf("%x %v", in.TxHash, err)
		}
		for i := range raw {
			x := bytes.Clone(raw)
			x[i] ^= 1
			if got, err := Open(x); err == nil && got.TxHash == in.TxHash {
				t.Fatalf("byte %d does not count", i)
			}
			if _, err := Open(raw[:i]); err == nil {
				t.Fatalf("%d bytes are enough", i)
			}
		}
		if _, err := Open(append(bytes.Clone(raw), 0)); err == nil {
			t.Fatal("a byte after the transaction passes")
		}
	}
}

// The header fields that kernel intents seldom have, as protocol/types_gen.go of Accumulate writes them.
// The payload of a leg is the item behind the index, in its place.
func TestPayload(t *testing.T) {
	field := func(n byte, b string) string { return string([]byte{n, byte(len(b))}) + b }
	tx := []byte(field(1, field(1, "acc://a.acme/b")) + field(2, "\x01\x05"+field(2, "\x01\x03"+field(2, "index")+field(2, "first")+field(2, "second"))))
	for leg, want := range map[int]string{-1: "", 0: "first", 1: "second", 2: ""} {
		if got, err := Payload(tx, leg); string(got) != want || (err != nil) != (want == "") {
			t.Errorf("leg %d: %q %v", leg, got, err)
		}
	}
	if _, err := Payload(tx[1:], 0); err == nil {
		t.Error("the payload of what is no transaction")
	}
}

func TestRareHeaderFields(t *testing.T) {
	raw, err := encode(json.RawMessage(`{"header":{"principal":"acc://a.acme/b","initiator":"` + strings.Repeat("11", 32) + `","metadata":"0102",
		"expire":{"atTime":"1970-01-01T00:01:05Z"},"holdUntil":{"minorBlock":300},"authorities":["acc://x.acme"]},
		"body":{"type":"writeData","writeToState":true,"entry":{"type":"doubleHash","data":["aa"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	head := "010e" + hex.EncodeToString([]byte("acc://a.acme/b")) + "02" + strings.Repeat("11", 32) + "04020102" + "0503" + "018201" + "0603" + "01ac02" +
		"070c" + hex.EncodeToString([]byte("acc://x.acme"))
	want := "01" + hex.EncodeToString([]byte{byte(len(head) / 2)}) + head + "02" + "0b" + "0105" + "0205" + "01030201aa" + "0401"
	if hex.EncodeToString(raw) != want {
		t.Fatalf("\n%x\n%s", raw, want)
	}
}

// testdata/data-write-hashes.json is the file of the same name of certen-approval-console: transactions with the hash that Accumulate's own code gives them, some of
// them from Kermit. Of those that this package reads, each has to open under its hash; what it does not read, it has to refuse.
func TestHashesOfAccumulate(t *testing.T) {
	b, err := os.ReadFile("testdata/data-write-hashes.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name, Hash  string
			Transaction json.RawMessage
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, v := range f.Vectors {
		var form struct {
			Body struct {
				Type    string
				Scratch bool
				Entry   struct{ Type string }
			}
		}
		if err := json.Unmarshal(v.Transaction, &form); err != nil {
			t.Fatal(err)
		}
		raw, err := encode(v.Transaction)
		var in Intent
		if err == nil {
			in, _, err = intent(raw)
		}
		same := err == nil && hex.EncodeToString(in.TxHash[:]) == v.Hash
		if ours := form.Body.Type == "writeData" && form.Body.Entry.Type == "doubleHash" && !form.Body.Scratch; !ours {
			if same {
				t.Errorf("%s: taken for a kept double hash entry", v.Name)
			}
			continue
		}
		read++
		if !same {
			t.Errorf("%s: %x %v, want %s", v.Name, in.TxHash, err, v.Hash)
		}
	}
	if read < 15 {
		t.Fatalf("only %d of %d transactions are of the form that this package reads", read, len(f.Vectors))
	}
}

// Two names for one host are one operator.
func TestOneHostTwice(t *testing.T) {
	n := func(name, api string, comet ...string) Node { return Node{name, api, comet} }
	for name, x := range map[string]struct {
		nodes []Node
		want  string
	}{
		"two operators":      {[]Node{n("a", "https://a.example/v3", "http://a.example:1", "http://A.example:2"), n("b", "https://b.example/v3", "http://c.example")}, ""},
		"none":               {nil, ""},
		"one API":            {[]Node{n("a", "https://a.example/v3"), n("b", "http://A.EXAMPLE:8080/v3")}, "a and b are on one host"},
		"one CometBFT":       {[]Node{n("a", "https://a.example/v3", "http://c.example:1"), n("b", "https://b.example/v3", "http://c.example:2")}, "a and b are on one host"},
		"crosswise":          {[]Node{n("a", "https://a.example/v3", "http://b.example"), n("b", "https://b.example/v3")}, "a and b are on one host"},
		"no name":            {[]Node{n("", "https://a.example/v3")}, "no operator"},
		"no host":            {[]Node{n("a", "a.example/v3")}, "without a host"},
		"a CometBFT of none": {[]Node{n("a", "https://a.example/v3", "x")}, "without a host"},
	} {
		if err := Check(x.nodes); (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
