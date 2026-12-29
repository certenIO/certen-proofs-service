package authority

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type asked struct {
	Params struct {
		Scope string
		Query struct {
			QueryType, Name string
			Range           *struct{ Start uint64 }
		}
	}
	Answer string
}

// recorded reads the answers of Kermit that testdata holds, in their order.
func recorded(t *testing.T) []asked {
	t.Helper()
	f, err := os.Open("testdata/kermit-20261224.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []asked
	s := bufio.NewScanner(z)
	s.Buffer(nil, 64<<20)
	for s.Scan() {
		var a asked
		if err := json.Unmarshal(s.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	if s.Err() != nil || len(out) == 0 {
		t.Fatal(s.Err(), len(out))
	}
	return out
}

// Every message, transaction and state that Kermit showed hashes to its entry or to the start of its receipt, and its bytes are read back.
func TestEncodingIsThatOfKermit(t *testing.T) {
	messages, transactions, states := 0, 0, 0
	for _, a := range recorded(t) {
		q := a.Params.Query
		if strings.HasSuffix(a.Params.Scope, "/ledger") || strings.HasSuffix(a.Params.Scope, "/anchors") || strings.Contains(a.Params.Scope, "@") {
			continue
		}
		var r struct {
			Result struct {
				Account json.RawMessage
				Receipt struct{ Start string }
				Records []struct {
					Entry string
					Value struct{ Message json.RawMessage }
				}
			}
		}
		if err := json.Unmarshal([]byte(a.Answer), &r); err != nil {
			t.Fatal(err)
		}
		if q.QueryType == "default" {
			x, err := fromJSON("account", r.Result.Account)
			if err != nil {
				t.Fatal(a.Params.Scope, err)
			}
			b, err := encodeUnion("account", x)
			if h := sha256.Sum256(b); err != nil || hex.EncodeToString(h[:]) != r.Result.Receipt.Start {
				t.Fatalf("%s: %v %x", a.Params.Scope, err, b)
			}
			if _, err := decodeUnion("account", b); err != nil {
				t.Fatal(a.Params.Scope, err)
			}
			states++
			continue
		}
		if q.Range == nil || strings.HasSuffix(q.Name, "-index") {
			continue
		}
		for _, e := range r.Result.Records {
			var m struct {
				Type        string
				Transaction struct{ Header, Body json.RawMessage }
			}
			if err := json.Unmarshal(e.Value.Message, &m); err != nil {
				t.Fatal(a.Params.Scope, q.Name, err)
			}
			if m.Type == "transaction" {
				ofData := false // those of a data account; the checks never open them
				for _, x := range []string{"writeData", "createDataAccount", "updateAccountAuth"} {
					ofData = ofData || bytes.Contains(m.Transaction.Body, []byte(`"type":"`+x+`"`))
				}
				if ofData {
					continue
				}
				n, err := transactionNode(m.Transaction.Header, m.Transaction.Body)
				if h := n.hash(); err != nil || hex.EncodeToString(h[:]) != e.Entry {
					t.Fatalf("%s %s: %v %s", a.Params.Scope, e.Entry, err, m.Transaction.Body)
				}
				transactions++
				continue
			}
			b, err := messageBytes(e.Value.Message)
			if h := sha256.Sum256(b); err != nil || hex.EncodeToString(h[:]) != e.Entry {
				t.Fatalf("%s %s: %v %s", a.Params.Scope, e.Entry, err, e.Value.Message)
			}
			if _, _, err := message(b); err != nil {
				t.Fatal(e.Entry, err)
			}
			messages++
		}
	}
	t.Log(messages, "messages,", transactions, "transactions,", states, "states")
	if messages < 200 || transactions < 20 || states < 16 {
		t.Fatal("too few")
	}
}

// A second spelling of the same meaning is refused.
func TestStrict(t *testing.T) {
	good := "0109" + "0209" + hex.EncodeToString([]byte("acc://a.b")) + "0401" + "0801" + "0904" + "01020708"
	raw := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := decodeUnion("account", raw(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"a zero that is written":    strings.Replace(good, "0401", "0400", 1),
		"a long number":             strings.Replace(good, "0801", "088100", 1),
		"a field twice":             strings.Replace(good, "0401", "04010401", 1),
		"fields in another order":   strings.Replace(good, "04010801", "08010401", 1),
		"bytes after the end":       good + "00",
		"a field that is not known": good + "2001",
		"cut":                       good[:len(good)-2],
		"another type":              "010c" + good[4:],
		"an empty nested one":       strings.Replace(good, "090401020708", "0900", 1),
		"no URL":                    strings.Replace(good, hex.EncodeToString([]byte("a.b")), hex.EncodeToString([]byte("a%b")), 1),
	} {
		if bad == good {
			t.Fatal(name, "changes nothing")
		}
		if _, err := decodeUnion("account", raw(bad)); err == nil {
			t.Error(name)
		}
	}
}
