package zkev

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The shared file: the verifier in TypeScript has a copy of the same bytes. FURTHER_WRITE=1 writes it.
const furtherFile = "testdata/further-approvers.json"

type furtherVector struct {
	Name        string            `json:"name"`
	Transaction string            `json:"transaction"`
	TxHash      string            `json:"txHash"`
	Want        *FurtherApprovers `json:"want"`
}

func furtherCases(t *testing.T) []furtherVector {
	named := func(names ...string) *FurtherApprovers {
		f := &FurtherApprovers{State: furtherNamed}
		for _, n := range names {
			f.Approvers = append(f.Approvers, FurtherApprover{Approver: n, Approved: approvalNotShown})
		}
		return f
	}
	not := func(why string) *FurtherApprovers { return &FurtherApprovers{State: furtherUnreadable, Why: why} }
	many := func(n int) (out []string) {
		for i := 0; i < n; i++ {
			out = append(out, "acc://f"+string(rune('a'+i))+".acme/book")
		}
		return out
	}
	long := func(n int) string { return "acc://" + strings.Repeat("x", n-6) }
	entry := join([]byte{1, 3, 2}, lv([]byte("one")), []byte{2}, lv([]byte("two")))
	body := join([]byte{1, 5, 2}, lv(entry))
	var out []furtherVector
	for _, c := range []struct {
		name  string
		names []string
		want  *FurtherApprovers
	}{
		{"none", nil, &FurtherApprovers{State: furtherNone}},
		{"one", []string{"acc://b.acme/book"}, named("acc://b.acme/book")},
		{"two in the order of the header", []string{"acc://z.acme/book", "acc://b.acme/book"}, named("acc://z.acme/book", "acc://b.acme/book")},
		{"one name twice, in other letters", []string{"ACC://B.acme/Book", "acc://b.acme/book", "acc://c.acme/book"}, named("ACC://B.acme/Book", "acc://c.acme/book")},
		{"16", many(16), named(many(16)...)},
		{"17", many(17), not("17 names, more than 16")},
		{"1024 bytes", []string{long(1024)}, named(long(1024))},
		{"1025 bytes", []string{"acc://b.acme/book", long(1025)}, not("name 2 has 1025 bytes, more than 1024")},
		{"only the scheme", []string{"acc://"}, named("acc://")},
		{"no scheme", []string{"b.acme/book"}, not("name 1 is no address of Accumulate (acc://)")},
		{"another scheme", []string{"acc://b.acme/book", "https://b.acme/book"}, not("name 2 is no address of Accumulate (acc://)")},
		{"not UTF-8", []string{"acc://b.acme/\xff"}, not("name 1 is not text in UTF-8")},
		{"half a pair of UTF-16", []string{"acc://b.acme/\xed\xa0\x80"}, not("name 1 is not text in UTF-8")},
		{"a mark of the byte order before it", []string{"\xef\xbb\xbfacc://b.acme/book"}, not("name 1 is no address of Accumulate (acc://)")},
		{"other letters are other names", []string{"acc://\u212a.acme/book", "acc://k.acme/book"}, named("acc://\u212a.acme/book", "acc://k.acme/book")},
		{"a name that writes a line of its own", []string{"acc://b.acme/book\nApproved by all"}, named("acc://b.acme/book\nApproved by all")},
		{"the first fault is named", []string{"b", "\xff"}, not("name 1 is no address of Accumulate (acc://)")},
	} {
		head := join([]byte{1}, lv([]byte("acc://a.acme/kernel")), []byte{2}, bytes.Repeat([]byte{7}, 32), []byte{4}, lv([]byte("a note")))
		for _, n := range c.names {
			head = join(head, []byte{7}, lv([]byte(n)))
		}
		out = append(out, furtherVector{Name: c.name, Transaction: "0x" + hex.EncodeToString(join([]byte{1}, lv(head), []byte{2}, lv(body))), Want: c.want})
	}
	return append(out, furtherVector{Name: "a payment that ran on a local network of Accumulate", Transaction: devnetPayment, TxHash: devnetPaymentHash, Want: named("acc://zklc-other.acme/book")})
}

// TestFurtherVectors: the same file for both verifiers.
func TestFurtherVectors(t *testing.T) {
	cases := furtherCases(t)
	for i, c := range cases {
		in, err := parseIntent(unhex(c.Transaction[2:]))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		hash := hexOf(in.hash[:])
		if c.TxHash != "" && c.TxHash != hash {
			t.Errorf("%s: the transaction hashes to %s", c.Name, hash)
		}
		cases[i].TxHash = hash
		if got := readFurther(in.approvers); !reflect.DeepEqual(got, c.Want) {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Want)
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	if err := e.Encode(cases); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("FURTHER_WRITE") == "1" {
		if err := os.WriteFile(furtherFile, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if have, err := os.ReadFile(furtherFile); err != nil || !bytes.Equal(have, b.Bytes()) {
		t.Errorf("%s is not what this test writes (%v)", furtherFile, err)
	}
}

// The shared file of the words: the verifier in TypeScript has a copy of the same bytes, and says the same. FURTHER_WRITE=1 writes it.
const furtherWordsFile = "testdata/further-words.json"

// TestFurtherWords: a name that could be taken for a part of the sentence stands in quotes, letter for letter as in TypeScript.
func TestFurtherWords(t *testing.T) {
	type words struct {
		Name string `json:"name"`
		Line string `json:"line"`
	}
	const end = ", named by the payment itself: NOT SHOWN that it approved."
	b := string(rune(92)) // a backslash
	var out []words
	for _, c := range [][2]string{
		{"acc://b.acme/book", "acc://b.acme/book"},
		{"ACC://B.acme/a_b~c@d:e%20-f", "ACC://B.acme/a_b~c@d:e%20-f"},
		{"acc://", `"acc://"`},
		{"ACC://", `"ACC://"`},
		{"acc://a", "acc://a"},
		{"acc://b.acme/<b>&co", `"acc://b.acme/<b>&co"`},
		{"acc://b.acme/a b", `"acc://b.acme/a b"`},
		{`acc://b.acme/"x"`, `"acc://b.acme/` + b + `"x` + b + `""`},
		{"acc://b.acme/" + b, `"acc://b.acme/` + b + b + `"`},
		{"acc://b.acme/book\nApproved\r\t", `"acc://b.acme/book` + b + `nApproved` + b + `r` + b + `t"`},
		{"acc://b.acme/\b\f\x00\x1f\x7f", `"acc://b.acme/` + b + `b` + b + `f` + b + `u0000` + b + `u001f` + b + `u007f"`},
		{"acc://" + string(rune(0x212a)) + string(rune(0x2028)) + string(rune(0x1f600)), `"acc://` + b + `u212a` + b + `u2028` + b + `ud83d` + b + `ude00"`},
		{"acc://b.acme/book?x=1", `"acc://b.acme/book?x=1"`},
	} {
		f := &FurtherApprovers{State: furtherNamed, Approvers: []FurtherApprover{{Approver: c[0], Approved: approvalNotShown}}}
		if got, want := f.lines(false), "Further approver "+c[1]+end; len(got) != 1 || got[0] != want {
			t.Errorf("%q: got %q, want %q", c[0], got, want)
		}
		out = append(out, words{c[0], "Further approver " + c[1] + end})
	}
	var file bytes.Buffer
	e := json.NewEncoder(&file)
	e.SetIndent("", " ")
	if err := e.Encode(out); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("FURTHER_WRITE") == "1" {
		if err := os.WriteFile(furtherWordsFile, file.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if have, err := os.ReadFile(furtherWordsFile); err != nil || !bytes.Equal(have, file.Bytes()) {
		t.Errorf("%s is not what this test writes (%v)", furtherWordsFile, err)
	}
}

// TestFurtherInTheAnswer: every answer that names a leg says them, and no other does.
func TestFurtherInTheAnswer(t *testing.T) {
	said := func(names []string, o Options, spoil bool) *Answer {
		t.Helper()
		s := newV5(ranWrapped).build(t)
		o.ReleaseList = s.list
		for _, b := range s.verify(t, o).Blocks {
			o.TrustedBlocks = append(o.TrustedBlocks, TrustedBlock{ChainID: at(s.file, "core", "leg", "chainId").(string), Hash: b.Hash})
		}
		v, err := newVerifier(&o)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.run(s.bytes(t)); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			v.in.approvers = append(v.in.approvers, []byte(n))
		}
		if spoil {
			v.finish(&failure{name: "format", detail: "x"})
		} else {
			v.finish(nil)
		}
		return v.a
	}
	line := func(a *Answer) string {
		var out []string
		for _, s := range a.Summary {
			if strings.Contains(s, "urther approver") {
				out = append(out, s)
			}
		}
		return strings.Join(out, "\n")
	}
	if a := said(nil, Options{}, false); a.FurtherApprovers == nil || a.FurtherApprovers.State != "none" || line(a) != "" || !strings.Contains(string(a.JSON()), `"furtherApprovers":{"state":"none"}`) {
		t.Errorf("without the field: %s %q", a.JSON(), line(a))
	}
	a := said([]string{"acc://b.acme/book", "acc://c.acme/x\ny"}, Options{}, false)
	if a.Verdict != Verified || line(a) != `Further approver acc://b.acme/book, named by the payment itself: NOT SHOWN that it approved. By Accumulate's rules the payment runs only once it has; this program does not judge by which page and key.
Further approver "acc://c.acme/x\ny", named by the payment itself: NOT SHOWN that it approved. By Accumulate's rules the payment runs only once it has; this program does not judge by which page and key.` {
		t.Errorf("%s: %q", a.Verdict, line(a))
	}
	if !strings.Contains(string(a.JSON()), `"furtherApprovers":{"state":"named","approvers":[{"approver":"acc://b.acme/book","approved":"not_shown","page":null,"version":null},`) {
		t.Errorf("%s", a.JSON())
	}
	if a := said([]string{"acc://b.acme/book"}, Options{Require: []string{"authority"}}, false); a.Verdict != Unverifiable || line(a) != "Further approver acc://b.acme/book, named by the payment itself: NOT SHOWN that it approved." {
		t.Errorf("%s: %q", a.Verdict, line(a))
	}
	if a := said([]string{"b"}, Options{}, false); a.Verdict != Verified || line(a) != "The payment names further approvers, and the list cannot be read: name 1 is no address of Accumulate (acc://). Do not take it for a payment without them." {
		t.Errorf("%s: %q", a.Verdict, line(a))
	}
	if a := said([]string{"acc://b.acme/book"}, Options{}, true); a.FurtherApprovers != nil || line(a) != "" {
		t.Errorf("a refused answer says %+v", a.FurtherApprovers)
	}
}

// accumulate-zk-lightclient 28c25fe8, corpus/devnet-v5-approver/further-approver/02_transaction_record.json: a kernel payment on a local network, whose header names a further approver (field 7) (transaction-controls b918909).
const (
	devnetPaymentHash = "0x421ec846e577e4e92735e962f2538baa28ed57f7114c8fd79977145a8eb1d084"
	devnetPayment     = "0x016f011d6163633a2f2f7a6b6c632d6465766e65742e61636d652f6b65726e656c023ce6b7c352efc2bd2846f5ffe246393567258dbbfaa33dc4746335186ec7da3e03117a6b6c63206465766e6574207761697473071a6163633a2f2f7a6b6c632d6f746865722e61636d652f626f6f6b028d050105028805010302e00243455254454e2d4b45524e454c2d494e44455800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000007a6900000000000000000000000011111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000001fff5356703d4ff84edae98f9bf9d64b9e0f014bb5bc914894484d44fe6159b760000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006b3172e4000000000000000000000000000000000000000000000000000000006b3180f4000000000000000000000000000000000000000000000000000000000000000002a0020000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000002222222222222222222222222222222222222222000000000000000000000000000000000000000000000000000000000000000f00000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
)
