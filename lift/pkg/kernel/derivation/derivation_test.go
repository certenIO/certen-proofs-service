// Copied from certen-contracts/kernel-spec/validator-kit/derivation/derivation_test.go (kernel-spec draft of 2026-12-04).
// Byte-identical to the source below this header; do not edit here, change the source and re-copy. Only change: the vector file path now reads testdata/ (copied from kernel-spec unchanged).

package derivation

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

type vector struct {
	Name      string   `json:"name"`
	Index     string   `json:"index"`
	Others    []string `json:"others"`
	TxHash    string   `json:"txHash"`
	AccountID string   `json:"accountId"`
	Kernel    string   `json:"kernel"`
	ChainID   uint64   `json:"chainId"`
	OK        bool     `json:"ok"`
	Leaf      string   `json:"leaf"`
	EntryHash string   `json:"entryHash"`
	NotAfter  uint64   `json:"notAfter"`
}

func h(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func h32(t *testing.T, s string) (o [32]byte) { copy(o[:], h(t, s)); return }

// All 45 shared vectors, produced by derivation/derive_ref.py and checked by the Solidity library.
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != 45 {
		t.Fatalf("expected 45 vectors, got %d", len(vs))
	}
	for _, v := range vs {
		others := make([][32]byte, len(v.Others))
		for i, o := range v.Others {
			others[i] = h32(t, o)
		}
		var k [20]byte
		kb := h(t, v.Kernel)
		copy(k[20-len(kb):], kb)
		ok, leaf, entry, na := Derive(h(t, v.Index), others, h32(t, v.TxHash), h32(t, v.AccountID), k, new(big.Int).SetUint64(v.ChainID))
		if ok != v.OK {
			t.Errorf("%s: ok %v, want %v", v.Name, ok, v.OK)
			continue
		}
		if !ok {
			continue
		}
		if hex.EncodeToString(leaf[:]) != v.Leaf || hex.EncodeToString(entry[:]) != v.EntryHash || na != v.NotAfter {
			t.Errorf("%s: leaf/entry/notAfter differ", v.Name)
		}
	}
}

// Entry hashes produced by Accumulate's own Go code for items a0, a1, ... (derivation/FACTS.md, vectors S).
func TestEntryHashMatchesAccumulate(t *testing.T) {
	want := []string{
		"66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
		"a936dca5e1a3253a18dda01283d0870f60cffebf4a592ecacec9b0d700e9498a",
		"ae4e317fec6fbb6265305e1b21ddd0fb7eb256e080518be76b58dc14546f92e6",
		"e4589d9e4917a5496d6473e8e03312a48e4505bc2079774fd8e3ac8173dcd861",
		"bb5cbec6823b0223b83926dcb9d0abf5d0b14452ccb3f497743bed2daf26fa9d",
		"5c47fb36935bcead8b0fcacd4e61554d133431ce1346a151cdd62ea61fb4efae",
		"8105f8bb0f098f2c61ca9ec0bfa2eae0bf428f1b4fe19bbab20e64ba3ccf3c71",
		"c88617fd1d694273684ce5ee4e48002e91311f3292d302beb4f1b0d16b3d4c7c",
	}
	for k, w := range want {
		items := make([][]byte, k)
		for i := range items {
			items[i] = []byte{byte(0xA0 + i)}
		}
		if got := EntryHash(items); hex.EncodeToString(got[:]) != w {
			t.Errorf("k=%d", k)
		}
	}
}

// A transaction built by Accumulate's code (vector S-tx) and a real Kermit transaction (vector R1).
func TestTxHashMatchesAccumulate(t *testing.T) {
	hdr := h(t, "01186163633a2f2f616c6963652e61636d652f696e74656e74730259eb3cb130074f7b1ddb99c8fe14f27e1dbca735bb3da82e1ff0305340a32419")
	e := EntryHash([][]byte{{0xa0}, {0xa1}, {0xa2}})
	if got := TxHash(hdr, BodyWriteData, e); hex.EncodeToString(got[:]) != "67500777869fb15916cb6391e189f79ae02c3dca263f0fb8cb180898fc34d5d2" {
		t.Error("S-tx")
	}
	r1 := h(t, "012b6163633a2f2f63657274656e2d70726f746f636f6c2e61636d652f62696c6c696e672d7265636569707473"+
		"020e2289999f38991abb5de02a64c99d45ea360f5704b5af617bdce7bc405215ab"+
		"032a63657274656e2e62696c6c696e672e726563656970745f6c6f675f686561642073697a653d3837313637")
	re := EntryHashFromItemHashes([][32]byte{h32(t, "04879f8863e6a4b934e1c86822854fe0fd1e343203ae2592031f84760b95ce22")})
	if got := TxHash(r1, BodyWriteData, re); hex.EncodeToString(got[:]) != "035e48310f63f4a7c5532e066693bc63202f73930019f1dfb34344379f60732f" {
		t.Error("R1")
	}
}

func TestPrincipalGrammar(t *testing.T) {
	good := map[string]string{
		"acc://certen-protocol.acme/billing-receipts": "47c381971fd0d4a8742287fe3e62e31394b294b949a4a0ac64f7ab16ef334651",
	}
	for u, w := range good {
		id, err := PrincipalAccountID(u)
		if err != nil || hex.EncodeToString(id[:]) != w {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"acc://alice.acme/a.b_c~d$e&f+g=h:i@j", "acc://a/b"} {
		if _, err := PrincipalAccountID(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	for _, u := range []string{
		"acc://Alice.acme/intents", "acc://alice.acme:123/intents", "acc://u@alice.acme/intents",
		"acc://alice.acme:x@evil.acme/intents", "acc://alice.acme/intents?q=1", "acc://alice.acme/intents#f",
		"acc://alice.acme/int%65nts", "acc://alice.acme//intents", "acc://alice.acme/intents/", "acc://alice.acme",
		"alice.acme/intents", "acc://alice.acme/..", "acc://alice.acme/.", "acc://alice..acme/x", "acc://.alice/x",
		"acc://alice_x.acme/y", "acc://alice.acme/In",
	} {
		if _, err := PrincipalAccountID(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func goodObserved(t *testing.T) (Observed, [32]byte) {
	pay := []byte("abi-encoded calls")
	leg := Leg{ChainID: big.NewInt(11155111), Kind: KindExecute, PayloadHash: Keccak(pay), NotBefore: 1_800_000_000, NotAfter: 1_800_003_600}
	leg.Kernel[19] = 0x11
	id, _ := PrincipalAccountID("acc://alice.acme/intents")
	st := AccountState{Exists: true, Type: AccountTypeDataAccount, Authorities: []Authority{{URL: "acc://alice.acme/book"}}}
	return Observed{
		HeaderBytes: []byte{1, 2, 3}, PrincipalText: "acc://alice.acme/intents", UserTransaction: true,
		BodyWithoutEntry: BodyWriteData, EntryIsDoubleHash: true, Items: [][]byte{EncodeIndex([]Leg{leg}), pay},
		RecordAccountID: id, Before: st, After: st, HeaderN1Time: 1_800_000_000, D12Holds: true, D10Holds: true, Executed: true,
	}, id
}

func TestCheckAcceptsAndAgreesWithDerive(t *testing.T) {
	o, id := goodObserved(t)
	r, err := Check(o)
	if err != nil {
		t.Fatal(err)
	}
	ok, leaf, entry, _ := Derive(o.Items[0], [][32]byte{Sha256(o.Items[1])}, r.TxHash, id, r.Legs[0].Kernel, r.Legs[0].ChainID)
	if !ok || leaf != r.Leaves[0] || entry != r.EntryHash {
		t.Fatal("Check and Derive disagree")
	}
}

func TestCheckRefusals(t *testing.T) {
	cases := map[string]func(o *Observed){
		"D-12 not executed":        func(o *Observed) { o.Executed = false },
		"D-12 block not shown":     func(o *Observed) { o.D12Holds = false },
		"D-10":                     func(o *Observed) { o.D10Holds = false },
		"D-1 synthetic":            func(o *Observed) { o.UserTransaction = false },
		"D-1 scratch":              func(o *Observed) { o.BodyWithoutEntry = []byte{1, 5, 3, 1} },
		"D-1 other type":           func(o *Observed) { o.BodyWithoutEntry = []byte{1, 6} },
		"D-1 factom entry":         func(o *Observed) { o.EntryIsDoubleHash = false },
		"D-2":                      func(o *Observed) { o.HeaderHasFields5to8 = true },
		"D-2 unknown field":        func(o *Observed) { o.HeaderHasUnknownFields = true },
		"D-7 route b, after bad":   func(o *Observed) { o.SoleEntryInBlock = true; o.After.Authorities = nil },
		"D-9 spelling":             func(o *Observed) { o.PrincipalText = "acc://Alice.acme/intents" },
		"D-9 other record":         func(o *Observed) { o.RecordAccountID[0] ^= 1 },
		"D-7 inherited":            func(o *Observed) { o.After.Authorities = nil },
		"D-7 all disabled before":  func(o *Observed) { o.Before.Authorities = []Authority{{URL: "x", Disabled: true}} },
		"D-7 absent before":        func(o *Observed) { o.Before.Exists = false },
		"D-7 not a data account":   func(o *Observed) { o.After.Type = 2 },
		"D-11 extra item":          func(o *Observed) { o.Items = append(o.Items, []byte("x")) },
		"D-11 payload swapped":     func(o *Observed) { o.Items[1] = []byte("other calls") },
		"D-11 missing payload":     func(o *Observed) { o.Items = o.Items[:1] },
		"D-4 no items":             func(o *Observed) { o.Items = nil },
		"D-4 bad index":            func(o *Observed) { o.Items[0] = append([]byte{}, o.Items[0][:64]...) },
		"D-8 more than 7 days out": func(o *Observed) { o.HeaderN1Time = 1_800_003_600 - MaxWindow - 1 },
	}
	for name, mut := range cases {
		o, _ := goodObserved(t)
		mut(&o)
		if _, err := Check(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o, _ := goodObserved(t)
	o.SoleEntryInBlock = true
	o.Before.Exists = false // route (b) reads only the state under N+1
	if _, err := Check(o); err != nil {
		t.Errorf("D-7 route b refused: %v", err)
	}
	o, _ = goodObserved(t)
	o.HeaderN1Time = 1_800_003_600 - MaxWindow
	if _, err := Check(o); err != nil {
		t.Errorf("D-8 boundary refused: %v", err)
	}
}
