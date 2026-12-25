package authority

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The vectors are those that the validator's Go code wrote for @certen/verify, with Accumulate's own library as the judge.
func TestSignaturesLikeAccumulate(t *testing.T) {
	seen := map[string]int{}
	for _, name := range []string{"valid", "adversarial", "kermit", "kermit2"} {
		f, err := os.Open("testdata/sigtypes/" + name + ".json.gz")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Vectors []struct {
				ID, Type, Transaction, TxHash, Signature, NetworkName string
				Expect                                                struct{ Verdict, KeyHash, Form, EthRule string }
			}
		}
		if err := json.NewDecoder(z).Decode(&file); err != nil {
			t.Fatal(err)
		}
		for _, v := range file.Vectors {
			raw, _ := hex.DecodeString(v.Transaction)
			tx, _ := hex.DecodeString(v.TxHash)
			sig, _ := hex.DecodeString(v.Signature)
			network := v.NetworkName
			if network == "" {
				network = "DevNet"
			}
			got, hash := invalid, ""
			x, err := decodeUnion("signature", sig)
			if err == nil {
				got = verify(x, [32]byte(tx), raw, network)
				if inner, _, ok := unwrap(x); ok {
					hash = hexed(keyHash(inner.num("type"), inner.bytes("publicKey")))
				}
			}
			want := map[string]form{"metadata": whole, "eip712": whole, "initiator-merkle": older}[v.Expect.Form]
			named := v.Expect.Verdict != "accepted"
			if v.Expect.Verdict == "refused:key_not_on_page" || strings.HasPrefix(v.Expect.Verdict, "named:") {
				// The key signed; that it is not on the page, or by which executor, is judged elsewhere.
				if got == invalid {
					t.Errorf("%s: %s, here invalid", v.ID, v.Expect.Verdict)
				}
				seen["signed all the same"]++
				continue
			}
			if v.Expect.Form == "v1-rule" { // of an executor that Kermit never ran
				if got != invalid {
					t.Errorf("%s: %d", v.ID, got)
				}
				continue
			}
			if named {
				want = invalid
			}
			if got != want || !named && hash != v.Expect.KeyHash {
				t.Errorf("%s: %d, want %d (%s) %s %s", v.ID, got, want, v.Expect.Verdict, hash, v.Expect.KeyHash)
			}
			seen[v.Type+map[bool]string{true: " refused", false: " accepted"}[named]]++
		}
	}
	t.Log(seen)
	for _, x := range unions["signature"] {
		if x.n != delegated && x.n != authorityVote && (seen[x.name+" accepted"] < 4 || seen[x.name+" refused"] < 2) {
			t.Error("too few of", x.name)
		}
	}
}
