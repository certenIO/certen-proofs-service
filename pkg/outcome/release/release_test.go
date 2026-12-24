package release_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// The second format is taken by ParseDraft only. Without an asserter it says what the first one says, and an asserter is taken only whole.
func TestParseDraft(t *testing.T) {
	first, err := release.ParseDraft(simchain.Releases)
	if err != nil || first[0].SHA256 != "0x026ba19f3a4be6abc7bf94e5666b80d2dd41c5d9362e6cda04ae09b72e12c16a" {
		t.Fatal(first, err)
	}
	const none = `"effectAsserter":null`
	second := bytes.Replace(simchain.Releases, []byte("certen-release-list/1"), []byte("certen-release-list/2"), 1)
	with := func(asserters string) []byte {
		out := bytes.Replace(second, []byte(none), []byte(`"effectAsserter":`+asserters), 1)
		if bytes.Equal(out, second) != (asserters == "null") {
			t.Fatal("nothing was changed")
		}
		return out
	}
	if l, err := release.ParseDraft(second); err != nil || l[0].SHA256 != first[0].SHA256 {
		t.Fatal(l, err)
	} else if _, ok := l[0].Asserter(84532); ok {
		t.Fatal("an asserter out of nothing")
	}
	const at, code = "0x7411000000000000000000000000000000000003", "0x1111111111111111111111111111111111111111111111111111111111111111"
	row := func(chain, address, code string) string {
		return `{"chainId":"` + chain + `","address":"` + address + `","codeHash":"` + code + `"}`
	}
	good := with("[" + row("84532", at, code) + "]")
	l, err := release.ParseDraft(good)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := l[0].Asserter(84532); !ok || a != (release.Asserter{ChainID: "84532", Address: at, CodeHash: code}) || l[0].SHA256 == first[0].SHA256 {
		t.Fatal(a, ok)
	}
	if a, ok := l[0].Asserter(421614); ok {
		t.Fatal("the asserter of another chain: ", a)
	}
	if _, err := release.Parse(good); err == nil {
		t.Fatal("Parse takes the draft")
	}
	if _, err := release.Parse(second); err == nil {
		t.Fatal("Parse takes the second format")
	}
	if _, err := release.ParseDraft(bytes.Replace(good, []byte("certen-release-list/2"), []byte("certen-release-list/1"), 1)); err == nil {
		t.Fatal("a list of the first format names an asserter")
	}
	adapter := l[0].On(84532)[0].Adapter
	for name, x := range map[string]string{
		"no list":               row("84532", at, code),
		"an empty list":         `[]`,
		"no chain":              `[{"address":"` + at + `","codeHash":"` + code + `"}]`,
		"no address":            `[{"chainId":"84532","codeHash":"` + code + `"}]`,
		"no code hash":          `[{"chainId":"84532","address":"` + at + `"}]`,
		"a key more":            `[{"chainId":"84532","address":"` + at + `","codeHash":"` + code + `","x":1}]`,
		"a chain with a zero":   "[" + row("084532", at, code) + "]",
		"a chain without a row": "[" + row("1", at, code) + "]",
		"one chain twice":       "[" + row("84532", at, code) + "," + row("84532", "0x7411000000000000000000000000000000000004", code) + "]",
		"the zero address":      "[" + row("84532", "0x0000000000000000000000000000000000000000", code) + "]",
		"a short address":       "[" + row("84532", "0x74", code) + "]",
		"the code of nothing":   "[" + row("84532", at, "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470") + "]",
		"a code hash of zeros":  "[" + row("84532", at, "0x0000000000000000000000000000000000000000000000000000000000000000") + "]",
		"the adapter":           "[" + row("84532", adapter, code) + "]",
	} {
		if _, err := release.ParseDraft(with(x)); err == nil {
			t.Errorf("%s is taken", name)
		}
	}
	if _, err := release.ParseDraft(bytes.Replace(second, []byte(none), []byte(`"effects":null`), 1)); err == nil {
		t.Error("a release without the key is taken")
	}
}

// The hash is the one that C08's own tools wrote into its cores for the same file. The second release here is for this test only.
func TestParse(t *testing.T) {
	l, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 1 || l[0].SHA256 != "0x026ba19f3a4be6abc7bf94e5666b80d2dd41c5d9362e6cda04ae09b72e12c16a" || len(l[0].On(84532)) != 3 || len(l[0].On(1)) != 0 {
		t.Fatalf("%d releases, %s", len(l), l[0].SHA256)
	}
	if lc, err := l[0].On(84532)[0].Light(); err != nil || lc.Checkpoint.Height != 18915203 {
		t.Fatal(lc, err)
	}
	var file map[string]any
	if err := json.Unmarshal(simchain.Releases, &file); err != nil {
		t.Fatal(err)
	}
	second := maps.Clone(file["releases"].([]any)[0].(map[string]any))
	second["id"], second["validFrom"], second["deployments"] = "test-only-second", "1797811200", second["deployments"].([]any)[:4]
	file["releases"] = append(file["releases"].([]any), second)
	two, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if l, err = release.Parse(two); err != nil {
		t.Fatal(err)
	}
	if l.InForce(84532, 1797811199).ID != l[0].ID || l.InForce(84532, 1797811200).ID != "test-only-second" || l.InForce(84532, 1).ID != l[0].ID || len(l.Rules(84532)[0].Rows) != 3 ||
		len(l.Rules(84532)[1].Rows) != 1 {
		t.Fatal("the release of a time")
	}
	for name, x := range map[string][2]string{
		"format":        {"certen-release-list/1", "certen-release-list/2"},
		"validFrom":     {`"validFrom":"1797638400"`, `"validFrom":"1797811200"`},
		"salt":          {`"creationHash":`, `"salt":"0x","creationHash":`},
		"build":         {"0x8a0b7b02b9b21ff353a243a45761de8822b0097a693221a18fac4ca865361a25", "0xa0b2b5d503289ec52a13cea5a74a5a5b086f49fe07385df9ebce493dd4d9da33"},
		"asserter":      {`"effectAsserter":null`, `"effectAsserter":{}`},
		"height":        {`"height":"18915203"`, `"height":"x"`},
		"runtime code":  {`"runtimeCode"`, `"runtimeCodeOf"`},
		"offset":        {`"principalHashOffsets":[`, `"principalHashOffsets":[99999999,`},
		"control place": {`"controlHashOffsets":[`, `"controlHashOffsets":[-1,`},
	} {
		bad := bytes.ReplaceAll(two, []byte(x[0]), []byte(x[1]))
		if bytes.Equal(bad, two) {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := release.Parse(bad); err == nil {
			t.Errorf("a list with another %s is taken", name)
		}
	}
}
