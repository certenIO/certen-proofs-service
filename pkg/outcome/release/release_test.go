package release_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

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
