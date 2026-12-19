package release_test

import (
	"bytes"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// The hashes are those that C08's own tools wrote into its cores for the same file.
func TestParse(t *testing.T) {
	l, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l[0].SHA256 != "0xbb4a16e3ff556473f7b2b3d25c6090ae87cb6e6fc2c2a7ebf805c4d4511c0dd4" || len(l[0].On(84532)) != 1 || len(l[1].On(84532)) != 3 || len(l[0].On(1)) != 0 {
		t.Fatalf("%d releases, %s", len(l), l[0].SHA256)
	}
	if l.InForce(84532, 1797811199).ID != l[0].ID || l.InForce(84532, 1797811200).ID != l[1].ID || len(l.Rules(84532)[1].Rows) != 3 {
		t.Fatal("the release of a time")
	}
	if lc, err := l[0].On(84532)[0].Light(); err != nil || lc.Checkpoint.Height != 18915203 {
		t.Fatal(lc, err)
	}
	for name, x := range map[string][2]string{
		"format":    {"certen-release-list/1", "certen-release-list/2"},
		"validFrom": {`"validFrom":"1796774400"`, `"validFrom":"1797811200"`},
		"asserter":  {`"effectAsserter":null`, `"effectAsserter":{}`},
		"height":    {`"height":"18915203"`, `"height":"x"`},
	} {
		bad := bytes.ReplaceAll(simchain.Releases, []byte(x[0]), []byte(x[1]))
		if bytes.Equal(bad, simchain.Releases) {
			bad = bytes.ReplaceAll(simchain.Releases, []byte(spaced(x[0])), []byte(spaced(x[1])))
		}
		if bytes.Equal(bad, simchain.Releases) {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := release.Parse(bad); err == nil {
			t.Errorf("a list with another %s is taken", name)
		}
	}
}

// spaced is the same with a space after the colon, as an indented file has it.
func spaced(s string) string { return string(bytes.Replace([]byte(s), []byte(`":`), []byte(`": `), 1)) }
