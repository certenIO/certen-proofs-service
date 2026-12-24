package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

const block = "0x1111111111111111111111111111111111111111111111111111111111111111"

// TestMain lets this program be the verifier: it says what the file tells it to.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[2] == "--json" {
		var f struct {
			Core struct {
				Say struct {
					First, Second json.RawMessage
					Exit          []int
					Sleep         int
					Raw           string
				}
			}
		}
		raw, _ := os.ReadFile(os.Args[1])
		_ = json.Unmarshal(raw, &f)
		say, all := f.Core.Say, strings.Join(os.Args[3:], " ")
		time.Sleep(time.Duration(say.Sleep) * time.Millisecond)
		if len(os.Environ()) > 3 { // PATH, SYSTEMROOT, and what Windows adds
			fmt.Fprintln(os.Stderr, os.Environ())
			os.Exit(3)
		}
		out, code := say.First, say.Exit[0]
		if strings.Contains(all, "--trusted-block 84532:"+block) {
			out, code = say.Second, say.Exit[1]
		}
		fmt.Print(say.Raw + string(out))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestVerify(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OUTCOME_SERVICE_TOKEN_SECRET", "must not be seen")
	p := Program{File: self, Hash: evidence.Hash(raw), Releases: "list.json", Timeout: 20 * time.Second}
	needs := `{"verdict":"unverifiable","reason":"block_not_final","blocks":[{"hash":"` + block + `"}]}`
	good := func(auth string) string { return `{"verdict":"verified","outcome":{"authorization":"` + auth + `"}}` }
	for name, x := range map[string]struct {
		first, second string
		exit          []int
		more          string
		want          string // "": an error
	}{
		"verified":                          {needs, good("proven_on_chain"), []int{2, 0}, "", good("proven_on_chain")},
		"verified, not proven":              {needs, good("not_proven_on_chain"), []int{2, 4}, "", good("not_proven_on_chain")},
		"verified, verifier unknown":        {needs, good("verifier_not_in_release"), []int{2, 4}, "", good("verifier_not_in_release")},
		"refused":                           {`{"verdict":"refused"}`, "", []int{1, 0}, "", `{"verdict":"refused"}`},
		"unverifiable":                      {needs, needs, []int{2, 2}, "", needs},
		"verified with the code of refused": {needs, good("proven_on_chain"), []int{2, 1}, "", ""},
		"proven, and yet 4":                 {needs, good("proven_on_chain"), []int{2, 4}, "", ""},
		"not proven, and yet 0":             {needs, good("not_proven_on_chain"), []int{2, 0}, "", ""},
		"refused with 0":                    {`{"verdict":"refused"}`, "", []int{0, 0}, "", ""},
		"no answer":                         {`{}`, "", []int{3, 3}, "", ""},
		"no JSON":                           {`{}`, "", []int{0, 0}, `,"raw":"hello "`, ""},
		"a block without a hash":            {`{"verdict":"unverifiable","blocks":[{}]}`, "", []int{2, 2}, "", ""},
	} {
		file := fmt.Sprintf(`{"core":{"leg":{"chainId":"84532"},"say":{"first":%s,"second":%s,"exit":[%d,%d]%s}}}`, x.first, or(x.second), x.exit[0], x.exit[1], x.more)
		got, err := p.Verify(context.Background(), []byte(file))
		if string(got) != x.want || (err == nil) != (x.want != "") {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	slow := p
	slow.Timeout = 300 * time.Millisecond
	if _, err := slow.Verify(context.Background(), []byte(`{"core":{"leg":{"chainId":"84532"},"say":{"first":{},"sleep":20000,"exit":[0,0]}}}`)); err == nil || !strings.Contains(err.Error(), "no answer in") {
		t.Error("a program that hangs: ", err)
	}
	other := p
	if other.File = filepath.Join(t.TempDir(), "other"); os.WriteFile(other.File, []byte("x"), 0o700) != nil {
		t.Fatal()
	}
	if _, err := other.Verify(context.Background(), []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "not the one") {
		t.Error("another program: ", err)
	}
}

func or(s string) string {
	if s == "" {
		return "null"
	}
	return s
}
