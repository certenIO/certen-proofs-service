package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheConfigIsReadByItsExactNames(t *testing.T) {
	for doc, want := range map[string]string{
		`{"ReleaseList":"l"}`:                               "ReleaseList",
		`{"accumulateOperators":2,"accumulateoperators":1}`: "accumulateoperators",
		`{"accumulateOperators":2,"accumulateOperators":1}`: "twice",
		`{"accumulate":[{"operator":"a","Operator":"b"}]}`:  "Operator",
		`{"releaseList":"l"}{}`:                             "follows",
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		err := command(context.Background(), []string{"run", "--config", p}, &bytes.Buffer{}, 1)
		if err == nil || !strings.HasPrefix(err.Error(), "the config: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

// The chains served elsewhere are looked at before anything starts, whatever the command.
func TestTheChainsServedElsewhere(t *testing.T) {
	const night = `{"chainId":6436001,"by":"midnight-attestor-writer"}`
	nodes := `"accumulate":[{"operator":"a","api":"http://127.0.0.1:1/v3","comet":["http://127.0.0.1:1"]},{"operator":"b","api":"http://127.0.0.2:1/v3","comet":["http://127.0.0.2:1"]}],"chains":[{"chainId":84532},{"chainId":6436099}]`
	try := func(list string, args ...string) error {
		t.Helper()
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(`{`+nodes+`,"servedElsewhere":`+list+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return command(context.Background(), append([]string{args[0], "--config", p}, args[1:]...), &bytes.Buffer{}, 1)
	}
	for list, want := range map[string]string{
		`[{"chainId":6436001,"by":"midnight-attestor-writer","since":1}]`: "since",
		`[{"chainid":6436001,"by":"midnight-attestor-writer"}]`:           "chainid",
		`[{"chainId":6436001}]`:                                              "no such writer",
		`[{"chainId":-1,"by":"midnight-attestor-writer"}]`:                   "chainId",
		`[{"chainId":18446744073715987617,"by":"midnight-attestor-writer"}]`: "chainId", // 2^64 + 6436001
		`[{"chainId":"6436001","by":"midnight-attestor-writer"}]`:            "chainId",
		`[{"chainId":84532,"by":"midnight-attestor-writer"}]`:                "does not serve",
		`[{"chainId":6436099,"by":"midnight-attestor-writer"}]`:              "stands in chains as well",
		`[` + night + `,` + night + `]`:                                      "twice",
		`[` + night + `]`:                                                    "", // this one is let in, and gets as far as the commit or the database
		`[]`:                                                                 "",
	} {
		for _, args := range [][]string{{"run"}, {"add", "--chain", "84532", "--kernel", "0x" + strings.Repeat("11", 20), "--tx", strings.Repeat("ab", 32)},
			{"leg", "--chain", "84532", "--kernel", "0x" + strings.Repeat("11", 20), "--tx", strings.Repeat("ab", 32)}} {
			err := try(list, args...)
			if refused := err != nil && strings.HasPrefix(err.Error(), "the config: "); err == nil || refused != (want != "") || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: %v", args[0], list, err)
			}
		}
	}
	for _, x := range []struct{ list, chain, want string }{
		{`[` + night + `]`, "6436001", "served by midnight-attestor-writer, not by this worker"},
		{`[` + night + `]`, "84532", "127.0.0"}, // it asks Accumulate, where nobody answers
		{`[]`, "6436001", "127.0.0"},
	} {
		for _, what := range []string{"add", "leg"} {
			err := try(x.list, what, "--chain", x.chain, "--kernel", "0x"+strings.Repeat("11", 20), "--tx", strings.Repeat("ab", 32))
			if served := err != nil && strings.Contains(err.Error(), "not by this worker"); err == nil || served != (x.want != "127.0.0") {
				t.Errorf("%s %s with %s: %v", what, x.chain, x.list, err)
			}
		}
	}
}
