package main

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
)

// The operator writes the file with the RPC addresses by what these two texts say. They named the settings of another program (CODE-CHECK-3, row 4).
func TestTheSettingsThatTheOperatorIsToldAreRead(t *testing.T) {
	compose, err := os.ReadFile("../../docker-compose.block-monitor.yml")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`BLOCK_MONITOR_CHAINS:-([0-9,]+)`).FindSubmatch(compose)
	if list == nil {
		t.Fatal("the compose file names no chains")
	}
	var read []string
	for _, id := range strings.Split(string(list[1]), ",") {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		key := ethrpc.ChainKeyForID(n)
		read = append(read, ethrpc.EndpointVariablesForChain(key)...)
		for _, end := range []string{"_RPC_URL", "_URL_FALLBACKS"} {
			name := ethrpc.ChainEnvPrefix(key) + end
			for where, text := range map[string]string{"the compose file": string(compose), "README.md": string(readme)} {
				if !strings.Contains(text, name) {
					t.Errorf("%s does not name %s, for chain %s", where, name, id)
				}
			}
		}
	}
	for _, name := range regexp.MustCompile(`[A-Z_]+_(?:RPC_URL|URL_FALLBACKS)\b`).FindAllString(string(compose)+string(readme), -1) {
		if !slices.Contains(read, name) {
			t.Errorf("%s is named, and the monitor does not read it", name)
		}
	}
}
