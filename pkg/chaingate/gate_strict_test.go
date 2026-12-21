package chaingate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A member in another case, given twice or after the document would be read as something the writer did not write.
func TestTheConfigIsReadByItsExactNames(t *testing.T) {
	for doc, want := range map[string]string{
		`{"stateDir":"s","STATEDIR":"t"}`:                   "STATEDIR",
		`{"stateDir":"s","stateDir":"t"}`:                   "twice",
		`{"chains":{"5":{"maxGwei":1,"MaxGwei":1000}}}`:     "MaxGwei",
		`{"chains":{"5":{"maxGwei":1},"05":{"maxGwei":9}}}`: "05",
		`{"stateDir":"s"}{"stateDir":"t"}`:                  "follows",
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConfig(p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestAnOrderIsReadByItsExactNames(t *testing.T) {
	n := startNode(t, "--block-time", "1")
	r := newRig(t, n, "relayer")
	g, _ := r.open(nil)
	h := g.Handler()
	end := time.Now().Add(time.Hour).Unix()
	order := func(more string) string {
		return fmt.Sprintf(`{"id":"x","chain":31337,"to":"%s","data":"%s","notAfter":%d%s`, counter, slot(4), end, more)
	}
	for _, bad := range []string{order(`,"GasCeiling":9}`), order(`,"gasCeiling":100000,"GASCEILING":9000000}`), order(`,"data":"0x"}`), order(`}{}`)} {
		if code, o := post(t, h, "/orders", token("relayer"), bad); code != 400 || o["error"] != "BAD_ORDER" {
			t.Errorf("%s got %d %v", bad, code, o)
		}
	}
	if code, o := post(t, h, "/orders", token("relayer"), order(`,"gasCeiling":100000}`)); code != 200 {
		t.Errorf("the exact order got %d %v", code, o)
	}
}
