package release_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// A release with an anchor for version 5: its two adapters are two rows. What the anchor's constructor refuses, and what mixes the versions, is refused.
func TestVersionFive(t *testing.T) {
	type row = map[string]any
	pairs := func(of ...int) []any {
		out := []any{}
		for i := 0; i < len(of); i += 2 {
			out = append(out, row{"version": of[i], "level": of[i+1]})
		}
		return out
	}
	const other = "0x7411000000000000000000000000000000000003"
	make := func(edit func(a, c row)) error {
		var l row
		if err := json.Unmarshal(simchain.Releases, &l); err != nil {
			t.Fatal(err)
		}
		r := l["releases"].([]any)[0].(row)
		a := r["deployments"].([]any)[0].(row)
		delete(a, "allowedExecutorVersions")
		delete(a, "requiredFlags")
		a["statementVersion"], a["role"], a["rules"] = 5, release.Payments, pairs(9, 2)
		c := row{}
		for k, v := range a {
			c[k] = v
		}
		c["adapter"], c["role"] = other, release.ControlOnly
		edit(a, c)
		r["deployments"] = append(r["deployments"].([]any), c)
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		_, err = release.Parse(raw)
		return err
	}
	both := func(k string, v any) func(a, c row) { return func(a, c row) { a[k], c[k] = v, v } }
	for name, edit := range map[string]func(a, c row){
		"as it is":        func(a, c row) {},
		"four pairs":      both("rules", pairs(9, 2, 9, 3, 10, 0, 65534, 65534)),
		"a later version": both("rules", pairs(10, 0)),
		"another floor":   func(a, c row) { c["minHeaderHeight"] = "7" },
		"one role twice":  both("role", release.Payments),
	} {
		if err := make(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, edit := range map[string]func(a, c row){
		"no rules":                  both("rules", []any{}),
		"five pairs":                both("rules", pairs(9, 2, 9, 3, 9, 4, 9, 5, 9, 6)),
		"before the tagged tree":    both("rules", pairs(9, 1)),
		"an older version":          both("rules", pairs(8, 5)),
		"twice":                     both("rules", pairs(9, 2, 9, 2)),
		"falling":                   both("rules", pairs(10, 0, 9, 2)),
		"every later version":       both("rules", pairs(65535, 0)),
		"every later level":         both("rules", pairs(9, 65535)),
		"no role":                   both("role", ""),
		"another role":              both("role", "all"),
		"version 6":                 both("statementVersion", 6),
		"version 4 with a role":     func(a, c row) { delete(c, "statementVersion") },
		"one anchor, two rules":     func(a, c row) { c["rules"] = pairs(9, 3) },
		"one anchor, two codes":     func(a, c row) { c["anchorCodeHash"] = "0x" + strings.Repeat("11", 32) },
		"one anchor, two versions":  func(a, c row) { delete(c, "statementVersion"); delete(c, "role"); delete(c, "rules") },
		"flags of version 4":        both("requiredFlags", 17),
		"executors as in version 4": both("allowedExecutorVersions", []int{9}),
		"one adapter in both roles": func(a, c row) { c["adapter"] = a["adapter"] },
		"one adapter, two anchors":  func(a, c row) { c["adapter"], c["anchor"] = a["adapter"], other },
		"one adapter, two versions": func(a, c row) {
			c["adapter"], c["anchor"] = a["adapter"], other
			delete(c, "statementVersion")
			delete(c, "role")
			delete(c, "rules")
		},
		"one anchor, two programs":   func(a, c row) { c["intentProgramA"] = c["intentProgramB"] },
		"one anchor, two partitions": func(a, c row) { c["partition"] = "acc://other" },
		"one anchor, two verifiers":  func(a, c row) { c["verifierBCodeHash"] = c["verifierACodeHash"] },
		"version 0 written out":      both("statementVersion", 0),
		"version 0 and no more": func(a, c row) {
			c["anchor"], c["statementVersion"], c["role"], c["rules"] = other, 0, "", nil
		},
		"an empty role of version 4": func(a, c row) {
			c["anchor"], c["role"], c["rules"] = other, "", nil
			delete(c, "statementVersion")
		},
		"version 4, one anchor twice": func(a, c row) {
			for _, x := range []row{a, c} {
				delete(x, "statementVersion")
				delete(x, "role")
				delete(x, "rules")
			}
		},
	} {
		if make(edit) == nil {
			t.Error("taken:", name)
		}
	}
}
