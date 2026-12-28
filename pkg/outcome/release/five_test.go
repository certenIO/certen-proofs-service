package release_test

import (
	"crypto/sha256"
	"encoding/hex"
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
		batch(a)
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
		"another partition with its id": func(a, c row) {
			for _, x := range []row{a, c} {
				x["partition"], x["chainIdHash"] = "DevNet.BVN2", "0xfcb5d09f9dfa2b973b6644fedea8864e7a38fc40f9faaf86bd331b3404efacc6"
			}
		},
		"the highest floor": both("minHeaderHeight", "18446744073709551615"),
	} {
		if err := make(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, edit := range map[string]func(a, c row){
		"no rules":               both("rules", []any{}),
		"five pairs":             both("rules", pairs(9, 2, 9, 3, 9, 4, 9, 5, 9, 6)),
		"before the tagged tree": both("rules", pairs(9, 1)),
		"an older version":       both("rules", pairs(8, 5)),
		"twice":                  both("rules", pairs(9, 2, 9, 2)),
		"falling":                both("rules", pairs(10, 0, 9, 2)),
		"every later version":    both("rules", pairs(65535, 0)),
		"every later level":      both("rules", pairs(9, 65535)),
		"no role":                both("role", ""),
		"another role":           both("role", "all"),
		"version 6":              both("statementVersion", 6),
		"version 4 with a role":  func(a, c row) { delete(c, "statementVersion") },
		"one anchor, two rules":  func(a, c row) { c["rules"] = pairs(9, 3) },
		"one anchor, two codes":  func(a, c row) { c["anchorCodeHash"] = "0x" + strings.Repeat("11", 32) },
		"one anchor, two versions": func(a, c row) {
			delete(c, "statementVersion")
			delete(c, "role")
			delete(c, "rules")
			delete(c, "batchProgramA")
			delete(c, "batchProgramB")
		},
		"flags of version 4":        both("requiredFlags", 17),
		"executors as in version 4": both("allowedExecutorVersions", []int{9}),
		"one adapter in both roles": func(a, c row) { c["adapter"] = a["adapter"] },
		"one adapter, two anchors":  func(a, c row) { c["adapter"], c["anchor"] = a["adapter"], other },
		"one adapter, two versions": func(a, c row) {
			c["adapter"], c["anchor"] = a["adapter"], other
			delete(c, "statementVersion")
			delete(c, "role")
			delete(c, "rules")
			delete(c, "batchProgramA")
			delete(c, "batchProgramB")
		},
		"one anchor, two programs":   func(a, c row) { c["intentProgramA"] = c["intentProgramB"] },
		"one anchor, two partitions": func(a, c row) { c["partition"] = "acc://other" },
		"one anchor, two verifiers":  func(a, c row) { c["verifierBCodeHash"] = c["verifierACodeHash"] },
		"no batch program":           func(a, c row) { delete(a, "batchProgramA"); delete(c, "batchProgramA") },
		"a batch program of its own": func(a, c row) { c["batchProgramB"] = "0x" + strings.Repeat("c5", 32) },
		"one program for both ways":  func(a, c row) { a["batchProgramA"], c["batchProgramA"] = a["intentProgramA"], a["intentProgramA"] },
		"one batch program twice":    func(a, c row) { a["batchProgramB"], c["batchProgramB"] = a["batchProgramA"], a["batchProgramA"] },
		"a short batch program":      both("batchProgramA", "0x"+strings.Repeat("a6", 31)),
		"batches in version 4": func(a, c row) {
			c["adapter"], c["anchor"] = other, other
			delete(c, "statementVersion")
			delete(c, "role")
			delete(c, "rules")
		},
		"version 0 written out": both("statementVersion", 0),
		"version 0 and no more": func(a, c row) {
			c["anchor"], c["statementVersion"], c["role"], c["rules"] = other, 0, "", nil
			delete(c, "batchProgramA")
			delete(c, "batchProgramB")
		},
		"an empty role of version 4": func(a, c row) {
			c["anchor"], c["role"], c["rules"] = other, "", nil
			delete(c, "batchProgramA")
			delete(c, "batchProgramB")
			delete(c, "statementVersion")
		},
		"version 4, one anchor twice": func(a, c row) {
			for _, x := range []row{a, c} {
				delete(x, "statementVersion")
				delete(x, "role")
				delete(x, "rules")
				delete(x, "batchProgramA")
				delete(x, "batchProgramB")
			}
		},
	} {
		if make(edit) == nil {
			t.Error("taken:", name)
		}
	}
}

// batch gives a row for version 5 the programs of a batch.
func batch(a map[string]any) {
	a["batchProgramA"], a["batchProgramB"] = "0x"+strings.Repeat("a6", 32), "0x"+strings.Repeat("b6", 32)
}

// Of a row for version 5 the partition and the lowest height are read as well, and a wrong value is refused by its name. A list without such a row is read as before.
func TestVersionFiveNamesItsPartitionAndFloor(t *testing.T) {
	type row = map[string]any
	parse := func(five bool, edit func(row)) error {
		var l row
		if err := json.Unmarshal(simchain.Releases, &l); err != nil {
			t.Fatal(err)
		}
		a := l["releases"].([]any)[0].(row)["deployments"].([]any)[0].(row)
		if five {
			delete(a, "allowedExecutorVersions")
			delete(a, "requiredFlags")
			a["statementVersion"], a["role"], a["rules"] = 5, release.Payments, []any{row{"version": 9, "level": 2}}
			batch(a)
		}
		edit(a)
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		_, err = release.Parse(raw)
		return err
	}
	set := func(k string, v any) func(row) { return func(a row) { a[k] = v } }
	without := func(k string) func(row) { return func(a row) { delete(a, k) } }
	of := func(name string) func(row) { // a name that is none, with the id that would belong to it
		return func(a row) {
			sum := sha256.Sum256([]byte(name))
			a["partition"], a["chainIdHash"] = name, "0x"+hex.EncodeToString(sum[:])
		}
	}
	for name, x := range map[string]struct {
		edit func(row)
		word string
	}{
		"no partition":                          {without("partition"), "partition"},
		"a partition that is null":              {set("partition", nil), "partition"},
		"an empty partition":                    {of(""), "partition"},
		"the partition of another row":          {set("partition", "DevNet.BVN2"), "partition"},
		"a partition in small letters":          {set("partition", "devnet.bvn1"), "partition"},
		"the short name":                        {of("BVN1"), "partition"},
		"the directory":                         {of("DevNet.Directory"), "partition"},
		"a partition number 0":                  {of("DevNet.BVN0"), "partition"},
		"a space behind it":                     {of("DevNet.BVN1 "), "partition"},
		"no chainIdHash":                        {without("chainIdHash"), "partition"},
		"no lowest height":                      {without("minHeaderHeight"), "minHeaderHeight"},
		"a lowest height that is null":          {set("minHeaderHeight", nil), "minHeaderHeight"},
		"a lowest height of 0":                  {set("minHeaderHeight", "0"), "minHeaderHeight"},
		"a lowest height with a zero in front":  {set("minHeaderHeight", "01"), "minHeaderHeight"},
		"a lowest height with a sign":           {set("minHeaderHeight", "+1"), "minHeaderHeight"},
		"a lowest height of 65 bits":            {set("minHeaderHeight", "18446744073709551616"), "minHeaderHeight"},
		"a lowest height that is no number":     {set("minHeaderHeight", "latest"), "minHeaderHeight"},
		"a lowest height that is a JSON number": {set("minHeaderHeight", 1), "minHeaderHeight"},
	} {
		if err := parse(true, x.edit); err == nil || !strings.Contains(err.Error(), x.word) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, five := range []bool{false, true} {
		if err := parse(five, func(row) {}); err != nil {
			t.Error(five, err)
		}
	}
	for name, edit := range map[string]func(row){"no partition": without("partition"), "no lowest height": without("minHeaderHeight")} {
		if err := parse(false, edit); err != nil {
			t.Errorf("version 4, %s: %v", name, err)
		}
	}
}
