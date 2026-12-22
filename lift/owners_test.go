package lift_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// db/OWNERS.tsv gives every table of the shared schema an owner - the one service that writes it once the validators are
// retired - or the label archive: written only by validators, kept read-only for the proofs they made (VR C14 WP3).
const ownersFile = "db/OWNERS.tsv"

const ownersHeader = "table\tcreated_in\tlabel\twritten_today_by\tproofs_service_code_writes\tnote"

var labels = map[string]bool{"proofs-service": true, "outcome-worker": true, "archive": true}

type ownerRow struct{ table, createdIn, label, today, psWrites, note string }

func parseOwners(s string) ([]ownerRow, []string) {
	var bad []string
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
	if len(lines) == 0 || lines[0] != ownersHeader {
		return nil, []string{ownersFile + ": unexpected header"}
	}
	var rows []ownerRow
	for i, l := range lines[1:] {
		f := strings.Split(l, "\t")
		if len(f) != 6 {
			bad = append(bad, ownersFile+" line "+strconv.Itoa(i+2)+": want 6 fields")
			continue
		}
		rows = append(rows, ownerRow{f[0], f[1], f[2], f[3], f[4], f[5]})
	}
	return rows, bad
}

// checkOwners returns every way the table disagrees with the schema and the code. tables are the schema's tables;
// worker are the tables the lifted writers (the outcome worker) change; psWrites are the tables this service's own code
// (outside lift/) changes.
func checkOwners(rows []ownerRow, tables, worker, psWrites map[string]bool) []string {
	var bad []string
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.table] {
			bad = append(bad, r.table+" is listed twice")
		}
		seen[r.table] = true
		if !tables[r.table] {
			bad = append(bad, r.table+" is not a table of the schema")
		}
		if !labels[r.label] {
			bad = append(bad, r.table+": label "+r.label+" is neither an owner nor archive")
		}
		if strings.TrimSpace(r.today) == "" || strings.TrimSpace(r.createdIn) == "" {
			bad = append(bad, r.table+": who writes it today, or where it is created, is missing")
		}
		if worker[r.table] && r.label != "outcome-worker" {
			bad = append(bad, r.table+" is written by the outcome worker's lifted writers but labelled "+r.label)
		}
		want := "no"
		if psWrites[r.table] {
			want = "yes"
		}
		if r.psWrites != want {
			bad = append(bad, r.table+": proofs_service_code_writes is "+r.psWrites+", the code says "+want)
		}
		if r.label == "proofs-service" && !psWrites[r.table] && r.table != "certen_schema_history" {
			bad = append(bad, r.table+" is owned by proofs-service, whose code never writes it")
		}
	}
	for t := range tables {
		if !seen[t] {
			bad = append(bad, t+" has neither an owner nor an archive label")
		}
	}
	sort.Strings(bad)
	return bad
}

// serviceWrites scans this repository's own Go code outside lift/ (tests excluded) for the schema tables it changes.
func serviceWrites(t *testing.T, tables map[string]bool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	scanned := 0
	for _, dir := range []string{"../pkg", "../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			scanned++
			for _, table := range strings.Fields(tablesWritten(t, tables, filepath.ToSlash(p), b)) {
				out[table] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 50 {
		t.Fatalf("only %d Go files of the service were scanned", scanned)
	}
	return out
}

func TestEveryTableHasAnOwnerOrAnArchiveLabel(t *testing.T) {
	tables := schemaTables(t)
	tables["certen_schema_history"] = true // made by the runner, not by a migration file
	worker := map[string]bool{}
	for _, w := range writes {
		for _, table := range strings.Fields(w) {
			worker[table] = true
		}
	}
	b, err := os.ReadFile(ownersFile)
	if err != nil {
		t.Fatal(err)
	}
	rows, bad := parseOwners(string(b))
	bad = append(bad, checkOwners(rows, tables, worker, serviceWrites(t, tables))...)
	for _, x := range bad {
		t.Error(x)
	}
	if len(tables) < 50 || len(rows) != len(tables) {
		t.Fatalf("%d tables, %d rows", len(tables), len(rows))
	}
	var history string
	for _, r := range rows {
		if r.table == "certen_schema_history" {
			history = r.label
		}
	}
	if history != "proofs-service" {
		t.Errorf("certen_schema_history is labelled %q: the schema's history belongs to its owner, proofs-service", history)
	}
}

func TestOwnersCheckReportsEachFault(t *testing.T) {
	tables := map[string]bool{"a": true, "b": true, "c": true}
	worker := map[string]bool{"b": true}
	ps := map[string]bool{"a": true}
	fresh := func() []ownerRow {
		return []ownerRow{
			{"a", "00000", "proofs-service", "proofs-service", "yes", ""},
			{"b", "00001", "outcome-worker", "validators", "no", ""},
			{"c", "00002", "archive", "validators", "no", ""},
		}
	}
	if bad := checkOwners(fresh(), tables, worker, ps); len(bad) != 0 {
		t.Fatalf("a true table was reported: %v", bad)
	}
	for name, tc := range map[string]struct {
		change func([]ownerRow) []ownerRow
		want   string
	}{
		"a table with no row":                 {func(r []ownerRow) []ownerRow { return r[:2] }, "c has neither"},
		"a row for no table":                  {func(r []ownerRow) []ownerRow { return append(r, ownerRow{"z", "1", "archive", "x", "no", ""}) }, "z is not a table"},
		"an unknown label":                    {func(r []ownerRow) []ownerRow { r[2].label = "validators"; return r }, "neither an owner nor archive"},
		"a worker table archived":             {func(r []ownerRow) []ownerRow { r[1].label = "archive"; return r }, "lifted writers"},
		"a service write hidden":              {func(r []ownerRow) []ownerRow { r[0].psWrites = "no"; return r }, "the code says yes"},
		"an owner whose code never writes it": {func(r []ownerRow) []ownerRow { r[2].label = "proofs-service"; return r }, "never writes it"},
		"a table listed twice":                {func(r []ownerRow) []ownerRow { return append(r, r[0]) }, "listed twice"},
	} {
		if bad := strings.Join(checkOwners(tc.change(fresh()), tables, worker, ps), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: want %q, got %q", name, tc.want, bad)
		}
	}
}
