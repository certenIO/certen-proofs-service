package main

import (
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	schema "github.com/certen/proofs-service/lift/db"
)

// This repository owns the schema, and there is no second copy that anything here reads (T-283): the validators, which held one, are switched off since 2026-12-26.

// The binary holds the files of the catalog, each of them, byte for byte and in their order.
func TestTheBinaryHoldsTheWholeCatalog(t *testing.T) {
	names, err := filepath.Glob("../../lift/db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	embedded, err := schema.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 || len(embedded) != len(names) {
		t.Fatalf("the binary embeds %d migrations, the directory holds %d", len(embedded), len(names))
	}
	for i, m := range embedded {
		b, err := os.ReadFile(names[i])
		if err != nil {
			t.Fatal(err)
		}
		if m.Name != filepath.Base(names[i]) || m.SHA256 != sha256.Sum256(b) {
			t.Errorf("embedded %s differs from the file %s", m.Name, names[i])
		}
	}
}

// theOldCopy are the ways in which a file can lead to the validators' copy of the catalog: its path, the variable that named a checkout of it, the folder of the copies that were taken from it, and
// a workflow that checks that repository out.
var theOldCopy = regexp.MustCompile(`CERTEN_VALIDATOR_DIR|(certen-|independant[-_])validator['"]?[/\\ ,]+['"]?db[/\\]|testdata[/\\", ]+validator\b|repository:\s*['"]?certenIO/certen-validator`)

// pinsJob may check the validators' repository out: it compares the finality pins there with the published ones, and reads nothing of the schema.
const pinsJob = ".github/workflows/lifted-scripts.yml"

// readersOfTheOldCopy gives each line below root that leads to the validators' copy.
func readersOfTheOldCopy(t *testing.T, root string) (files int, found []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || rel == "pkg/database/testdata/validator" {
				if n == "validator" {
					found = append(found, rel+": a copy of the validators' migrations")
				}
				return filepath.SkipDir
			}
			return nil
		}
		// this file has the words in it, and lift/PROVENANCE.tsv says where each lifted file came from
		if rel == "cmd/schemamigrate/owner_test.go" || rel == "lift/PROVENANCE.tsv" {
			return nil
		}
		switch filepath.Ext(rel) {
		case ".go", ".yml", ".yaml", ".sh", ".mjs", ".js", ".ts", ".py", ".md", "":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		for i, line := range strings.Split(string(b), "\n") {
			if theOldCopy.MatchString(line) && !(rel == pinsJob && strings.Contains(line, "repository:") && strings.Contains(line, "path: validator")) {
				found = append(found, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, found
}

func TestNobodyReadsTheValidatorsCopyOfTheCatalog(t *testing.T) {
	files, found := readersOfTheOldCopy(t, "../..")
	for _, f := range found {
		t.Error(f)
	}
	if files < 500 {
		t.Fatalf("only %d files read", files)
	}
}

func TestAReaderOfTheOldCopyIsSeen(t *testing.T) {
	for name, c := range map[string]struct {
		file, text string
		seen       bool
	}{
		"a checkout in a workflow":    {".github/workflows/x.yml", "        with:\n          repository: certenIO/certen-validator\n", true},
		"the variable":                {"cmd/x/x_test.go", `os.Getenv("CERTEN_VALIDATOR_DIR")`, true},
		"the path":                    {"x.sh", "cmp a certen-validator/db/migrations/00027.sql", true},
		"the path in parts":           {"x.go", `filepath.Join("..", "testdata", "validator", name)`, true},
		"the schema in the pins' job": {pinsJob, "cat certen-validator/db/migrations/00027.sql", true},
		"a second checkout there":     {pinsJob, "        with: { repository: certenIO/certen-validator, path: other }", true},
		"the pins' own checkout":      {pinsJob, "        with: { repository: certenIO/certen-validator, ref: main, path: validator }", false},
		"the catalog of this one":     {"x.go", `os.ReadFile("../../lift/db/migrations/00027.sql")`, false},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, filepath.FromSlash(c.file))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, found := readersOfTheOldCopy(t, dir); (len(found) > 0) != c.seen {
			t.Errorf("%s: %v", name, found)
		}
	}
}
