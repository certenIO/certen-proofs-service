package lift_test

import (
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/liftcheck"
)

// The shared schema catalog of certen_proofs is owned by this repository (VR C14 WP3): its files are no longer copies of
// the validator's. They keep their bytes and their origin, and the validator's db/migrations is checked against them.
func TestTheSchemaCatalogIsOwnedHere(t *testing.T) {
	files, rows := load(t)
	n := 0
	for _, r := range rows {
		if !liftcheck.OwnedPath(r.Path) {
			if r.Kind == liftcheck.Owned {
				t.Errorf("%s is marked owned but is not part of the schema catalog", r.Path)
			}
			continue
		}
		n++
		if r.Kind != liftcheck.Owned {
			t.Errorf("%s is a schema catalog file of kind %q, want %q", r.Path, r.Kind, liftcheck.Owned)
		}
	}
	catalog := 0
	for p := range files {
		if liftcheck.OwnedPath(p) {
			catalog++
		}
	}
	if catalog < 38 || n != catalog {
		t.Fatalf("%d catalog files, %d owned rows: want one row for each of at least 38 (00000-00034 and three fingerprints)", catalog, n)
	}
}

// C14-A4, the provenance half: a migration that begins here needs no validator file, commit or checkout.
func TestANewMigrationNeedsNoValidator(t *testing.T) {
	files, rows := load(t)
	probe := []byte("-- C14-A4 probe: a migration that exists only in the owner's catalog.\nCREATE TABLE c14_a4_probe (id bigint PRIMARY KEY);\n")
	const p = "db/migrations/00099_c14_a4_probe.sql"
	files[p] = probe
	rows = append(rows, liftcheck.Row{Path: p, Kind: liftcheck.Owned, SHA256: liftcheck.Sum(probe)})
	for _, b := range checkProvenance(files, rows) {
		t.Error(b)
	}
}

// Each way an owned file can be mishandled is reported.
func TestOwnedRowsReportEachDrift(t *testing.T) {
	sql := []byte("CREATE TABLE t (x int);\n")
	src := []byte("package p\n")
	c := strings.Repeat("a", 40)
	fresh := func() (map[string][]byte, []liftcheck.Row) {
		return map[string][]byte{"db/migrations/00001_t.sql": sql, "db/migrations/00002_u.sql": sql, "pkg/p/a.go": src}, []liftcheck.Row{
			{Path: "db/migrations/00001_t.sql", Kind: liftcheck.Owned, Repo: "iv", Source: "db/migrations/00001_t.sql", Commit: c, SourceSHA256: liftcheck.Sum(sql), SHA256: liftcheck.Sum(sql)},
			{Path: "db/migrations/00002_u.sql", Kind: liftcheck.Owned, SHA256: liftcheck.Sum(sql)},
			{Path: "pkg/p/a.go", Kind: liftcheck.Copy, Repo: "iv", Source: "pkg/p/a.go", Commit: c, SourceSHA256: liftcheck.Sum(src), SHA256: liftcheck.Sum(src)},
		}
	}
	if bad := checkProvenance(fresh()); len(bad) != 0 {
		t.Fatalf("a true owned catalog was reported: %v", bad)
	}
	for name, tc := range map[string]struct {
		change func(f map[string][]byte, r []liftcheck.Row)
		want   string
	}{
		"an edited owned migration": {func(f map[string][]byte, r []liftcheck.Row) {
			f["db/migrations/00001_t.sql"] = []byte("DROP TABLE t;\n")
		}, "not the listed ones"},
		"a new migration with no row": {func(f map[string][]byte, r []liftcheck.Row) { f["db/migrations/00003_v.sql"] = sql }, "00003_v.sql has no provenance"},
		"a catalog file lifted again": {func(f map[string][]byte, r []liftcheck.Row) { r[0].Kind = liftcheck.Copy }, "is owned here"},
		"owned code":                  {func(f map[string][]byte, r []liftcheck.Row) { r[2].Kind = liftcheck.Owned }, "only the schema catalog is owned"},
		"half an origin":              {func(f map[string][]byte, r []liftcheck.Row) { r[1].Repo = "iv" }, "origin"},
		"an origin with a bad commit": {func(f map[string][]byte, r []liftcheck.Row) { r[0].Commit = "main" }, "origin"},
	} {
		f, r := fresh()
		tc.change(f, r)
		if bad := strings.Join(checkProvenance(f, r), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: want %q, got %q", name, tc.want, bad)
		}
	}
}

func TestOwnedPathIsTheCatalogOnly(t *testing.T) {
	for p, want := range map[string]bool{
		"db/migrations/00000_baseline.sql": true,
		"db/schema.fingerprint":            true,
		"db/schema.pg16.fingerprint":       true,
		"db/schema.pg17.fingerprint":       false,
		"db/baseline.fingerprint":          true,
		"db/runner.go":                     false,
		"db/migration_00033_test.go":       false,
		"db/migrations/README.md":          false,
		"db/migrations/sub/00001_x.sql":    false,
		"pkg/database/x.sql":               false,
	} {
		if got := liftcheck.OwnedPath(p); got != want {
			t.Errorf("OwnedPath(%q) = %v, want %v", p, got, want)
		}
	}
}
