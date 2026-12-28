package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/liftcheck"
)

// A new lift keeps the owned schema catalog as it stands and adds nothing of the source's catalog.
func TestALiftCarriesTheOwnedCatalogOver(t *testing.T) {
	c := strings.Repeat("a", 40)
	s := strings.Repeat("b", 64)
	current := liftcheck.Format([]liftcheck.Row{
		{Path: "db/migrations/00000_a.sql", Kind: liftcheck.Owned, Repo: "iv", Source: "db/migrations/00000_a.sql", Commit: c, SourceSHA256: s, SHA256: s},
		{Path: "db/migrations/00099_new.sql", Kind: liftcheck.Owned, SHA256: s},
		{Path: "pkg/finality/basefinal/live.go", Kind: liftcheck.Different, Repo: "iv", Source: "pkg/finality/basefinal/live.go", Commit: c, SourceSHA256: s, SHA256: s},
		{Path: "pkg/old/x.go", Kind: liftcheck.Copy, Repo: "iv", Source: "pkg/old/x.go", Commit: c, SourceSHA256: s, SHA256: s},
	})
	lifted := []liftcheck.Row{{Path: "pkg/new/y.go", Kind: liftcheck.Copy, Repo: "iv", Source: "pkg/new/y.go", Commit: c, SourceSHA256: s, SHA256: s}}
	got, err := withOwned(lifted, current)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range got {
		paths = append(paths, r.Path+"="+r.Kind)
	}
	want := "db/migrations/00000_a.sql=owned db/migrations/00099_new.sql=owned pkg/finality/basefinal/live.go=changed pkg/new/y.go=copy"
	if strings.Join(paths, " ") != want {
		t.Fatalf("got %v, want %s", paths, want)
	}
}

// A lift over a validator tree that holds the catalog takes the runner code and leaves every catalog file alone.
func TestALiftDoesNotCopyTheValidatorCatalog(t *testing.T) {
	src := t.TempDir()
	for p, b := range map[string]string{
		"db/runner.go":                           "package schema\n",
		"db/schema.fingerprint":                  strings.Repeat("a", 64) + "\n",
		"db/baseline.fingerprint":                strings.Repeat("b", 64) + "\n",
		"db/migrations/00000_baseline.sql":       "CREATE TABLE a (x int);\n",
		"db/migrations/00035_from_validator.sql": "CREATE TABLE b (x int);\n",
		"pkg/finality/basefinal/live.go":         "package basefinal\n", // changed here
		"pkg/finality/basefinal/other.go":        "package basefinal\n",
	} {
		full := filepath.Join(src, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	err := walkDirs(map[string]string{"iv": src}, []item{{"iv", "db"}, {"iv", "pkg/finality/basefinal"}}, func(repo, p string) error {
		got = append(got, repo+":"+p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "iv:db/runner.go iv:pkg/finality/basefinal/other.go" {
		t.Fatalf("a lift took %v, want only iv:db/runner.go and the file that was not changed here", got)
	}
}

// The row of a file that was changed here is made by no lift, so a lift checks that it names the true source.
func TestTheSourceOfAChangedFile(t *testing.T) {
	src := t.TempDir()
	const p = "pkg/finality/basefinal/live.go"
	if err := os.MkdirAll(filepath.Join(src, "pkg/finality/basefinal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, p), []byte("package basefinal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	good := liftcheck.Row{Path: p, Kind: liftcheck.Different, Repo: "iv", Source: p, Commit: commits["iv"], SourceSHA256: liftcheck.Sum([]byte("package basefinal\n")), SHA256: strings.Repeat("a", 64)}
	for name, x := range map[string]struct {
		change func(*liftcheck.Row)
		ok     bool
	}{
		"as it is":       {func(*liftcheck.Row) {}, true},
		"another hash":   {func(r *liftcheck.Row) { r.SourceSHA256 = strings.Repeat("b", 64) }, false},
		"another commit": {func(r *liftcheck.Row) { r.Commit = strings.Repeat("c", 40) }, false},
		"another path":   {func(r *liftcheck.Row) { r.Source = "pkg/other.go" }, false},
	} {
		r := good
		x.change(&r)
		if err := changedFrom(map[string]string{"iv": src}, liftcheck.Format([]liftcheck.Row{r})); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
