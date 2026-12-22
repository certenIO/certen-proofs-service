package main

import (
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
	want := "db/migrations/00000_a.sql=owned db/migrations/00099_new.sql=owned pkg/new/y.go=copy"
	if strings.Join(paths, " ") != want {
		t.Fatalf("got %v, want %s", paths, want)
	}
}
