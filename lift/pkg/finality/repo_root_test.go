package finality

import (
	"os"
	"path/filepath"
	"testing"
)

// repoRoot is the directory the lifted tests know as the repository root: the lift tree, two levels up. This file is not
// lifted; the source's own repoRoot looks for a go.mod there, and this repository's is one level higher.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "PROVENANCE.tsv")); err != nil {
		t.Fatalf("the lift tree is not two levels above the package: %v", err)
	}
	return root
}
