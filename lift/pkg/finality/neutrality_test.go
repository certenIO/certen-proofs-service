// Made by tools/lift from pkg/finality/neutrality_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package finality

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A SQL statement that writes: the literal starts with the verb (comments and error texts never do).
var sqlWrite = regexp.MustCompile(`(?is)^\s*(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+(?:ONLY\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)

// The addendum repository writes one table, the new one. Every other table it touches it only reads.
func TestAddendumRepositoryWritesOnlyItsOwnTable(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, "pkg", "database", "finality_addenda.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	writes := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil {
				if m := sqlWrite.FindStringSubmatch(v); m != nil {
					writes[strings.ToLower(m[1])] = true
				}
			}
		}
		return true
	})
	for w := range writes {
		if w != "proof_finality_addenda" {
			t.Errorf("pkg/database/finality_addenda.go writes %q: the finality repository may write only proof_finality_addenda", w)
		}
	}
	if !writes["proof_finality_addenda"] {
		t.Fatal("the repository's INSERT into proof_finality_addenda was not found: the scan is not seeing the SQL")
	}

	mig, err := os.ReadFile(filepath.Join(root, "db", "migrations", "00027_proof_finality_addenda.sql"))
	if err != nil {
		t.Fatal(err)
	}
	ddl := regexp.MustCompile(`(?i)\b(CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX\s+\S+\s+ON|CREATE\s+TRIGGER\s+\S+[\s\S]*?\bON)\s+(?:ONLY\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	seen := 0
	for _, m := range ddl.FindAllStringSubmatch(string(mig), -1) {
		seen++
		if !strings.EqualFold(m[2], "proof_finality_addenda") {
			t.Errorf("migration 00027 changes %q: it may create and guard only proof_finality_addenda", m[2])
		}
	}
	if seen < 3 {
		t.Fatalf("only %d DDL statements recognised in migration 00027: the scan is not seeing the SQL", seen)
	}
}
