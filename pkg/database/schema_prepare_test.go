package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// ownDatabases are the packages whose statements run against a database of their own, not the shared certen_proofs:
// each is prepared against a throwaway database built from that package's schema (TestRepositorySQLPreparesAgainstSharedSchema).
var ownDatabases = map[string]string{
	"pkg/outcome/store/":     store.Schema,    // the outcome worker's database (OUTCOME_DATABASE_URL), C07 DESIGN 3.0
	"pkg/outcome/lifecycle/": store.Schema,    // reads the outcome worker's database (C07 WP8)
	"pkg/identity/":          identity.Schema, // the proof service's own tables of proven identities (C10)
}

// openCondition is a statement fragment that ends where a run-time condition is appended.
var openCondition = regexp.MustCompile(`(?i)\b(WHERE|AND|OR)\s*$`)

// ownDatabase creates a throwaway database next to CERTEN_TEST_DB, applies schemaSQL and drops it at the end.
func ownDatabase(t *testing.T, schemaSQL string) *sql.DB {
	t.Helper()
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := "prep_own_" + hex.EncodeToString(b)
	if _, err := testDB.Exec("CREATE DATABASE " + pq.QuoteIdentifier(name)); err != nil {
		t.Fatalf("a throwaway database for a package's own schema: %v", err)
	}
	t.Cleanup(func() { _, _ = testDB.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(name) + " WITH (FORCE)") })
	u, err := url.Parse(os.Getenv("CERTEN_TEST_DB"))
	if err != nil {
		t.Fatal("CERTEN_TEST_DB is not a URL")
	}
	u.Path = "/" + name
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(schemaSQL); err != nil {
		t.Fatalf("applying the package's schema: %v", err)
	}
	return db
}

// TestRepositorySQLPreparesAgainstSharedSchema is the schema/code compatibility gate. Every complete SQL
// literal in the service's non-test code is prepared against the shared schema (see TestMain), so a table
// or column the shared schema lacks fails here rather than on a production request path.
func TestRepositorySQLPreparesAgainstSharedSchema(t *testing.T) {
	if testDB == nil {
		t.Skip("Test database not configured")
	}
	ctx := context.Background()
	statements, err := serviceSQLStatements(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) == 0 {
		t.Fatal("no SQL statements discovered")
	}
	t.Logf("preparing %d distinct statements", len(statements))
	targets := map[string]*sql.DB{}
	counts := map[string]int{} // statements prepared without error, per database, and completed fragments
	fragments := 0
	for _, statement := range statements {
		if openCondition.MatchString(statement.SQL) {
			fragments++
		}
	}
	for _, statement := range statements {
		target, where := testDB, "certen_proofs"
		for prefix, schemaSQL := range ownDatabases {
			if strings.HasPrefix(statement.Source, prefix) {
				if targets[prefix] == nil {
					targets[prefix] = ownDatabase(t, schemaSQL)
				}
				target, where = targets[prefix], prefix
			}
		}
		text := statement.SQL
		fragment := openCondition.MatchString(text)
		if fragment {
			// A fragment whose condition is concatenated at run time ("... WHERE " + where): its tables and columns are
			// still checked, with the condition held open by TRUE.
			text += " TRUE"
		}
		prepared, err := target.PrepareContext(ctx, text)
		if err != nil {
			t.Errorf("prepare %s (against %s): %v", statement.Source, where, err)
			continue
		}
		prepared.Close()
		counts[where]++
		if fragment {
			counts["fragments completed with TRUE"]++
		}
	}
	t.Logf("prepared per database: %v", counts)
	// Every statement was prepared somewhere, every open fragment among them, and each package with its own database
	// had every statement of its own (scanned on its own, not a fixed number) prepared against that database.
	total := 0
	for k, n := range counts {
		if k != "fragments completed with TRUE" {
			total += n
		}
	}
	if total != len(statements) {
		t.Errorf("%d of %d statements were prepared", total, len(statements))
	}
	// The outcome store's reads are whole statements since T-36, so there may be no open fragment; the rule must still know one.
	if !openCondition.MatchString("SELECT id FROM kernel_status_pushes p WHERE ") || counts["fragments completed with TRUE"] != fragments {
		t.Errorf("%d open fragments found, %d prepared", fragments, counts["fragments completed with TRUE"])
	}
	for prefix := range ownDatabases {
		own, err := serviceSQLStatements(filepath.Join("..", "..", filepath.FromSlash(prefix)))
		if err != nil {
			t.Fatal(err)
		}
		if len(own) == 0 || counts[prefix] != len(own) {
			t.Errorf("%s has %d statements of its own; %d were prepared against its database", prefix, len(own), counts[prefix])
		}
	}
}

type serviceSQL struct {
	Source string
	SQL    string
}

// serviceSQLStatements collects every complete SQL statement in the service's non-test Go files: a string
// literal, or a concatenation of string literals and package-level string constants (a shared column
// list) folded into the text the database receives. A concatenation with a runtime operand cannot be
// folded; its literal fragments are still checked on their own.
func serviceSQLStatements(root string) ([]serviceSQL, error) {
	seen := make(map[string]serviceSQL)
	fileSet := token.NewFileSet()
	packages := map[string][]*ast.File{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path == root {
				return nil
			}
			// A nested go.mod is another module (CI checks certen-validator out inside this workspace).
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "web" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fileSet, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], file)
		return nil
	})
	if err != nil {
		return nil, err
	}
	record := func(value string, pos token.Pos) {
		if _, exists := seen[value]; exists {
			return
		}
		position := fileSet.Position(pos)
		source, _ := filepath.Rel(root, position.Filename)
		seen[value] = serviceSQL{Source: fmt.Sprintf("%s:%d", filepath.ToSlash(source), position.Line), SQL: value}
	}
	for _, files := range packages {
		constants := stringConstants(files)
		for _, file := range files {
			ast.Inspect(file, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.BinaryExpr:
					if n.Op != token.ADD {
						return true
					}
					folded, ok := foldString(n, constants)
					if !ok {
						return true
					}
					if looksLikeSQL(folded) {
						record(folded, n.Pos())
					}
					return false
				case *ast.BasicLit:
					if n.Kind != token.STRING {
						return true
					}
					if value, err := strconv.Unquote(n.Value); err == nil && looksLikeSQL(value) {
						record(value, n.Pos())
					}
				}
				return true
			})
		}
	}
	result := make([]serviceSQL, 0, len(seen))
	for _, statement := range seen {
		result = append(result, statement)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Source < result[j].Source })
	return result, nil
}

// stringConstants returns the package-level string constants of one package, folding constants defined
// in terms of other constants.
func stringConstants(files []*ast.File) map[string]string {
	pending := map[string]ast.Expr{}
	for _, file := range files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for i, name := range value.Names {
					if i < len(value.Values) {
						pending[name.Name] = value.Values[i]
					}
				}
			}
		}
	}
	constants := map[string]string{}
	for progress := true; progress; {
		progress = false
		for name, expr := range pending {
			if folded, ok := foldString(expr, constants); ok {
				constants[name] = folded
				delete(pending, name)
				progress = true
			}
		}
	}
	return constants
}

// foldString evaluates a concatenation of string literals and known string constants.
func foldString(expr ast.Expr, constants map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(e.Value)
		return value, err == nil
	case *ast.Ident:
		value, ok := constants[e.Name]
		return value, ok
	case *ast.ParenExpr:
		return foldString(e.X, constants)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := foldString(e.X, constants)
		if !ok {
			return "", false
		}
		right, ok := foldString(e.Y, constants)
		return left + right, ok
	}
	return "", false
}

// looksLikeSQL accepts complete statements only. A literal containing a format verb is a template whose
// final text exists only at run time, so it cannot be prepared in isolation.
func looksLikeSQL(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "%") {
		return false
	}
	// The keyword may be followed by any whitespace: a statement written "SELECT" then a newline was skipped.
	words := strings.Fields(value)
	if len(words) < 2 {
		return false
	}
	switch words[0] {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "WITH":
		return true
	}
	return false
}
