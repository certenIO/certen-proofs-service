package database

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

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
	own := map[string][]serviceSQL{}
	for _, statement := range statements {
		if prefix := ownSchemaOf(statement.Source); prefix != "" {
			own[prefix] = append(own[prefix], statement)
			continue
		}
		prepared, err := testDB.PrepareContext(ctx, statement.SQL)
		if err != nil {
			t.Errorf("prepare %s: %v", statement.Source, err)
			continue
		}
		prepared.Close()
	}
	for prefix := range ownSchemas {
		if len(own[prefix]) == 0 {
			t.Errorf("no statement of %s was collected: its own-schema check would pass without checking anything", prefix)
			continue
		}
		prepareAgainstOwnSchema(t, ctx, prefix, own[prefix])
	}
}

// ownSchemas: packages whose SQL runs against a database of their own, not the shared schema, with the file that
// makes it. Their statements are prepared against that schema instead (T-36): every statement is still checked,
// against the tables it really meets. The outcome worker's store is in its own database (C07 DESIGN 3.0).
var ownSchemas = map[string]string{
	"pkg/outcome/store/": "pkg/outcome/store/schema.sql",
	"pkg/identity/": "pkg/identity/schema.sql", // the proof service's own tables of proven identities (C10)
	"pkg/outcome/lifecycle/": "pkg/outcome/store/schema.sql", // reads the outcome worker's database (C07 WP8)
}

func ownSchemaOf(source string) string {
	for prefix := range ownSchemas {
		if strings.HasPrefix(source, prefix) {
			return prefix
		}
	}
	return ""
}

// prepareAgainstOwnSchema applies the package's schema file in a throwaway namespace inside one transaction, prepares
// each statement there and rolls everything back, so the shared test database is left as it was.
func prepareAgainstOwnSchema(t *testing.T, ctx context.Context, prefix string, list []serviceSQL) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(ownSchemas[prefix])))
	if err != nil {
		t.Fatalf("read the schema of %s: %v", prefix, err)
	}
	var body []string
	for _, line := range strings.Split(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == "BEGIN;" || trimmed == "COMMIT;" {
			continue // the file is its own transaction; here it runs inside ours
		}
		body = append(body, line)
	}
	tx, err := testDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "CREATE SCHEMA t36_own; SET LOCAL search_path = t36_own, pg_catalog"); err != nil {
		t.Fatal(err)
	}
	// Only the throwaway namespace may resolve a table name: a shared table of the same name must not satisfy a statement.
	var schemas string
	if err := tx.QueryRowContext(ctx, "SELECT array_to_string(current_schemas(false), ',')").Scan(&schemas); err != nil {
		t.Fatal(err)
	}
	if schemas != "t36_own,pg_catalog" {
		t.Fatalf("own-schema search path is %q, want only t36_own and pg_catalog", schemas)
	}
	if _, err := tx.ExecContext(ctx, strings.Join(body, "\n")); err != nil {
		t.Fatalf("apply %s: %v", ownSchemas[prefix], err)
	}
	for _, statement := range list {
		// One savepoint each, so a statement that fails does not abort the transaction for the rest.
		if _, err := tx.ExecContext(ctx, "SAVEPOINT t36_each"); err != nil {
			t.Fatal(err)
		}
		prepared, err := tx.PrepareContext(ctx, statement.SQL)
		if err != nil {
			t.Errorf("prepare %s against %s: %v", statement.Source, ownSchemas[prefix], err)
			if _, err := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT t36_each"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		prepared.Close()
	}
	t.Logf("prepared %d statements of %s against %s", len(list), prefix, ownSchemas[prefix])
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
