package lift_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// writes is every table each lifted writer changes. The worker's database role is granted these tables and no other, so a
// writer that reaches one more table must be seen here first.
var writes = map[string]string{
	"pkg/database/contract_identity.go":           "proof_contract_identity proof_identity_capture",
	"pkg/database/evidence_repair.go":             "evidence_corrections",
	"pkg/database/finality_addenda.go":            "proof_finality_addenda",
	"pkg/database/finality_capture.go":            "proof_finality_capture",
	"pkg/database/finality_status.go":             "proof_finality_status",
	"pkg/database/intent_member_outcomes.go":      "intent_lifecycle intent_member_outcomes",
	"pkg/database/member_write_backs.go":          "member_write_backs",
	"pkg/database/proof_v2_shadow.go":             "proof_v2_portable proof_v2_shadow proof_v2_spine proof_v2_spine_json",
	"pkg/database/repository_intent_lifecycle.go": "intent_lifecycle",
	"pkg/kernel/outcome/repository.go":            "intent_lifecycle kernel_intent_candidates kernel_intent_legs kernel_leg_attempts",
}

var (
	write  = regexp.MustCompile(`(?i)\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?|ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+TABLE|MERGE\s+INTO)\s+(?:ONLY\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	create = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	upsert = regexp.MustCompile(`(?i)\bDO\s+UPDATE\s+SET\b|\bFOR\s+(?:NO\s+KEY\s+)?UPDATE(?:\s+(?:OF\s+\w+|SKIP|NOWAIT))*`)
)

// schemaTables are the tables of the schema stream.
func schemaTables(t *testing.T) map[string]bool {
	t.Helper()
	names, err := filepath.Glob("db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]bool{}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range create.FindAllStringSubmatch(string(b), -1) {
			tables[strings.ToLower(m[1])] = true
		}
	}
	for _, w := range writes {
		for _, table := range strings.Fields(w) {
			if !tables[table] {
				t.Fatalf("table %s is not in the schema stream (%d tables read)", table, len(tables))
			}
		}
	}
	return tables
}

// tablesWritten are the schema's tables the string literals of a Go file change. An error text such as "update intent" names
// no table.
func tablesWritten(t *testing.T, tables map[string]bool, name string, src any) string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range write.FindAllStringSubmatch(upsert.ReplaceAllString(s, ""), -1) {
			if table := strings.ToLower(m[1]); tables[table] {
				seen[table] = true
			}
		}
		return true
	})
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestEachWriterWritesOnlyItsOwnTables(t *testing.T) {
	tables := schemaTables(t)
	for _, dir := range []string{"pkg/database", "pkg/kernel/outcome"} {
		names, err := filepath.Glob(dir + "/*.go")
		if err != nil || len(names) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, n := range names {
			if strings.HasSuffix(n, "_test.go") {
				continue
			}
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			n = filepath.ToSlash(n)
			if got := tablesWritten(t, tables, n, b); got != writes[n] {
				t.Errorf("%s writes %q, want %q", n, got, writes[n])
			}
		}
	}
	const planted = "package p\nconst q = `INSERT INTO proof_requests (x) VALUES (1) ON CONFLICT (x) DO UPDATE SET x = 2`\nconst r = \"SELECT 1 FROM member_write_backs FOR UPDATE SKIP LOCKED\"\nconst s = `WITH d AS (DELETE FROM public.intent_lifecycle) SELECT 1`\n"
	if got := tablesWritten(t, tables, "planted.go", planted); got != "intent_lifecycle proof_requests" {
		t.Errorf("the scan of a planted writer gives %q, want intent_lifecycle proof_requests", got)
	}
}
