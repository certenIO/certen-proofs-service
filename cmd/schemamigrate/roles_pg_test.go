package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/lib/pq"

	schema "github.com/certen/proofs-service/lift/db"
)

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func superServer(t *testing.T) string {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("CERTEN_TEST_DB"))
	if base == "" {
		t.Fatal("CERTEN_TEST_DB is required: this test runs against PostgreSQL as a superuser (a skipped gate is not a green gate)")
	}
	return base
}

func dsnAs(t *testing.T, base, db, user, pass string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + db
	if user != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u.String()
}

func openDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	return db
}

// rolesWorld is a database migrated by the superuser, as the live one was, then given the two roles.
type rolesWorld struct {
	super, migrator, runtime *sql.DB
	roles                    Roles
}

func newRolesWorld(t *testing.T) rolesWorld {
	t.Helper()
	ctx := context.Background()
	base := superServer(t)
	admin := openDB(t, base)
	name := "roles_" + randomHex(5)
	if _, err := admin.Exec("CREATE DATABASE " + pq.QuoteIdentifier(name)); err != nil {
		t.Fatal(err)
	}
	roles := Roles{Migrator: "mig_" + randomHex(4), Runtime: "rt_" + randomHex(4)}
	mp, rp := randomHex(16), randomHex(16)
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(name) + " WITH (FORCE)")
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Migrator))
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Runtime))
	})
	super := openDB(t, dsnAs(t, base, name, "", ""))
	if err := (schema.Runner{DB: super}).Up(ctx, "validator-1"); err != nil {
		t.Fatalf("the superuser's schema: %v", err)
	}
	if err := SetupRoles(ctx, super, roles, mp, rp); err != nil {
		t.Fatalf("SetupRoles: %v", err)
	}
	if err := SetupRoles(ctx, super, roles, mp, rp); err != nil {
		t.Fatalf("SetupRoles a second time: %v", err)
	}
	return rolesWorld{super: super, migrator: openDB(t, dsnAs(t, base, name, roles.Migrator, mp)),
		runtime: openDB(t, dsnAs(t, base, name, roles.Runtime, rp)), roles: roles}
}

func pqCode(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

// The migrator owns the schema and can change it; the runtime role is refused every change by name (SQLSTATE 42501,
// insufficient_privilege) and keeps its rows, also on a table the migrator adds later.
func TestTheRuntimeRoleCannotChangeTheSchemaAndTheMigratorCan(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	var foreign int
	if err := w.super.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S') AND pg_get_userbyid(c.relowner) <> $1`, w.roles.Migrator).Scan(&foreign); err != nil {
		t.Fatal(err)
	}
	if foreign != 0 {
		t.Errorf("%d relations of public are not owned by the migrator", foreign)
	}
	if u, err := CheckMigrator(ctx, w.migrator, w.roles.Runtime); err != nil || u != w.roles.Migrator {
		t.Fatalf("the migrator was refused: %q %v", u, err)
	}
	if err := (schema.Runner{DB: w.migrator}).Up(ctx, "proofs-service"); err != nil {
		t.Fatalf("the migrator's Up: %v", err)
	}
	for _, q := range []string{
		"ALTER TABLE proof_requests ADD COLUMN c14_probe int",
		"ALTER TABLE proof_requests DROP COLUMN c14_probe",
		"CREATE TABLE c14_new (id bigserial PRIMARY KEY, note text)",
	} {
		if _, err := w.migrator.Exec(q); err != nil {
			t.Fatalf("migrator: %s: %v", q, err)
		}
	}
	if _, err := w.runtime.Exec("INSERT INTO c14_new (note) VALUES ('rows of a later table')"); err != nil {
		t.Errorf("runtime cannot write a table the migrator made later (default privileges): %v", err)
	}
	if _, err := CheckMigrator(ctx, w.runtime, w.roles.Runtime); !errors.Is(err, ErrNotMigrator) || !strings.Contains(err.Error(), w.roles.Runtime) {
		t.Errorf("the runtime login was not refused by name: %v", err)
	}
	// Any other login that does not own the schema is refused as well, runtime role or not.
	if _, err := CheckMigrator(ctx, w.runtime, ""); !errors.Is(err, ErrNotMigrator) || !strings.Contains(err.Error(), "does not own the schema") {
		t.Errorf("a login that does not own the schema was not refused: %v", err)
	}
	ddl := []string{
		"CREATE TABLE c14_rt (x int)",
		"ALTER TABLE proof_requests ADD COLUMN c14_rt int",
		"ALTER TABLE certen_schema_history ADD COLUMN c14_rt int",
		"DROP TABLE proof_requests",
		"DROP VIEW v_attestation_stats",
		"CREATE INDEX c14_rt_idx ON proof_requests (created_at)",
		"TRUNCATE proof_requests",
		"ALTER TABLE proof_requests OWNER TO CURRENT_USER",
		"CREATE FUNCTION c14_rt() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"COMMENT ON TABLE proof_requests IS 'x'",
		"INSERT INTO certen_schema_history (version, name, sha256, applied_by, duration_ms) VALUES ('99998','x',repeat('0',64),'rt',0)",
	}
	for i, q := range ddl {
		_, err := w.runtime.Exec(q)
		want := "42501"
		if i == len(ddl)-1 {
			// The history is a table like the others for rows; its protection is that only the runner writes it and the
			// runtime login never runs the runner (CheckMigrator). It is listed so a change of this grant is seen.
			want = ""
		}
		if got := pqCode(err); got != want {
			t.Errorf("runtime: %s: got SQLSTATE %q (%v), want %q", q, got, err, want)
		}
	}
	if _, err := w.super.Exec("DELETE FROM certen_schema_history WHERE version = '99998'"); err != nil {
		t.Fatal(err)
	}
	// The validators' start check runs as the runtime login.
	if err := (schema.Runner{DB: w.runtime}).Verify(ctx, ""); err != nil {
		t.Errorf("Verify as the runtime login: %v", err)
	}
}

var statementStart = regexp.MustCompile(`(?is)^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\s`)

// statements are the SQL string literals of the non-test Go files under the roots.
func statements(t *testing.T, roots []string, skipDirs map[string]bool) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, b, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err == nil && statementStart.MatchString(s) {
					s = strings.TrimSuffix(strings.TrimSpace(s), ";")
					if !strings.Contains(s, ";") {
						out[s] = fmt.Sprintf("%s:%d", filepath.ToSlash(p), fset.Position(lit.Pos()).Line)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// explain plans one statement on one connection with NULL for every parameter. Planning runs the executor's privilege
// check, so a statement the login may not run fails here with 42501 while nothing is executed.
func explain(ctx context.Context, db *sql.DB, q string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PREPARE c14_stmt AS "+q); err != nil {
		return err
	}
	defer conn.ExecContext(ctx, "DEALLOCATE c14_stmt")
	var n sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT cardinality(parameter_types) FROM pg_prepared_statements WHERE name = 'c14_stmt'").Scan(&n); err != nil {
		return err
	}
	args := strings.TrimSuffix(strings.Repeat("NULL,", int(n.Int64)), ",")
	call := "EXPLAIN EXECUTE c14_stmt"
	if args != "" {
		call += "(" + args + ")"
	}
	rows, err := conn.QueryContext(ctx, call)
	if err != nil {
		return err
	}
	return rows.Close()
}

// Every query of the proofs service and of the validators that the superuser can plan, the runtime login can plan too:
// they need no right the runtime role lacks.
func TestEveryServiceQueryRunsUnderTheRuntimeRole(t *testing.T) {
	ivDir := strings.TrimSpace(os.Getenv(ValidatorEnv))
	if ivDir == "" {
		t.Fatalf("%s is required: the validators' queries are checked too", ValidatorEnv)
	}
	w := newRolesWorld(t)
	ctx := context.Background()
	skip := map[string]bool{"testdata": true, ".git": true, "node_modules": true, "accumulate-lite-client-2": true}
	sets := map[string]map[string]string{
		"proofs service": statements(t, []string{"../../pkg", "../../cmd", "../../lift/pkg"}, skip),
		"validator": statements(t, []string{ivDir}, map[string]bool{"testdata": true, ".git": true, "node_modules": true,
			"accumulate-lite-client-2": true, "db": true, "docs": true}),
	}
	for name, stmts := range sets {
		keys := make([]string, 0, len(stmts))
		for q := range stmts {
			keys = append(keys, q)
		}
		sort.Strings(keys)
		planned, unplannable := 0, 0
		for _, q := range keys {
			if err := explain(ctx, w.super, q); err != nil {
				unplannable++ // a fragment, a template filled at run time, or a table of another database
				continue
			}
			planned++
			if err := explain(ctx, w.runtime, q); err != nil {
				t.Errorf("%s %s: the runtime login cannot run it (SQLSTATE %s): %v", name, stmts[q], pqCode(err), err)
			}
		}
		t.Logf("%s: %d statements planned under both logins, %d literals not plannable as a whole (fragments or other databases)", name, planned, unplannable)
		if planned < 50 {
			t.Errorf("%s: only %d statements planned: the scan is not reading the code", name, planned)
		}
	}
}

// The near miss of the check above: a login without the row grants fails it by name.
func TestTheQueryCheckSeesAMissingGrant(t *testing.T) {
	w := newRolesWorld(t)
	if _, err := w.super.Exec("REVOKE INSERT ON proof_requests FROM " + pq.QuoteIdentifier(w.roles.Runtime)); err != nil {
		t.Fatal(err)
	}
	err := explain(context.Background(), w.runtime, "INSERT INTO proof_requests (request_id) VALUES ($1)")
	if pqCode(err) != "42501" {
		t.Fatalf("an INSERT without the grant was planned: %v", err)
	}
}

// The command itself: -setup-roles as the superuser, then an apply as the runtime login is refused at start, before any
// write, and an apply as the migrator runs.
func TestTheSchemamigrateCommandRefusesTheRuntimeLogin(t *testing.T) {
	base := superServer(t)
	admin := openDB(t, base)
	name := "cmd_" + randomHex(5)
	if _, err := admin.Exec("CREATE DATABASE " + pq.QuoteIdentifier(name)); err != nil {
		t.Fatal(err)
	}
	roles := Roles{Migrator: "mig_" + randomHex(4), Runtime: "rt_" + randomHex(4)}
	mp, rp := randomHex(16), randomHex(16)
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(name) + " WITH (FORCE)")
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Migrator))
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Runtime))
	})
	exe := filepath.Join(t.TempDir(), "schemamigrate.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(dsn string, args ...string) (string, error) {
		cmd := exec.Command(exe, append([]string{"-migrator-role", roles.Migrator, "-runtime-role", roles.Runtime}, args...)...)
		cmd.Env = append(os.Environ(), "DATABASE_URL="+dsn, "CERTEN_MIGRATOR_PASSWORD="+mp, "CERTEN_RUNTIME_PASSWORD="+rp)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	super := dsnAs(t, base, name, "", "")
	if out, err := run(super, "-applied-by", "superuser-today"); err != nil {
		t.Fatalf("apply as the superuser: %v\n%s", err, out)
	}
	if out, err := run(super, "-setup-roles"); err != nil {
		t.Fatalf("-setup-roles: %v\n%s", err, out)
	}
	db := openDB(t, super)
	history := func() int {
		var n int
		if err := db.QueryRow("SELECT count(*) FROM certen_schema_history").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := history()
	out, err := run(dsnAs(t, base, name, roles.Runtime, rp), "-applied-by", "api")
	if err == nil || !strings.Contains(out, "refusing to migrate") || !strings.Contains(out, roles.Runtime) {
		t.Errorf("apply as the runtime login was not refused at start: %v\n%s", err, out)
	}
	if got := history(); got != before {
		t.Errorf("the refused apply wrote: history %d rows, want %d", got, before)
	}
	if out, err := run(dsnAs(t, base, name, roles.Migrator, mp), "-applied-by", "proofs-service"); err != nil {
		t.Errorf("apply as the migrator: %v\n%s", err, out)
	}
	if got := history(); got != before {
		t.Errorf("the migrator's apply: history %d rows, want %d", got, before)
	}
}
