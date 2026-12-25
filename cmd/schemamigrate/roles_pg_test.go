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
	"time"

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

// testLocking keeps the tests quick; the rule is the same as DefaultLocking.
var testLocking = Locking{LockTimeout: 300 * time.Millisecond, Pause: 200 * time.Millisecond, Deadline: time.Minute}

// rolesWorld is a database migrated by a superuser, as the live one was, then given the two roles.
type rolesWorld struct {
	base, name, mp, rp       string
	super, migrator, runtime *sql.DB
	roles                    Roles
}

// liveShaped is a database migrated by the superuser, with what an older cluster may carry: CREATE on public for
// PUBLIC, and a routine, an enum, a domain and a composite type the superuser made.
func liveShaped(t *testing.T) (base, name string, super *sql.DB, roles Roles) {
	t.Helper()
	ctx := context.Background()
	base = superServer(t)
	admin := openDB(t, base)
	name = "roles_" + randomHex(5)
	if _, err := admin.Exec("CREATE DATABASE " + pq.QuoteIdentifier(name)); err != nil {
		t.Fatal(err)
	}
	roles = Roles{Migrator: "mig_" + randomHex(4), Runtime: "rt_" + randomHex(4)}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(name) + " WITH (FORCE)")
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Migrator))
		_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(roles.Runtime))
	})
	super = openDB(t, dsnAs(t, base, name, "", ""))
	if err := (schema.Runner{DB: super}).Up(ctx, "validator-1"); err != nil {
		t.Fatalf("the superuser's schema: %v", err)
	}
	for _, q := range []string{
		"GRANT CREATE ON SCHEMA public TO PUBLIC",
		"CREATE FUNCTION public.c14_f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"CREATE TYPE public.c14_enum AS ENUM ('a', 'b')",
		"CREATE DOMAIN public.c14_dom AS int CHECK (VALUE > 0)",
		"CREATE TYPE public.c14_pair AS (a int, b int)",
	} {
		if _, err := super.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return base, name, super, roles
}

func newRolesWorld(t *testing.T) rolesWorld {
	t.Helper()
	ctx := context.Background()
	base, name, super, roles := liveShaped(t)
	mp, rp := randomHex(16), randomHex(16)
	if err := SetupRoles(ctx, super, roles, mp, rp, testLocking); err != nil {
		t.Fatalf("SetupRoles: %v", err)
	}
	if err := SetupRoles(ctx, super, roles, mp, rp, testLocking); err != nil {
		t.Fatalf("SetupRoles a second time: %v", err)
	}
	return rolesWorld{base: base, name: name, mp: mp, rp: rp, super: super, migrator: openDB(t, dsnAs(t, base, name, roles.Migrator, mp)),
		runtime: openDB(t, dsnAs(t, base, name, roles.Runtime, rp)), roles: roles}
}

func pqCode(err error) string { return pqCodeOf(err) }

// The migrator owns the schema and can change it; the runtime role is refused every change by name (SQLSTATE 42501,
// insufficient_privilege), may only read the history, and keeps its rows, also on a table the migrator adds later.
func TestTheRuntimeRoleCannotChangeTheSchemaAndTheMigratorCan(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	if u, act, err := CheckMigrator(ctx, w.migrator, w.roles); err != nil || u != w.roles.Migrator || act != "" {
		t.Fatalf("the migrator was refused: %q %q %v", u, act, err)
	}
	if err := (schema.Runner{DB: w.migrator}).Up(ctx, "proofs-service"); err != nil {
		t.Fatalf("the migrator's Up: %v", err)
	}
	for _, q := range []string{
		"ALTER TABLE proof_requests ADD COLUMN c14_probe int",
		"ALTER TABLE proof_requests DROP COLUMN c14_probe",
		"CREATE TABLE c14_new (id bigserial PRIMARY KEY, note text)",
		"CREATE OR REPLACE FUNCTION public.c14_f() RETURNS int LANGUAGE sql AS 'SELECT 2'",
		"ALTER TYPE public.c14_enum ADD VALUE 'c'",
		"INSERT INTO certen_schema_history (version, name, sha256, applied_by, duration_ms) VALUES ('99997','m',repeat('0',64),'m',0)",
		"DELETE FROM certen_schema_history WHERE version = '99997'",
	} {
		if _, err := w.migrator.Exec(q); err != nil {
			t.Fatalf("migrator: %s: %v", q, err)
		}
	}
	if _, err := w.runtime.Exec("INSERT INTO c14_new (note) VALUES ('rows of a later table')"); err != nil {
		t.Errorf("runtime cannot write a table the migrator made later (default privileges): %v", err)
	}
	if _, _, err := CheckMigrator(ctx, w.runtime, w.roles); !errors.Is(err, ErrNotMigrator) || !strings.Contains(err.Error(), w.roles.Runtime) {
		t.Errorf("the runtime login was not refused by name: %v", err)
	}
	// Any other login that does not own the schema is refused as well, runtime role or not.
	if _, _, err := CheckMigrator(ctx, w.runtime, Roles{Migrator: w.roles.Migrator}); !errors.Is(err, ErrNotMigrator) || !strings.Contains(err.Error(), "does not own the schema") {
		t.Errorf("a login that does not own the schema was not refused: %v", err)
	}
	for _, q := range []string{
		"CREATE TABLE c14_rt (x int)",
		"CREATE TABLE public.c14_rt2 (x int)",
		"ALTER TABLE proof_requests ADD COLUMN c14_rt int",
		"ALTER TABLE certen_schema_history ADD COLUMN c14_rt int",
		"DROP TABLE proof_requests",
		"DROP VIEW v_attestation_stats",
		"CREATE INDEX c14_rt_idx ON proof_requests (created_at)",
		"TRUNCATE proof_requests",
		"ALTER TABLE proof_requests OWNER TO CURRENT_USER",
		"CREATE FUNCTION c14_rt() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"CREATE OR REPLACE FUNCTION public.c14_f() RETURNS int LANGUAGE sql AS 'SELECT 3'",
		"COMMENT ON TABLE proof_requests IS 'x'",
		"INSERT INTO certen_schema_history (version, name, sha256, applied_by, duration_ms) VALUES ('99998','forged',repeat('0',64),'rt',0)",
		"UPDATE certen_schema_history SET applied_by = 'forged'",
		"DELETE FROM certen_schema_history",
		"GRANT " + pq.QuoteIdentifier(w.roles.Migrator) + " TO CURRENT_USER",
		"CREATE ROLE c14_rt_role",
		"CREATE DATABASE c14_rt_db",
	} {
		_, err := w.runtime.Exec(q)
		if got := pqCode(err); got != "42501" {
			t.Errorf("runtime: %s: got SQLSTATE %q (%v), want 42501", q, got, err)
		}
	}
	var n int
	if err := w.runtime.QueryRow("SELECT count(*) FROM certen_schema_history").Scan(&n); err != nil || n < 35 {
		t.Errorf("runtime cannot read the history: %d %v", n, err)
	}
	// The validators' start check runs as the runtime login.
	if err := (schema.Runner{DB: w.runtime}).Verify(ctx, ""); err != nil {
		t.Errorf("Verify as the runtime login: %v", err)
	}
}

// Neither role holds more than it needs: no role attribute, no membership, no grant option, no CREATE on public for
// anybody but the migrator, and the migrator owns every relation, routine and type of public.
func TestTheRolesHoldNoMoreThanTheyNeed(t *testing.T) {
	w := newRolesWorld(t)
	for _, role := range []string{w.roles.Migrator, w.roles.Runtime} {
		var super, createRole, createDB, repl, bypass, login bool
		if err := w.super.QueryRow(`SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = $1`, role).
			Scan(&super, &createRole, &createDB, &repl, &bypass, &login); err != nil {
			t.Fatal(err)
		}
		if super || createRole || createDB || repl || bypass || !login {
			t.Errorf("%s: super=%v createrole=%v createdb=%v replication=%v bypassrls=%v login=%v", role, super, createRole, createDB, repl, bypass, login)
		}
		var held int
		if err := w.super.QueryRow(`SELECT count(*) FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member WHERE m.rolname = $1`, role).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held != 0 {
			t.Errorf("%s is a member of %d roles", role, held)
		}
	}
	var grantable int
	if err := w.super.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a
  WHERE n.nspname = 'public' AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = $1) AND a.is_grantable`, w.roles.Runtime).Scan(&grantable); err != nil {
		t.Fatal(err)
	}
	if grantable != 0 {
		t.Errorf("the runtime role may pass on %d of its rights", grantable)
	}
	var histRights string
	if err := w.super.QueryRow(`SELECT coalesce(string_agg(a.privilege_type, ',' ORDER BY a.privilege_type), '') FROM pg_class c, aclexplode(c.relacl) a
  WHERE c.oid = 'public.certen_schema_history'::regclass AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = $1)`, w.roles.Runtime).Scan(&histRights); err != nil {
		t.Fatal(err)
	}
	if histRights != "SELECT" {
		t.Errorf("the runtime role's rights on the history are %q, want SELECT only", histRights)
	}
	var publicCreate, runtimeCreate bool
	if err := w.super.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE'),
  has_schema_privilege($1, 'public', 'CREATE')`, w.roles.Runtime).Scan(&publicCreate, &runtimeCreate); err != nil {
		t.Fatal(err)
	}
	if publicCreate || runtimeCreate {
		t.Errorf("CREATE on public: PUBLIC=%v runtime=%v", publicCreate, runtimeCreate)
	}
	rows, err := w.super.Query(`SELECT 'relation ' || c.oid::regclass::text, pg_get_userbyid(c.relowner) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S','f','c')
UNION ALL SELECT 'routine ' || p.oid::regprocedure::text, pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
UNION ALL SELECT 'type ' || t.oid::regtype::text, pg_get_userbyid(t.typowner) FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	kinds := map[string]int{}
	for rows.Next() {
		var what, owner string
		if err := rows.Scan(&what, &owner); err != nil {
			t.Fatal(err)
		}
		kinds[strings.SplitN(what, " ", 2)[0]]++
		if owner != w.roles.Migrator {
			t.Errorf("%s belongs to %s, not the migrator", what, owner)
		}
	}
	if kinds["routine"] < 1 || kinds["type"] < 4 || kinds["relation"] < 50 {
		t.Errorf("the ownership check saw too little: %v", kinds)
	}
}

// A superuser login (today's migrator, and the way back) is admitted and, once the migrator role exists, acts as it:
// what it creates belongs to the migrator, and the runtime role gets its rows. A superuser that holds the runtime role
// is refused by name.
func TestASuperuserActsAsTheMigrator(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	dsn := dsnAs(t, w.base, w.name, "", "")
	m, user, err := OpenMigrator(ctx, w.super, dsn, w.roles)
	if err != nil || !strings.HasSuffix(user, " acting as "+w.roles.Migrator) {
		t.Fatalf("the superuser was not admitted as the migrator: %q %v", user, err)
	}
	defer m.Close()
	m.SetMaxOpenConns(3)
	for i := 0; i < 3; i++ { // every pooled connection acts as the migrator
		if _, err := m.Exec(fmt.Sprintf("CREATE TABLE c14_su_%d (x int)", i)); err != nil {
			t.Fatal(err)
		}
	}
	var foreign int
	if err := w.super.QueryRow(`SELECT count(*) FROM pg_class WHERE relname LIKE 'c14_su_%' AND pg_get_userbyid(relowner) <> $1`, w.roles.Migrator).Scan(&foreign); err != nil {
		t.Fatal(err)
	}
	if foreign != 0 {
		t.Errorf("%d tables the superuser made do not belong to the migrator", foreign)
	}
	if _, err := w.runtime.Exec("INSERT INTO c14_su_0 VALUES (1)"); err != nil {
		t.Errorf("runtime has no rows on a table the superuser made as the migrator: %v", err)
	}

	// Before any role exists, a superuser applies as itself.
	if u, act, err := CheckMigrator(ctx, w.super, Roles{Migrator: "c14_none_" + randomHex(3), Runtime: "c14_none_" + randomHex(3)}); err != nil || act != "" || u == "" {
		t.Errorf("a superuser without roles: %q %q %v", u, act, err)
	}

	su, pass := "su_"+randomHex(4), randomHex(16)
	t.Cleanup(func() {
		_, _ = w.super.Exec("REVOKE " + pq.QuoteIdentifier(w.roles.Runtime) + " FROM " + pq.QuoteIdentifier(su))
		_, _ = w.super.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(su))
	})
	for _, q := range []string{
		"CREATE ROLE " + pq.QuoteIdentifier(su) + " LOGIN SUPERUSER PASSWORD " + pq.QuoteLiteral(pass),
		"GRANT " + pq.QuoteIdentifier(w.roles.Runtime) + " TO " + pq.QuoteIdentifier(su),
	} {
		if _, err := w.super.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	held := openDB(t, dsnAs(t, w.base, w.name, su, pass))
	if _, _, err := CheckMigrator(ctx, held, w.roles); !errors.Is(err, ErrNotMigrator) || !strings.Contains(err.Error(), "runtime login") {
		t.Errorf("a superuser holding the runtime role was not refused: %v", err)
	}
}

// Role setup and removal never hold an unrelated reader up for more than about a second, while a long reader keeps one
// table locked; setup waits for that table and finishes once the reader ends. On PG15 and PG16 alike.
func TestRoleStepsNeverHoldReadersUp(t *testing.T) {
	_, name, super, roles := liveShaped(t)
	base := superServer(t)
	ctx := context.Background()
	long := openDB(t, dsnAs(t, base, name, "", ""))
	tx, err := long.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM proof_requests").Scan(&n); err != nil {
		t.Fatal(err)
	}
	probe := openDB(t, dsnAs(t, base, name, "", ""))
	probe.SetMaxOpenConns(4)
	type result struct {
		err     error
		elapsed time.Duration
	}
	run := func(f func() error) <-chan result {
		ch := make(chan result, 1)
		go func() {
			start := time.Now()
			err := f()
			ch <- result{err, time.Since(start)}
		}()
		return ch
	}
	measure := func(label string, hold time.Duration, op func() error) {
		done := run(op)
		var worst time.Duration
		probes := 0
		deadline := time.Now().Add(hold)
		for time.Now().Before(deadline) {
			for _, q := range []string{"SELECT count(*) FROM certen_schema_history", "SELECT count(*) FROM proof_requests", "SELECT count(*) FROM v_attestation_stats"} {
				start := time.Now()
				var x int
				pctx, cancel := context.WithTimeout(ctx, 3*time.Second) // a stuck probe is a finding, not a hang
				err := probe.QueryRowContext(pctx, q).Scan(&x)
				cancel()
				if err != nil && time.Since(start) < 3*time.Second {
					t.Fatalf("%s: probe %s: %v", label, q, err)
				}
				if d := time.Since(start); d > worst {
					worst = d
				}
				probes++
			}
			time.Sleep(20 * time.Millisecond)
		}
		select {
		case r := <-done:
			t.Fatalf("%s finished in %s while a reader still held proof_requests (%v): it did not wait for that table", label, r.elapsed, r.err)
		default:
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		r := <-done
		if r.err != nil {
			t.Fatalf("%s after the reader ended: %v", label, r.err)
		}
		t.Logf("%s: %d probes while a reader held proof_requests for %s, worst wait %s; finished after %s", label, probes, hold, worst, r.elapsed)
		if worst > time.Second {
			t.Errorf("%s: a reader waited %s (more than 1 s)", label, worst)
		}
	}
	mp, rp := randomHex(16), randomHex(16)
	measure("setup", 4*time.Second, func() error { return SetupRoles(ctx, super, roles, mp, rp, testLocking) })
	var owner string
	if err := super.QueryRow("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.proof_requests'::regclass").Scan(&owner); err != nil || owner != roles.Migrator {
		t.Fatalf("proof_requests belongs to %q after setup (%v)", owner, err)
	}
	tx, err = long.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow("SELECT count(*) FROM proof_requests").Scan(&n); err != nil {
		t.Fatal(err)
	}
	measure("removal", 4*time.Second, func() error { return RemoveRoles(ctx, super, roles, testLocking) })
}

// A server whose lock_timeout does not go off in time holds no reader up either. PostgreSQL measures it by the clock on the wall, and one that is set back stretches it. A
// step that works for long, and waits for nobody, is left alone.
func TestTheClockOfTheServerIsNotTrusted(t *testing.T) {
	db := openDB(t, superServer(t))
	ctx := context.Background()
	table := "clock_" + randomHex(5)
	if _, err := db.Exec("CREATE TABLE " + table + " ()"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP TABLE " + table) })
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("LOCK TABLE " + table + " IN ACCESS SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- runSteps(ctx, db, []step{{"late", "SET LOCAL lock_timeout = 0; ALTER TABLE " + table + " ADD x int"}, {"long", "SELECT pg_sleep(1)"}}, testLocking)
	}()
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		short, stop := context.WithTimeout(ctx, 3*time.Second)
		start := time.Now()
		_, err := db.ExecContext(short, "SELECT count(*) FROM "+table)
		if stop(); err != nil || time.Since(start) > time.Second {
			t.Fatalf("a reader waited %s: %v", time.Since(start), err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("SELECT x FROM " + table); err != nil {
		t.Fatal("the step was not done: ", err)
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
	exe := buildSchemamigrate(t)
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

	// The grants are declared state: a hand-made REVOKE and the wider default rights on a view the migrator made are both
	// put back to the declared grants by the next apply, also with nothing pending.
	if _, err := db.Exec("REVOKE DELETE ON proof_requests FROM " + pq.QuoteIdentifier(roles.Runtime)); err != nil {
		t.Fatal(err)
	}
	mig := openDB(t, dsnAs(t, base, name, roles.Migrator, mp))
	if _, err := mig.Exec("CREATE VIEW public.c14_cmd_hist_v AS SELECT * FROM certen_schema_history"); err != nil {
		t.Fatal(err)
	}
	rightsOf := func(rel string) string {
		var got string
		if err := db.QueryRow(`SELECT coalesce(string_agg(a.privilege_type, ',' ORDER BY a.privilege_type), '') FROM pg_class c, aclexplode(c.relacl) a
  WHERE c.oid = $1::regclass AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = $2)`, rel, roles.Runtime).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := rightsOf("public.c14_cmd_hist_v"); got == "SELECT" {
		t.Fatalf("the view did not get the default (wider) rights first: %q", got)
	}
	out, err = run(dsnAs(t, base, name, roles.Migrator, mp), "-applied-by", "proofs-service")
	if err != nil || !strings.Contains(out, "declared grants restored") {
		t.Errorf("apply as the migrator: %v\n%s", err, out)
	}
	if got := rightsOf("public.c14_cmd_hist_v"); got != "SELECT" {
		t.Errorf("after an apply, runtime's rights on a view the migrator made: %q, want SELECT", got)
	}
	if got := rightsOf("public.proof_requests"); got != "DELETE,INSERT,SELECT,UPDATE" {
		t.Errorf("after an apply, runtime's rights on proof_requests: %q, want the declared DELETE,INSERT,SELECT,UPDATE", got)
	}
	if _, err := mig.Exec("DROP VIEW public.c14_cmd_hist_v"); err != nil {
		t.Fatal(err)
	}

	// The way back (OWNER_QUEUE 5e): the superuser's URL again, the roles still there: the apply runs, acting as the
	// migrator, and the proofs service's depends_on would pass.
	out, err = run(super, "-applied-by", "proofs-service")
	if err != nil || !strings.Contains(out, "acting as "+roles.Migrator) {
		t.Errorf("apply as the superuser with the roles in place: %v\n%s", err, out)
	}
	// Then the roles go: every object back to the superuser, both roles dropped, and the superuser applies as itself.
	if out, err := run(super, "-remove-roles"); err != nil {
		t.Fatalf("-remove-roles: %v\n%s", err, out)
	}
	var left int
	if err := db.QueryRow("SELECT count(*) FROM pg_roles WHERE rolname IN ($1, $2)", roles.Migrator, roles.Runtime).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d roles left after -remove-roles (%v)", left, err)
	}
	var foreign int
	if err := db.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S') AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)`).Scan(&foreign); err != nil || foreign != 0 {
		t.Errorf("%d relations not given back to the superuser (%v)", foreign, err)
	}
	out, err = run(super, "-applied-by", "proofs-service")
	if err != nil || strings.Contains(out, "acting as") {
		t.Errorf("apply as the superuser after removal: %v\n%s", err, out)
	}
	if got := history(); got != before {
		t.Errorf("after the way back: history %d rows, want %d", got, before)
	}
}

// removalSQL is the hand-run way back in OWNER_QUEUE C14 WP3 5e, in its order: ownership back first, then what the roles
// still hold (the migrator's rights on public and its default privileges would block DROP ROLE), then the roles.
const removalSQL = `SET lock_timeout = '1s';
REASSIGN OWNED BY %[1]s TO CURRENT_USER;
DROP OWNED BY %[1]s;
DROP OWNED BY %[2]s;
DROP ROLE %[2]s;
DROP ROLE %[1]s;`

func TestTheQueueRemovalSQLRuns(t *testing.T) {
	w := newRolesWorld(t)
	q := fmt.Sprintf(removalSQL, pq.QuoteIdentifier(w.roles.Migrator), pq.QuoteIdentifier(w.roles.Runtime))
	conn, err := w.super.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), q); err != nil {
		t.Fatalf("the queue's removal SQL failed: %v", err)
	}
	var left, foreign int
	if err := w.super.QueryRow("SELECT count(*) FROM pg_roles WHERE rolname IN ($1, $2)", w.roles.Migrator, w.roles.Runtime).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d roles left (%v)", left, err)
	}
	if err := w.super.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)`).Scan(&foreign); err != nil || foreign != 0 {
		t.Errorf("%d relations not given back (%v)", foreign, err)
	}
	if err := (schema.Runner{DB: w.super}).Up(context.Background(), "proofs-service"); err != nil {
		t.Errorf("apply after removal: %v", err)
	}
}

// holdReader opens a transaction that reads proof_requests and keeps it open until the returned func ends it.
func holdReader(t *testing.T, base, name string) func() {
	t.Helper()
	long := openDB(t, dsnAs(t, base, name, "", ""))
	tx, err := long.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM proof_requests").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return func() { _ = tx.Commit() }
}

// A right given by hand that the declared grants do not cover stops every apply, by name, until -setup-roles clears it (T-47).
func TestAnUndeclaredRightIsRefusedThenCleared(t *testing.T) {
	base, name, super, roles := liveShaped(t)
	mp, rp := randomHex(16), randomHex(16)
	setup := func() {
		t.Helper()
		if err := SetupRoles(context.Background(), super, roles, mp, rp, testLocking); err != nil {
			t.Fatal(err)
		}
	}
	setup()
	migrator := openDB(t, dsnAs(t, base, name, roles.Migrator, mp))
	other := roles.Runtime + "_other"
	if _, err := super.Exec("CREATE ROLE " + pq.QuoteIdentifier(other)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = super.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(other)) })
	accepted := func(when string) {
		t.Helper()
		for who, db := range map[string]*sql.DB{"superuser": super, "migrator": migrator} {
			if _, _, err := CheckMigrator(context.Background(), db, roles); err != nil {
				t.Errorf("%s, %s: %v", when, who, err)
			}
		}
	}
	accepted("after setup")
	rt, m := pq.QuoteIdentifier(roles.Runtime), pq.QuoteIdentifier(roles.Migrator)
	for _, c := range []struct{ grant, names string }{
		{"GRANT CREATE ON SCHEMA public TO " + rt, roles.Runtime + " may CREATE in schema public"},
		{"GRANT CREATE ON SCHEMA public TO PUBLIC", roles.Runtime + " may CREATE in schema public"},
		{"GRANT " + m + " TO " + rt, roles.Runtime + " is a member of " + roles.Migrator},
		{"GRANT " + pq.QuoteIdentifier(other) + " TO " + rt, roles.Runtime + " is a member of " + other},
		{"GRANT " + pq.QuoteIdentifier(other) + " TO " + m, roles.Migrator + " is a member of " + other},
	} {
		if _, err := super.Exec(c.grant); err != nil {
			t.Fatal(err)
		}
		for who, db := range map[string]*sql.DB{"superuser": super, "migrator": migrator} {
			_, _, err := CheckMigrator(context.Background(), db, roles)
			if !errors.Is(err, ErrUndeclaredRight) || !strings.Contains(err.Error(), c.names) || !strings.Contains(err.Error(), "-setup-roles") {
				t.Errorf("%s, %s: %v", c.grant, who, err)
			}
		}
		setup()
		accepted("cleared after " + c.grant)
	}
}

// A step that keeps losing its lock stops the run at the deadline, naming the object; the half state it leaves is
// refused by name for every applying login until -setup-roles is run again, which then completes it.
func TestASetupStoppedHalfWayIsRefusedThenResumed(t *testing.T) {
	base, name, super, roles := liveShaped(t)
	release := holdReader(t, base, name)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mp, rp := randomHex(16), randomHex(16)
	start := time.Now()
	err := SetupRoles(ctx, super, roles, mp, rp, Locking{LockTimeout: 200 * time.Millisecond, Pause: 200 * time.Millisecond, Deadline: time.Second})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "still wait for their locks") || !strings.Contains(err.Error(), "proof_requests") ||
		!strings.Contains(err.Error(), "every apply on this database is refused") {
		t.Fatalf("setup with a table held past the deadline: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Errorf("setup stopped only after %s; the deadline was 1 s", elapsed)
	}
	dsn := dsnAs(t, base, name, "", "")
	if _, _, err := OpenMigrator(context.Background(), super, dsn, roles); !errors.Is(err, ErrSetupIncomplete) || !strings.Contains(err.Error(), "-setup-roles") {
		t.Errorf("a superuser apply on the half state: %v", err)
	}
	migrator := openDB(t, dsnAs(t, base, name, roles.Migrator, mp))
	if _, _, err := CheckMigrator(context.Background(), super, roles); !errors.Is(err, ErrSetupIncomplete) {
		t.Errorf("the superuser's check on the half state: %v", err)
	}
	if _, _, err := CheckMigrator(context.Background(), migrator, roles); !errors.Is(err, ErrSetupIncomplete) {
		t.Errorf("the migrator's apply on the half state: %v", err)
	}
	release()
	if err := SetupRoles(context.Background(), super, roles, mp, rp, testLocking); err != nil {
		t.Fatalf("setup again: %v", err)
	}
	m, user, err := OpenMigrator(context.Background(), super, dsn, roles)
	if err != nil {
		t.Fatalf("after the resumed setup: %q %v", user, err)
	}
	defer m.Close()
	if err := (schema.Runner{DB: m}).Up(context.Background(), "proofs-service"); err != nil {
		t.Errorf("apply after the resumed setup: %v", err)
	}
	if _, _, err := CheckMigrator(context.Background(), migrator, roles); err != nil {
		t.Errorf("the migrator after the resumed setup: %v", err)
	}
}

// A step that fails for any reason but a lost lock stops the run at once: it is not retried until the deadline.
func TestRoleStepsStopAtOnceOnAnyOtherError(t *testing.T) {
	_, _, super, _ := liveShaped(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sent := 0
	l := Locking{LockTimeout: 200 * time.Millisecond, Pause: 100 * time.Millisecond, Deadline: 20 * time.Second, Observe: func(string) { sent++ }}
	start := time.Now()
	err := runSteps(ctx, super, []step{{"ok", "SELECT 1"}, {"owner of c14_missing", "ALTER TABLE public.c14_missing OWNER TO CURRENT_USER"}, {"after", "SELECT 2"}}, l)
	if err == nil || !strings.Contains(err.Error(), "owner of c14_missing") || pqCode(err) != "42P01" {
		t.Fatalf("a missing table: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second || sent != 2 {
		t.Errorf("the run went on after a non-lock error: %s, %d statements sent", d, sent)
	}
	for _, code := range []string{"55P03", "40P01", "40001"} {
		if !retryable[code] {
			t.Errorf("%s is not retried", code)
		}
	}
	if len(retryable) != 3 {
		t.Errorf("retried SQLSTATEs: %v, want exactly lock_not_available, deadlock_detected, serialization_failure", retryable)
	}
}

// The passwords reach the server only as SCRAM-SHA-256 verifiers: no statement holds either password, and the stored
// secrets are SCRAM with 4096 iterations (a plaintext or MD5 password fails here).
func TestPasswordsReachTheServerOnlyAsSCRAMVerifiers(t *testing.T) {
	_, _, super, roles := liveShaped(t)
	mp, rp := randomHex(16), randomHex(16)
	var sent []string
	l := testLocking
	l.Observe = func(q string) { sent = append(sent, q) }
	if err := SetupRoles(context.Background(), super, roles, mp, rp, l); err != nil {
		t.Fatal(err)
	}
	if len(sent) < 10 {
		t.Fatalf("only %d statements observed", len(sent))
	}
	for _, q := range sent {
		if strings.Contains(q, mp) || strings.Contains(q, rp) {
			t.Errorf("a statement holds a password in clear: %.60s...", q)
		}
	}
	for _, role := range []string{roles.Migrator, roles.Runtime} {
		var stored string
		if err := super.QueryRow("SELECT rolpassword FROM pg_authid WHERE rolname = $1", role).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(stored, "SCRAM-SHA-256$4096:") {
			t.Errorf("%s's stored secret is not a SCRAM-SHA-256 verifier with 4096 iterations: %.14s...", role, stored)
		}
	}
}

// The runtime role reads every view of public and does nothing else with them; a view a migration adds (here one over
// the history, through which a write would act with the migrator's rights) is read-only for it once the apply has run
// GrantRuntime.
func TestTheRuntimeRoleOnlyReadsViews(t *testing.T) {
	w := newRolesWorld(t)
	rows, err := w.super.Query(`SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('v','m') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var views []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		views = append(views, v)
	}
	rows.Close()
	if len(views) < 7 {
		t.Fatalf("only %d views found", len(views))
	}
	rights := func(rel string) string {
		var got string
		if err := w.super.QueryRow(`SELECT coalesce(string_agg(a.privilege_type, ',' ORDER BY a.privilege_type), '') FROM pg_class c, aclexplode(c.relacl) a
  WHERE c.oid = $1::regclass AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = $2)`, rel, w.roles.Runtime).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, v := range views {
		if _, err := w.runtime.Exec("SELECT * FROM " + v + " LIMIT 0"); err != nil {
			t.Errorf("runtime cannot read %s: %v", v, err)
		}
		if got := rights(v); got != "SELECT" {
			t.Errorf("runtime's rights on %s are %q, want SELECT", v, got)
		}
	}
	if _, err := w.migrator.Exec("CREATE VIEW public.c14_hist_v AS SELECT * FROM certen_schema_history"); err != nil {
		t.Fatal(err)
	}
	if err := GrantRuntime(context.Background(), w.migrator, w.roles, testLocking); err != nil {
		t.Fatalf("GrantRuntime as the migrator: %v", err)
	}
	if got := rights("public.c14_hist_v"); got != "SELECT" {
		t.Errorf("runtime's rights on a view a migration added: %q, want SELECT", got)
	}
	_, err = w.runtime.Exec("INSERT INTO c14_hist_v (version, name, sha256, applied_by, duration_ms) VALUES ('99996','forged',repeat('0',64),'rt',0)")
	if pqCode(err) != "42501" {
		t.Errorf("runtime wrote the history through a view: %v", err)
	}
}

func buildSchemamigrate(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "schemamigrate.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return exe
}

// Roles are the server's; ownership and grants each database's. On a server where the roles are set up in one
// database, a new database (a restore, a second one) is applied by the superuser as itself, set up with -setup-roles
// without passwords (the roles keep theirs), and then applied as the migrator; the first database is untouched.
func TestANewDatabaseOnTheSameServerIsMigratedThenSetUp(t *testing.T) {
	w := newRolesWorld(t)
	exe := buildSchemamigrate(t)
	admin := openDB(t, w.base)
	second := "second_" + randomHex(5)
	if _, err := admin.Exec("CREATE DATABASE " + pq.QuoteIdentifier(second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(second) + " WITH (FORCE)") })
	run := func(dsn string, args ...string) (string, error) {
		cmd := exec.Command(exe, append([]string{"-migrator-role", w.roles.Migrator, "-runtime-role", w.roles.Runtime}, args...)...)
		cmd.Env = append(os.Environ(), "DATABASE_URL="+dsn, "CERTEN_MIGRATOR_PASSWORD=", "CERTEN_RUNTIME_PASSWORD=")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	super2 := dsnAs(t, w.base, second, "", "")
	out, err := run(super2, "-applied-by", "restore")
	if err != nil || strings.Contains(out, "acting as") || !strings.Contains(out, "not set up in this database") {
		t.Fatalf("apply on a new database: %v\n%s", err, out)
	}
	if out, err := run(super2, "-setup-roles"); err != nil {
		t.Fatalf("-setup-roles on the new database without passwords: %v\n%s", err, out)
	}
	out, err = run(super2, "-applied-by", "proofs-service")
	if err != nil || !strings.Contains(out, "acting as "+w.roles.Migrator) {
		t.Errorf("apply on the new database after its setup: %v\n%s", err, out)
	}
	rt2 := openDB(t, dsnAs(t, w.base, second, w.roles.Runtime, w.rp))
	var n int
	if err := rt2.QueryRow("SELECT count(*) FROM certen_schema_history").Scan(&n); err != nil || n < 35 {
		t.Errorf("the runtime login (its password unchanged) on the new database: %d %v", n, err)
	}
	if out, err := run(dsnAs(t, w.base, w.name, w.roles.Migrator, w.mp), "-applied-by", "proofs-service"); err != nil {
		t.Errorf("the first database after the second was set up: %v\n%s", err, out)
	}
	if err := w.runtime.QueryRow("SELECT count(*) FROM certen_schema_history").Scan(&n); err != nil {
		t.Errorf("the runtime login on the first database: %v", err)
	}
}

// A role that does not exist yet is never created without a password: setup stops before it creates anything.
func TestSetupRefusesToCreateARoleWithoutAPassword(t *testing.T) {
	_, _, super, roles := liveShaped(t)
	err := SetupRoles(context.Background(), super, roles, "", "", testLocking)
	if err == nil || !strings.Contains(err.Error(), "does not exist yet: its password is required") {
		t.Fatalf("setup with no passwords on a server without the roles: %v", err)
	}
	var n int
	if err := super.QueryRow("SELECT count(*) FROM pg_roles WHERE rolname IN ($1, $2)", roles.Migrator, roles.Runtime).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d roles were created without a password (%v)", n, err)
	}
}
