package main

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/pgopen"
)

// The database roles of certen_proofs (VR C14 WP3 reviews 2 and 3):
//   - the migrator owns every object of schema public; schemamigrate applies the catalog as it. A superuser login is
//     admitted too (it is today's migrator, and the way back): once the migrator role exists, a superuser acts as it, so
//     what it creates belongs to the migrator;
//   - the runtime role, for the validators and the proofs API, may read and change rows of every table except the schema
//     history, which it may only read, and may use the sequences. It may not create, alter, drop or truncate anything,
//     grant what it has, create roles or databases.
const (
	DefaultMigratorRole = "certen_migrator"
	DefaultRuntimeRole  = "certen_runtime"
	historyTable        = "public.certen_schema_history"
)

// Roles names the two roles; tests use their own names.
type Roles struct{ Migrator, Runtime string }

// Locking bounds how long a role step may hold others up. Every ownership change and grant takes a lock on its object;
// each runs in its own transaction with lock_timeout, so a reader that arrives behind a waiting step waits at most
// LockTimeout, and a step that cannot have its lock is tried again after Pause, until Deadline.
type Locking struct {
	LockTimeout, Pause, Deadline time.Duration
	Log                          func(format string, args ...any)
	// Observe, when set, sees each statement before it is sent (tests check that no password is in one).
	Observe func(sql string)
}

// DefaultLocking keeps any reader's wait under a second.
var DefaultLocking = Locking{LockTimeout: 500 * time.Millisecond, Pause: 2 * time.Second, Deadline: 30 * time.Minute}

// step runs one statement in its own transaction under lock_timeout.
type step struct{ what, sql string }

// retryable are the SQLSTATEs of a step that lost to another transaction, not of a wrong step: lock_not_available
// (the lock_timeout), deadlock_detected and serialization_failure. Any other error stops the run at once.
var retryable = map[string]bool{"55P03": true, "40P01": true, "40001": true}

// errWaited: a step was cancelled from here, for it waited for a lock longer than it may.
var errWaited = errors.New("it waited too long for a lock")

// runSteps runs every step; a step that lost to another transaction (retryable) is put back and tried again in the
// next round, after the others, until l.Deadline, when the run stops naming the first step still waiting.
func runSteps(ctx context.Context, db *sql.DB, steps []step, l Locking) error {
	end := time.Now().Add(l.Deadline)
	ms := l.LockTimeout.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	// PostgreSQL measures lock_timeout by the clock on the wall. When that is set back meanwhile, as in a virtual machine, the statement waits longer by as much, and every
	// reader behind it too. So a step that still waits after the time is up by the steady clock of this program is cancelled from here. One that works is left alone.
	watch := func(ctx context.Context, pid int) (asked bool) {
		for wait := l.LockTimeout + 200*time.Millisecond; ; wait = 50 * time.Millisecond {
			select {
			case <-ctx.Done():
				return asked
			case <-time.After(wait):
			}
			asked = true // it may be done though the answer does not come
			var is bool
			err := db.QueryRowContext(ctx, "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", pid).Scan(&is)
			if err == nil && is {
				return asked
			}
		}
	}
	for round := 1; len(steps) > 0; round++ {
		var again []step
		for _, s := range steps {
			err := func() error {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer tx.Rollback()
				if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL lock_timeout = %d", ms)); err != nil {
					return err
				}
				if l.Observe != nil {
					l.Observe(s.sql)
				}
				var pid int
				if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					return err
				}
				watched, stop := context.WithCancel(ctx)
				defer stop()
				asked := make(chan bool, 1)
				go func() { asked <- watch(watched, pid) }()
				_, err = tx.ExecContext(ctx, s.sql)
				stop()
				ours := <-asked
				if err == nil {
					err = tx.Commit()
				}
				if ours && pqCodeOf(err) == "57014" {
					return errWaited
				}
				return err
			}()
			switch code := pqCodeOf(err); {
			case err == nil:
			case retryable[code] || errors.Is(err, errWaited):
				again = append(again, s)
			default:
				return fmt.Errorf("%s: %w", s.what, err)
			}
		}
		if len(again) == 0 {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("after %d rounds, %d steps still wait for their locks (first: %s); run again when the long transactions end", round, len(again), again[0].what)
		}
		if l.Log != nil {
			l.Log("round %d: %d steps wait for a lock held by a longer transaction; again in %s", round, len(again), l.Pause)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(l.Pause):
		}
		steps = again
	}
	return nil
}

func pqCodeOf(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

// scramVerifier is the SCRAM-SHA-256 verifier PostgreSQL stores for a password (RFC 5802/7677). Sending it instead of
// the password keeps the password out of the server's statement log.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iterations = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, b64(salt), b64(stored[:]), b64(mac(salted, "Server Key"))), nil
}

func checkPassword(p string) error {
	if len(p) < 24 {
		return errors.New("at least 24 characters")
	}
	for _, c := range p {
		if c < 0x21 || c > 0x7e { // printable ASCII: no SASLprep differences between client and server
			return errors.New("printable ASCII without spaces only")
		}
	}
	return nil
}

func isSuperuser(ctx context.Context, db *sql.DB) (bool, error) {
	var super bool
	err := db.QueryRowContext(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super)
	return super, err
}

// objectsOfPublic lists what the migrator must own: every relation, routine and type of public, except those an
// extension owns, and sequences a column owns (they follow their table).
const objectsOfPublic = `
SELECT format('ALTER %s %s OWNER TO %I', CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE'
       WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END, c.oid::regclass, $1::text), pg_get_userbyid(c.relowner), c.relkind IN ('v','m')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S','f')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
   AND NOT (c.relkind = 'S' AND EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                                         AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a','i')))
UNION ALL
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, $1::text), pg_get_userbyid(p.proowner), false
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public' AND p.prokind IN ('f','p')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
UNION ALL
SELECT format('ALTER %s %s OWNER TO %I', CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, t.oid::regtype, $1::text), pg_get_userbyid(t.typowner), false
  FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
 WHERE n.nspname = 'public' AND t.typtype IN ('e','d','r','m','c') AND (t.typrelid = 0 OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
   AND NOT (t.typtype = 'm' OR EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'i'))`

// ownerSteps are the ALTER ... OWNER TO steps for every object of public not yet owned by owner, views apart. A view
// reads its tables with its owner's rights, so a view must never belong to a role that cannot yet read its tables:
// views move to the migrator after every table, and back to the superuser before any table.
func ownerSteps(ctx context.Context, db *sql.DB, owner string) (views, others []step, err error) {
	rows, err := db.QueryContext(ctx, objectsOfPublic, owner)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var q, now string
		var view bool
		if err := rows.Scan(&q, &now, &view); err != nil {
			return nil, nil, err
		}
		switch {
		case now == owner:
		case view:
			views = append(views, step{q, q})
		default:
			others = append(others, step{q, q})
		}
	}
	return views, others, rows.Err()
}

// SetupRoles creates or updates the two login roles, makes the migrator the owner of every object of schema public, and
// grants the runtime role rows only (the history: SELECT only), now and for every table the migrator makes later. It
// runs as a superuser on a database the catalog was applied to, and may run again: each step is idempotent. No step
// holds more than one object's lock, and none waits longer than l.LockTimeout at a time.
func SetupRoles(ctx context.Context, db *sql.DB, r Roles, migratorPassword, runtimePassword string, l Locking) error {
	err := setupRoles(ctx, db, r, migratorPassword, runtimePassword, l)
	if err != nil {
		if here, herr := setUpHere(ctx, db, r.Migrator); herr == nil && here && checkComplete(ctx, db, r.Migrator) != nil {
			return fmt.Errorf("role setup stopped half way; every apply on this database is refused until -setup-roles completes: %w", err)
		}
	}
	return err
}

func setupRoles(ctx context.Context, db *sql.DB, r Roles, migratorPassword, runtimePassword string, l Locking) error {
	if r.Migrator == "" || r.Runtime == "" || r.Migrator == r.Runtime {
		return errors.New("two different role names are required")
	}
	// Roles are the server's, ownership and grants each database's: on a second database (a restore, a new one) the
	// roles already exist and their passwords may be left out, which keeps them as they are.
	for _, p := range []string{migratorPassword, runtimePassword} {
		if p == "" {
			continue
		}
		if err := checkPassword(p); err != nil {
			return fmt.Errorf("each password: %w", err)
		}
	}
	if migratorPassword != "" && migratorPassword == runtimePassword {
		return errors.New("the two passwords must differ")
	}
	super, err := isSuperuser(ctx, db)
	if err != nil {
		return err
	}
	if !super {
		return errors.New("role setup runs as a superuser")
	}
	var history sql.NullString
	if err := db.QueryRowContext(ctx, "SELECT to_regclass($1)::text", historyTable).Scan(&history); err != nil {
		return err
	}
	if !history.Valid {
		return errors.New("certen_schema_history does not exist: apply the catalog first (schemamigrate), then set the roles up")
	}
	m, rt := pq.QuoteIdentifier(r.Migrator), pq.QuoteIdentifier(r.Runtime)
	var steps []step
	for _, role := range []struct{ name, pass string }{{r.Migrator, migratorPassword}, {r.Runtime, runtimePassword}} {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role.name).Scan(&exists); err != nil {
			return err
		}
		verb := "CREATE"
		if exists {
			verb = "ALTER"
		}
		password := ""
		switch {
		case role.pass != "":
			v, err := scramVerifier(role.pass)
			if err != nil {
				return err
			}
			password = " PASSWORD " + pq.QuoteLiteral(v)
		case !exists:
			return fmt.Errorf("role %s does not exist yet: its password is required", role.name)
		}
		steps = append(steps, step{verb + " ROLE " + role.name, verb + " ROLE " + pq.QuoteIdentifier(role.name) +
			" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT" + password})
	}
	if err := runSteps(ctx, db, steps, l); err != nil {
		return err
	}
	// Neither role may hold the other, nor any role at all: a membership would carry the rights across.
	steps = nil
	rows, err := db.QueryContext(ctx, `SELECT format('REVOKE %I FROM %I', g.rolname, m.rolname)
  FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid JOIN pg_roles m ON m.oid = a.member
 WHERE m.rolname IN ($1, $2)`, r.Migrator, r.Runtime)
	if err != nil {
		return err
	}
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			rows.Close()
			return err
		}
		steps = append(steps, step{q, q})
	}
	rows.Close()
	steps = append(steps,
		step{"schema public: no CREATE for PUBLIC", "REVOKE CREATE ON SCHEMA public FROM PUBLIC"},
		step{"schema public: the migrator creates", "GRANT USAGE, CREATE ON SCHEMA public TO " + m},
		step{"schema public: the runtime role uses", "REVOKE ALL ON SCHEMA public FROM " + rt + "; GRANT USAGE ON SCHEMA public TO " + rt},
	)
	views, owners, err := ownerSteps(ctx, db, r.Migrator)
	if err != nil {
		return err
	}
	steps = append(steps, owners...)
	if err := runSteps(ctx, db, steps, l); err != nil {
		return err
	}
	if err := runSteps(ctx, db, views, l); err != nil {
		return err
	}
	steps, err = runtimeGrantSteps(ctx, db, r)
	if err != nil {
		return err
	}
	steps = append(steps,
		step{"later tables", "ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public REVOKE ALL ON TABLES FROM " + rt +
			"; ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO " + rt},
		step{"later sequences", "ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public REVOKE ALL ON SEQUENCES FROM " + rt +
			"; ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO " + rt},
	)
	return runSteps(ctx, db, steps, l)
}

// runtimeGrantSteps gives the runtime role, on every relation of public: rows of tables (the history: read only),
// read of views, use of sequences; each first cleared, so no grant option or other right survives.
func runtimeGrantSteps(ctx context.Context, db *sql.DB, r Roles) ([]step, error) {
	rt := pq.QuoteIdentifier(r.Runtime)
	rows, err := db.QueryContext(ctx, `SELECT c.oid::regclass::text, c.relkind, c.oid = to_regclass($1)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S','f')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
 ORDER BY 1`, historyTable)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var steps []step
	for rows.Next() {
		var name, kind string
		var hist bool
		if err := rows.Scan(&name, &kind, &hist); err != nil {
			return nil, err
		}
		obj, grant := "TABLE", "SELECT, INSERT, UPDATE, DELETE"
		switch {
		case kind == "S":
			obj, grant = "SEQUENCE", "USAGE, SELECT, UPDATE"
		case kind == "v" || kind == "m":
			grant = "SELECT" // a view acts with its owner's rights: writing through one could reach the history
		case hist:
			grant = "SELECT"
		}
		steps = append(steps, step{"grants on " + name, fmt.Sprintf("REVOKE ALL ON %s %s FROM %s; GRANT %s ON %s %s TO %s", obj, name, rt, grant, obj, name, rt)})
	}
	return steps, rows.Err()
}

// GrantRuntime sets the runtime role's rights on every relation of public again (runtimeGrantSteps). schemamigrate
// runs it after each apply once the roles exist, so a view or table a migration adds gets exactly these rights, not
// the wider default ones.
func GrantRuntime(ctx context.Context, db *sql.DB, r Roles, l Locking) error {
	steps, err := runtimeGrantSteps(ctx, db, r)
	if err != nil {
		return err
	}
	return runSteps(ctx, db, steps, l)
}

// RemoveRoles is the way back of SetupRoles: it gives every object of public back to the superuser it runs as, one object
// at a time under the same lock rule, then drops what the two roles still hold (grants, default privileges) and the
// roles. The order matters: REASSIGN/ALTER OWNER first, DROP OWNED second (the migrator's rights on schema public and
// its default privileges would otherwise keep DROP ROLE from running), DROP ROLE last.
func RemoveRoles(ctx context.Context, db *sql.DB, r Roles, l Locking) error {
	super, err := isSuperuser(ctx, db)
	if err != nil {
		return err
	}
	if !super {
		return errors.New("role removal runs as a superuser")
	}
	var me string
	if err := db.QueryRowContext(ctx, "SELECT session_user").Scan(&me); err != nil {
		return err
	}
	views, owners, err := ownerSteps(ctx, db, me)
	if err != nil {
		return err
	}
	if err := runSteps(ctx, db, views, l); err != nil {
		return err
	}
	if err := runSteps(ctx, db, owners, l); err != nil {
		return err
	}
	var steps []step
	for _, role := range []string{r.Migrator, r.Runtime} {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role).Scan(&exists); err != nil {
			return err
		}
		if exists {
			q := pq.QuoteIdentifier(role)
			steps = append(steps, step{"reassign " + role, "REASSIGN OWNED BY " + q + " TO " + pq.QuoteIdentifier(me)},
				step{"drop owned " + role, "DROP OWNED BY " + q})
		}
	}
	if err := runSteps(ctx, db, steps, l); err != nil {
		return err
	}
	steps = nil
	for _, role := range []string{r.Runtime, r.Migrator} {
		steps = append(steps, step{"drop role " + role, "DROP ROLE IF EXISTS " + pq.QuoteIdentifier(role)})
	}
	return runSteps(ctx, db, steps, l)
}

// ErrNotMigrator is the refusal of a login that may not change the schema.
var ErrNotMigrator = errors.New("this login may not apply the schema")

// ErrSetupIncomplete is the refusal to apply while the migrator role exists but does not own every object of public:
// a role setup or removal that stopped half way. A migration would fail on the first object it does not own.
var ErrSetupIncomplete = errors.New("role setup incomplete")

// setUpHere reports whether role setup has been run on this database: the migrator owns at least one object of public.
// A database it owns nothing in (new, or restored without the roles) is applied to by the superuser as itself, and
// set up after with -setup-roles.
func setUpHere(ctx context.Context, db *sql.DB, migrator string) (bool, error) {
	var owns bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND pg_get_userbyid(c.relowner) = $1)`, migrator).Scan(&owns)
	return owns, err
}

func checkComplete(ctx context.Context, db *sql.DB, migrator string) error {
	views, others, err := ownerSteps(ctx, db, migrator)
	if err != nil {
		return err
	}
	if n := len(views) + len(others); n > 0 {
		first := append(others, views...)[0].what
		return fmt.Errorf("%w: %d objects of public are not owned by %s (first: %s); re-run schemamigrate -setup-roles as the superuser (or finish -remove-roles), then apply", ErrSetupIncomplete, n, migrator, first)
	}
	return nil
}

// ErrUndeclaredRight is the refusal to apply while one of the two roles holds a right that role setup never gives and
// always clears: a membership in another role, or, for the runtime role, CREATE on schema public (its own or PUBLIC's).
// Both reach past the grants that every apply puts back, and only a superuser can take them away (T-47).
var ErrUndeclaredRight = errors.New("a role holds a right nobody declared")

func checkNoUndeclaredRight(ctx context.Context, db *sql.DB, r Roles) error {
	var found []string
	err := db.QueryRowContext(ctx, `SELECT array(
  SELECT format('%s is a member of %s', m.rolname, g.rolname)
    FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid JOIN pg_roles m ON m.oid = a.member WHERE m.rolname IN ($1, $2)
  UNION SELECT format('%s may CREATE in schema public', rolname) FROM pg_roles WHERE rolname = $2 AND has_schema_privilege(oid, 'public', 'CREATE')
  ORDER BY 1)`, r.Migrator, r.Runtime).Scan(pq.Array(&found))
	if err != nil {
		return err
	}
	if len(found) > 0 {
		return fmt.Errorf("%w: %s; re-run schemamigrate -setup-roles as the superuser, which clears it, then apply", ErrUndeclaredRight, strings.Join(found, "; "))
	}
	return nil
}

// explicitMember reports whether the current login holds role through granted memberships. pg_has_role is true for any
// role and any superuser; this is not.
const explicitMember = `WITH RECURSIVE held(oid) AS (
  SELECT oid FROM pg_roles WHERE rolname = current_user
  UNION SELECT a.roleid FROM pg_auth_members a JOIN held ON a.member = held.oid)
SELECT EXISTS (SELECT 1 FROM held JOIN pg_roles r ON r.oid = held.oid WHERE r.rolname = $1)`

// CheckMigrator decides, before anything is written, whether the login may apply the schema. It refuses by name the
// runtime role and any login that holds it; admits a superuser (today's migrator, and the way back) and reports with
// actAs the migrator role to act as when that role exists; and otherwise admits only the owner (or a member of the
// owner) of certen_schema_history, or, before the history exists, a login with CREATE on schema public.
func CheckMigrator(ctx context.Context, db *sql.DB, r Roles) (user, actAs string, err error) {
	var super, runtime, migratorExists bool
	err = db.QueryRowContext(ctx, `SELECT current_user, r.rolsuper, (`+explicitMember+`),
       EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $2)
  FROM pg_roles r WHERE r.rolname = current_user`, r.Runtime, r.Migrator).Scan(&user, &super, &runtime, &migratorExists)
	if err != nil {
		return "", "", err
	}
	if r.Runtime != "" && (runtime || user == r.Runtime) {
		return user, "", fmt.Errorf("%w: %s is the runtime login (role %s), which has rows only; use the migrator's login", ErrNotMigrator, user, r.Runtime)
	}
	here := false
	if migratorExists && r.Migrator != "" && (super || user == r.Migrator) {
		if here, err = setUpHere(ctx, db, r.Migrator); err != nil {
			return user, "", err
		}
		if here || user == r.Migrator {
			if err := checkComplete(ctx, db, r.Migrator); err != nil {
				return user, "", err
			}
			if err := checkNoUndeclaredRight(ctx, db, r); err != nil {
				return user, "", err
			}
		}
	}
	if super {
		if here && user != r.Migrator {
			return user, r.Migrator, nil
		}
		return user, "", nil
	}
	var owner sql.NullString
	var member bool
	err = db.QueryRowContext(ctx, `SELECT pg_get_userbyid(c.relowner), pg_has_role(current_user, c.relowner, 'MEMBER')
  FROM pg_class c WHERE c.oid = to_regclass($1)`, historyTable).Scan(&owner, &member)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var create bool
		if err := db.QueryRowContext(ctx, "SELECT has_schema_privilege(current_user, 'public', 'CREATE')").Scan(&create); err != nil {
			return user, "", err
		}
		if !create {
			return user, "", fmt.Errorf("%w: %s has no CREATE on schema public", ErrNotMigrator, user)
		}
		return user, "", nil
	case err != nil:
		return user, "", err
	case !member:
		return user, "", fmt.Errorf("%w: %s does not own the schema (certen_schema_history belongs to %s)", ErrNotMigrator, user, owner.String)
	}
	return user, "", nil
}

// withRole returns dsn with the startup option that makes every connection act as role (SET ROLE), so a pool cannot
// lose it.
func withRole(dsn, role string) (string, error) {
	opt := "-c role=" + role
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", errors.New("the database URL cannot be read")
		}
		q := u.Query()
		if o := q.Get("options"); o != "" {
			opt = o + " " + opt
		}
		q.Set("options", opt)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return dsn + " options='" + strings.ReplaceAll(opt, "'", `\'`) + "'", nil
}

// OpenMigrator opens the handle schemamigrate applies through: the login itself, or, for a superuser once the migrator
// role exists, the same login acting as the migrator, checked again as that role.
func OpenMigrator(ctx context.Context, db *sql.DB, dsn string, r Roles) (*sql.DB, string, error) {
	user, actAs, err := CheckMigrator(ctx, db, r)
	if err != nil || actAs == "" {
		return db, user, err
	}
	as, err := withRole(dsn, actAs)
	if err != nil {
		return nil, user, err
	}
	m, err := pgopen.Open("DATABASE_URL", as)
	if err != nil {
		return nil, user, err
	}
	var cur string
	if err := m.QueryRowContext(ctx, "SELECT current_user").Scan(&cur); err != nil {
		m.Close()
		return nil, user, fmt.Errorf("acting as %s: %w", actAs, err)
	}
	if cur != actAs {
		m.Close()
		return nil, user, fmt.Errorf("acting as %s did not take: current_user is %s", actAs, cur)
	}
	if _, _, err := CheckMigrator(ctx, m, r); err != nil {
		m.Close()
		return nil, user, err
	}
	return m, user + " acting as " + actAs, nil
}
