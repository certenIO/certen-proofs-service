package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"
)

// The database roles of certen_proofs (VR C14 WP3 review 2):
//   - the migrator owns every object of schema public and is the only login schemamigrate accepts (beside a superuser,
//     which is the migrator until the owner switches the logins);
//   - the runtime role, for the validators and the proofs API, may read and change rows of every table and use the
//     sequences, and may not create, alter, drop or truncate anything.
const (
	DefaultMigratorRole = "certen_migrator"
	DefaultRuntimeRole  = "certen_runtime"
)

// Roles names the two roles; tests use their own names.
type Roles struct{ Migrator, Runtime string }

// SetupRoles creates or updates the two login roles, makes the migrator the owner of every object of schema public (the
// objects an extension owns excepted), and grants the runtime role rows only, now and for every object the migrator makes
// later. It runs once, as a superuser, and may run again: each step is idempotent. The passwords are set as given.
func SetupRoles(ctx context.Context, db *sql.DB, r Roles, migratorPassword, runtimePassword string) error {
	if r.Migrator == "" || r.Runtime == "" || r.Migrator == r.Runtime {
		return errors.New("two different role names are required")
	}
	if len(migratorPassword) < 24 || len(runtimePassword) < 24 || migratorPassword == runtimePassword {
		return errors.New("two different passwords of at least 24 characters are required")
	}
	var super bool
	if err := db.QueryRowContext(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super); err != nil {
		return err
	}
	if !super {
		return errors.New("role setup runs as a superuser")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	exec := func(q string, args ...any) error {
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("%s: %w", strings.SplitN(q, " ", 4)[:3], err)
		}
		return nil
	}
	m, rt := pq.QuoteIdentifier(r.Migrator), pq.QuoteIdentifier(r.Runtime)
	for _, role := range []struct{ name, pass string }{{r.Migrator, migratorPassword}, {r.Runtime, runtimePassword}} {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role.name).Scan(&exists); err != nil {
			return err
		}
		verb := "CREATE"
		if exists {
			verb = "ALTER"
		}
		if err := exec(verb + " ROLE " + pq.QuoteIdentifier(role.name) + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD " + pq.QuoteLiteral(role.pass)); err != nil {
			return err
		}
	}
	if err := exec("REVOKE CREATE ON SCHEMA public FROM PUBLIC"); err != nil {
		return err
	}
	if err := exec("GRANT USAGE, CREATE ON SCHEMA public TO " + m); err != nil {
		return err
	}
	// Every object of public, except those an extension owns and the sequences a column owns (they follow their table).
	rows, err := tx.QueryContext(ctx, `
SELECT format('ALTER %s %s OWNER TO %I', CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE'
       WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END, c.oid::regclass, $1::text)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S','f')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
   AND NOT (c.relkind = 'S' AND EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                                         AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a','i')))
UNION ALL
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, $1::text)
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public' AND p.prokind IN ('f','p')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
UNION ALL
SELECT format('ALTER %s %s OWNER TO %I', CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, t.oid::regtype, $1::text)
  FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
 WHERE n.nspname = 'public' AND t.typtype IN ('e','d','r','m') AND t.typrelid = 0
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')`, r.Migrator)
	if err != nil {
		return err
	}
	var alters []string
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			rows.Close()
			return err
		}
		alters = append(alters, q)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, q := range alters {
		if err := exec(q); err != nil {
			return err
		}
	}
	for _, q := range []string{
		"GRANT USAGE ON SCHEMA public TO " + rt,
		"REVOKE CREATE ON SCHEMA public FROM " + rt,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + rt,
		"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO " + rt,
		"ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO " + rt,
		"ALTER DEFAULT PRIVILEGES FOR ROLE " + m + " IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO " + rt,
	} {
		if err := exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ErrNotMigrator is the refusal of a login that may not change the schema.
var ErrNotMigrator = errors.New("this login may not apply the schema")

// CheckMigrator refuses, before anything is written, a login that cannot own the schema: one that is not a superuser and
// is not (a member of) the owner of certen_schema_history, or, on a database without history, one without CREATE on
// schema public. A member of the runtime role is refused by name, superuser or not: the API and validator login never
// migrates. It returns the login's name.
func CheckMigrator(ctx context.Context, db *sql.DB, runtimeRole string) (string, error) {
	var user string
	var super, runtime bool
	err := db.QueryRowContext(ctx, `SELECT current_user, r.rolsuper,
       EXISTS (SELECT 1 FROM pg_roles rt WHERE rt.rolname = $1 AND pg_has_role(current_user, rt.oid, 'MEMBER'))
  FROM pg_roles r WHERE r.rolname = current_user`, runtimeRole).Scan(&user, &super, &runtime)
	if err != nil {
		return "", err
	}
	if runtime && runtimeRole != "" {
		return user, fmt.Errorf("%w: %s is the runtime login (role %s), which has rows only; use the migrator's login", ErrNotMigrator, user, runtimeRole)
	}
	if super {
		return user, nil
	}
	var owner sql.NullString
	var member bool
	err = db.QueryRowContext(ctx, `SELECT pg_get_userbyid(c.relowner), pg_has_role(current_user, c.relowner, 'MEMBER')
  FROM pg_class c WHERE c.oid = to_regclass('public.certen_schema_history')`).Scan(&owner, &member)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var create bool
		if err := db.QueryRowContext(ctx, "SELECT has_schema_privilege(current_user, 'public', 'CREATE')").Scan(&create); err != nil {
			return user, err
		}
		if !create {
			return user, fmt.Errorf("%w: %s has no CREATE on schema public", ErrNotMigrator, user)
		}
		return user, nil
	case err != nil:
		return user, err
	case !member:
		return user, fmt.Errorf("%w: %s does not own the schema (certen_schema_history belongs to %s)", ErrNotMigrator, user, owner.String)
	}
	return user, nil
}
