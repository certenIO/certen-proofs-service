// schemamigrate applies the shared schema catalog (lift/db/migrations) to a database, once, and exits.
//
// The catalog used to be applied by the validators, and this service refused to start without them. It is owned here now
// (VR C14 WP3), with the same files, order and checksums: the runner writes each history row with the SHA-256 of the
// file, so a database the validators migrated and one this command migrated cannot be told apart. The validators keep a
// copy of the catalog (certen-validator db/migrations, checked against this one by owner_test.go) and only verify it.
// A new migration is added here first, applied by this command, and copied to the validator after.
//
//	DATABASE_URL=... schemamigrate            # apply pending migrations
//	DATABASE_URL=... schemamigrate -verify    # report the gap, change nothing
//	DATABASE_URL=... schemamigrate -outcome   # the outcome worker's own database: its tables, or those it lacks
//	DATABASE_URL=... schemamigrate -identity  # the database of IDENTITY_DATABASE_URL: its two tables, when it has none
//
// The outcome worker keeps its state in a database of its own (C07 DESIGN.md 3.0), which is no part of the catalog.
//
//	DATABASE_URL=<superuser> CERTEN_MIGRATOR_PASSWORD=... CERTEN_RUNTIME_PASSWORD=... schemamigrate -setup-roles
//	                                          # once, after the first apply: the migrator and runtime roles (roles.go)
//	DATABASE_URL=<superuser> schemamigrate -remove-roles   # the way back: objects to the superuser, roles dropped
//
// Applying refuses, before it writes, the runtime login by name and any login that does not own the schema; a superuser
// is admitted and, once the migrator role exists, acts as it (CheckMigrator, OpenMigrator). Role steps hold one object's
// lock at a time, each under -lock-timeout, and try again until -lock-deadline.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"

	_ "github.com/lib/pq"

	schema "github.com/certen/proofs-service/lift/db"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func main() {
	verifyOnly := flag.Bool("verify", false, "report whether the schema satisfies this catalog; write nothing")
	appliedBy := flag.String("applied-by", "schemamigrate", "recorded in certen_schema_history.applied_by")
	outcome := flag.Bool("outcome", false, "DATABASE_URL is the outcome worker's own database: give it the tables of pkg/outcome/store/schema.sql that it lacks, and change no row")
	users := flag.Bool("identity", false, "DATABASE_URL is the database of IDENTITY_DATABASE_URL: give it the two tables of pkg/identity/schema.sql, and change nothing when it has them")
	setupRoles := flag.Bool("setup-roles", false, "as a superuser: create the migrator and runtime roles, give the migrator every object, grant the runtime role rows only")
	migratorRole := flag.String("migrator-role", DefaultMigratorRole, "the role that owns the schema")
	runtimeRole := flag.String("runtime-role", DefaultRuntimeRole, "the role the validators and the API log in as; it never migrates")
	removeRoles := flag.Bool("remove-roles", false, "as a superuser: give every object of public back to this login and drop both roles")
	lockTimeout := flag.Duration("lock-timeout", DefaultLocking.LockTimeout, "the longest a role step waits for one object's lock (and so holds others up)")
	lockDeadline := flag.Duration("lock-deadline", DefaultLocking.Deadline, "how long role steps keep trying objects that are locked by longer transactions")
	flag.Parse()

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("opening database: %v", err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		log.Fatalf("connecting to database: %v", err)
	}

	if *users {
		if *setupRoles || *removeRoles || *verifyOnly || *outcome {
			log.Fatal("-identity stands alone: the proof service checks these tables when it starts")
		}
		if err := identity.Migrate(context.Background(), db); err != nil {
			log.Fatalf("the tables of the proven identities: %v", err)
		}
		log.Print("the database has the tables of the proven identities")
		return
	}

	if *outcome {
		if *setupRoles || *removeRoles {
			log.Fatal("-outcome is the worker's own database: it has no part in -setup-roles or -remove-roles")
		}
		if *verifyOnly {
			log.Fatal("-outcome has nothing to verify: outcome-worker checks its tables when it starts")
		}
		if err := store.Migrate(context.Background(), db); err != nil {
			log.Fatalf("the outcome worker's tables: %v", err)
		}
		log.Print("the outcome worker's database has all its tables")
		return
	}

	required, err := schema.LatestVersion()
	if err != nil {
		log.Fatalf("loading catalog: %v", err)
	}
	runner := schema.Runner{DB: db}
	ctx := context.Background()

	roles := Roles{Migrator: *migratorRole, Runtime: *runtimeRole}
	locking := DefaultLocking
	locking.LockTimeout, locking.Deadline, locking.Log = *lockTimeout, *lockDeadline, log.Printf
	if *setupRoles {
		err := SetupRoles(ctx, db, roles, os.Getenv("CERTEN_MIGRATOR_PASSWORD"), os.Getenv("CERTEN_RUNTIME_PASSWORD"), locking)
		if err != nil {
			log.Fatalf("role setup failed: %v", err)
		}
		log.Printf("roles %s (owns schema public) and %s (rows only; history read-only) are set up", *migratorRole, *runtimeRole)
		return
	}
	if *removeRoles {
		if err := RemoveRoles(ctx, db, roles, locking); err != nil {
			log.Fatalf("role removal failed: %v", err)
		}
		log.Printf("roles %s and %s are removed; this login owns schema public's objects again", *migratorRole, *runtimeRole)
		return
	}

	if *verifyOnly {
		if err := runner.Verify(ctx, required); err != nil {
			log.Fatalf("schema does NOT satisfy catalog version %s: %v", required, err)
		}
		log.Printf("schema satisfies catalog version %s", required)
		return
	}

	mdb, user, err := OpenMigrator(ctx, db, dsn, roles)
	if err != nil {
		log.Fatalf("refusing to migrate: %v", err)
	}
	if mdb != db {
		defer mdb.Close()
	}
	log.Printf("applying catalog through %s as %s", required, user)
	if err := (schema.Runner{DB: mdb}).Up(ctx, *appliedBy); err != nil {
		log.Fatalf("migration failed: %v", err)
	}
	if err := runner.Verify(ctx, required); err != nil {
		log.Fatalf("migration reported success but verification failed: %v", err)
	}
	var asMigrator, runtimeExists bool
	if err := mdb.QueryRowContext(ctx, "SELECT current_user = $1, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $2)", roles.Migrator, roles.Runtime).Scan(&asMigrator, &runtimeExists); err != nil {
		log.Fatalf("reading the roles: %v", err)
	}
	// The runtime role's rights are declared state: a migration changes them, never a hand-made GRANT or REVOKE, and
	// every apply restores them (runtimeGrantSteps), with or without a pending migration.
	if asMigrator && runtimeExists {
		if err := GrantRuntime(ctx, mdb, roles, locking); err != nil {
			log.Fatalf("setting %s's rights on the new schema: %v", roles.Runtime, err)
		}
		log.Printf("%s's rights set on every relation of public (declared grants restored)", roles.Runtime)
	} else if runtimeExists {
		log.Printf("roles %s and %s exist on this server but are not set up in this database: run schemamigrate -setup-roles here (passwords may be left out)", roles.Migrator, roles.Runtime)
	}
	log.Printf("schema now satisfies catalog version %s", required)
}
