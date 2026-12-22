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
//	DATABASE_URL=<superuser> CERTEN_MIGRATOR_PASSWORD=... CERTEN_RUNTIME_PASSWORD=... schemamigrate -setup-roles
//	                                          # once: the migrator and runtime roles (roles.go)
//
// Applying refuses, before it writes, a login that cannot own the schema, and the runtime login by name (CheckMigrator).
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"

	_ "github.com/lib/pq"

	schema "github.com/certen/proofs-service/lift/db"
)

func main() {
	verifyOnly := flag.Bool("verify", false, "report whether the schema satisfies this catalog; write nothing")
	appliedBy := flag.String("applied-by", "schemamigrate", "recorded in certen_schema_history.applied_by")
	setupRoles := flag.Bool("setup-roles", false, "as a superuser: create the migrator and runtime roles, give the migrator every object, grant the runtime role rows only")
	migratorRole := flag.String("migrator-role", DefaultMigratorRole, "the role that owns the schema")
	runtimeRole := flag.String("runtime-role", DefaultRuntimeRole, "the role the validators and the API log in as; it never migrates")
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

	required, err := schema.LatestVersion()
	if err != nil {
		log.Fatalf("loading catalog: %v", err)
	}
	runner := schema.Runner{DB: db}
	ctx := context.Background()

	if *setupRoles {
		err := SetupRoles(ctx, db, Roles{Migrator: *migratorRole, Runtime: *runtimeRole},
			os.Getenv("CERTEN_MIGRATOR_PASSWORD"), os.Getenv("CERTEN_RUNTIME_PASSWORD"))
		if err != nil {
			log.Fatalf("role setup failed: %v", err)
		}
		log.Printf("roles %s (owns schema public) and %s (rows only) are set up", *migratorRole, *runtimeRole)
		return
	}

	if *verifyOnly {
		if err := runner.Verify(ctx, required); err != nil {
			log.Fatalf("schema does NOT satisfy catalog version %s: %v", required, err)
		}
		log.Printf("schema satisfies catalog version %s", required)
		return
	}

	user, err := CheckMigrator(ctx, db, *runtimeRole)
	if err != nil {
		log.Fatalf("refusing to migrate: %v", err)
	}
	log.Printf("applying catalog through %s as %s", required, user)
	if err := runner.Up(ctx, *appliedBy); err != nil {
		log.Fatalf("migration failed: %v", err)
	}
	if err := runner.Verify(ctx, required); err != nil {
		log.Fatalf("migration reported success but verification failed: %v", err)
	}
	log.Printf("schema now satisfies catalog version %s", required)
}
