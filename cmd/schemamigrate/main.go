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

	if *verifyOnly {
		if err := runner.Verify(ctx, required); err != nil {
			log.Fatalf("schema does NOT satisfy catalog version %s: %v", required, err)
		}
		log.Printf("schema satisfies catalog version %s", required)
		return
	}

	log.Printf("applying catalog through %s", required)
	if err := runner.Up(ctx, *appliedBy); err != nil {
		log.Fatalf("migration failed: %v", err)
	}
	if err := runner.Verify(ctx, required); err != nil {
		log.Fatalf("migration reported success but verification failed: %v", err)
	}
	log.Printf("schema now satisfies catalog version %s", required)
}
