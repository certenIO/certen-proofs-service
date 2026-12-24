// schemamigrate applies the shared schema catalog (lift/db/migrations) to a database, once, and exits.
//
// The catalog used to be applied by the validators, and this service refused to start without them. It lives here now,
// with the same files, order and checksums: the runner writes each history row with the SHA-256 of the file, so a
// database the validators migrated and one this command migrated cannot be told apart.
//
//	DATABASE_URL=... schemamigrate            # apply pending migrations
//	DATABASE_URL=... schemamigrate -verify    # report the gap, change nothing
//	DATABASE_URL=... schemamigrate -outcome   # the outcome worker's own database: its tables, or those it lacks
//
// The outcome worker keeps its state in a database of its own (C07 DESIGN.md 3.0), which is no part of the catalog.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"

	_ "github.com/lib/pq"

	schema "github.com/certen/proofs-service/lift/db"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

func main() {
	verifyOnly := flag.Bool("verify", false, "report whether the schema satisfies this catalog; write nothing")
	appliedBy := flag.String("applied-by", "schemamigrate", "recorded in certen_schema_history.applied_by")
	outcome := flag.Bool("outcome", false, "DATABASE_URL is the outcome worker's own database: give it the tables of pkg/outcome/store/schema.sql that it lacks, and change no row")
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

	if *outcome {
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
