package schema

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
)

// C14-A4, the database half: the owner applies a migration that exists only in its own catalog, and a validator built on
// the catalog before it still starts (its verify-only check accepts history newer than it needs).
func TestTheOwnerAppliesAMigrationTheValidatorDoesNotHave(t *testing.T) {
	conn := os.Getenv("CERTEN_TEST_DB")
	if conn == "" {
		t.Fatal("CERTEN_TEST_DB is required: this test runs against PostgreSQL (a skipped gate is not a green gate)")
	}
	base, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	latest := base[len(base)-1]
	probeSQL := []byte("-- C14-A4 probe: exists only in the owner's catalog.\nCREATE TABLE c14_a4_probe (id bigint PRIMARY KEY, note text NOT NULL);\n")
	probe := Migration{Version: "99999", Name: "99999_c14_a4_probe.sql", SQL: probeSQL, SHA256: sha256.Sum256(probeSQL)}
	if err := Lint(probe); err != nil {
		t.Fatalf("the probe migration is not lint-clean: %v", err)
	}
	owner := append(append([]Migration{}, base...), probe)

	withThrowawayDatabase(t, conn, func(db *sql.DB) {
		ctx := context.Background()
		if err := (Runner{DB: db}).Up(ctx, "validator-era"); err != nil {
			t.Fatalf("bring the database to %s: %v", latest.Version, err)
		}
		if err := (Runner{DB: db, catalog: owner}).Up(ctx, "proofs-service"); err != nil {
			t.Fatalf("the owner could not apply its new migration: %v", err)
		}
		var sum, by string
		if err := db.QueryRow("SELECT sha256, applied_by FROM public.certen_schema_history WHERE version = '99999'").Scan(&sum, &by); err != nil {
			t.Fatalf("no history row for the new migration: %v", err)
		}
		if sum != hex.EncodeToString(probe.SHA256[:]) || by != "proofs-service" {
			t.Fatalf("history row: sha256 %s by %s", sum, by)
		}
		if _, err := db.Exec("INSERT INTO c14_a4_probe (id, note) VALUES (1, 'applied by the owner')"); err != nil {
			t.Fatalf("the new table is not there: %v", err)
		}
		if err := (Runner{DB: db, catalog: owner}).Verify(ctx, ""); err != nil {
			t.Fatalf("the owner's own verify: %v", err)
		}
		// The validator's start check: its catalog stops at the latest file it has.
		if err := (Runner{DB: db}).Verify(ctx, latest.Version); err != nil {
			t.Fatalf("a validator on the catalog through %s would refuse the owner's newer schema: %v", latest.Version, err)
		}
		// The near miss: a validator that knew 99999 refuses a database the owner has not yet brought there.
		if _, err := db.Exec("DELETE FROM public.certen_schema_history WHERE version = '99999'"); err != nil {
			t.Fatal(err)
		}
		if err := (Runner{DB: db, catalog: owner}).Verify(ctx, "99999"); err == nil {
			t.Fatal("a schema without 99999 satisfied a catalog that needs it")
		}
	})
}
