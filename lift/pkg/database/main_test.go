// Made by tools/lift from pkg/database/proof_artifact_repository_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	schema "github.com/certen/proofs-service/lift/db"
	"github.com/certen/proofs-service/lift/internal/testdb"
)

// Test database connection string (use test database or skip)
var testDB *sql.DB

func TestMain(m *testing.M) {
	// The package's own database (RB3-F150). Without CERTEN_TEST_DB this used to exit 0 outside CI - the
	// whole package reported "ok" having run nothing.
	connStr, err := testdb.PackageURL("database")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	testDB, err = sql.Open("postgres", connStr)
	if err != nil {
		panic("Failed to connect to test database: " + err.Error())
	}
	if err := testDB.Ping(); err != nil {
		panic("Ping test database: " + err.Error())
	}
	if err := (schema.Runner{DB: testDB}).Up(context.Background(), "test-suite"); err != nil {
		panic("Migrate test database: " + err.Error())
	}

	// Run tests
	code := m.Run()

	// Cleanup
	testDB.Close()
	os.Exit(code)
}
