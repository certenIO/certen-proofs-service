// Made by tools/lift from pkg/database/proof_records_repository_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package database

import (
	"testing"
)

func requireTestDB(t *testing.T) {
	t.Helper()
	if testDB == nil {
		t.Fatal("CERTEN_TEST_DB is required: this test runs against PostgreSQL (a skipped gate is not a green gate)")
	}
}
