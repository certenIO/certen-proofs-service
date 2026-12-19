package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/database"
)

// What this command applies must be what the service demands at start, byte for byte, or a fresh database never serves.
func TestTheCatalogHoldsEveryMigrationTheServiceRequires(t *testing.T) {
	files, err := filepath.Glob("../../lift/db/migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no catalog: %v", err)
	}
	have := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		have[strings.SplitN(filepath.Base(f), "_", 2)[0]] = hex.EncodeToString(sum[:])
	}
	for _, want := range database.RequiredSchema {
		if have[want.Version] != want.SHA256 {
			t.Errorf("migration %s: the catalog has %q, the service requires %s", want.Version, have[want.Version], want.SHA256)
		}
	}
}
