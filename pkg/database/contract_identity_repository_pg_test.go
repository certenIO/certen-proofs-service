//go:build pgtest

package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestGetContractIdentityReadsTheGreatestSeqAndTheTableRefusesAnOversizeContainer(t *testing.T) {
	db := finalityTestDB(t)
	var cur string
	if err := db.QueryRow("SELECT current_schema()").Scan(&cur); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(strings.ReplaceAll(normalizedLF(migrationSQL(t, "00031")), "public.", cur+".")); err != nil {
		t.Fatalf("migration 00031: %v", err)
	}
	repo := &ProofArtifactRepository{db: db}
	ctx := context.Background()
	pid := uuid.New()
	if row, err := repo.GetContractIdentity(ctx, pid); err != nil || row != nil {
		t.Fatalf("a proof without a container has no row: %v %v", row, err)
	}
	ins := func(seq int, ev []byte) {
		sum := sha256.Sum256(ev)
		if _, err := db.Exec("INSERT INTO proof_contract_identity (proof_id, seq, chain, block_number, block_hash, evidence, evidence_sha256, digest) VALUES ($1,$2,11155111,7,$3,$4,$5,$6)",
			pid, seq, bytes.Repeat([]byte{2}, 32), ev, sum[:], bytes.Repeat([]byte{byte(seq)}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	ins(1, []byte("first"))
	ins(2, []byte("second"))
	row, err := repo.GetContractIdentity(ctx, pid)
	if err != nil || row == nil || row.Seq != 2 || string(row.Evidence) != "second" || row.Chain != 11155111 || row.BlockNumber != 7 || len(row.Digest) != 32 || row.Digest[0] != 2 {
		t.Fatalf("the greatest seq is served: %+v %v", row, err)
	}
	// the table itself refuses a container over the bound (the same number as MaxContractIdentityBytes)
	if _, err := db.Exec("INSERT INTO proof_contract_identity (proof_id, seq, chain, block_number, block_hash, evidence, evidence_sha256, digest) VALUES ($1,3,1,1,$2,$3,$4,$4)",
		pid, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, int(MaxContractIdentityBytes)+1), make([]byte, 32)); err == nil {
		t.Fatal("the table must refuse evidence over MaxContractIdentityBytes")
	}
}
