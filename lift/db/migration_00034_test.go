package schema

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/kernel/outcome"
)

// 00034 keeps a recognized kernel intent until its legs are stored, so a restart cannot lose it (discovery resumes
// past its block). The repository's candidate statements run against the migrated table.
func TestMigration00034KeepsARecognizedIntentUntilItIsCertified(t *testing.T) {
	conn := os.Getenv("CERTEN_TEST_DB")
	if conn == "" {
		t.Fatal("CERTEN_TEST_DB is required: a skipped gate is not a green gate")
	}
	withThrowawayDatabase(t, conn, func(db *sql.DB) {
		ctx := context.Background()
		if err := (Runner{DB: db}).Up(ctx, "00034"); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		r := &outcome.Repository{DB: db}
		a, b := [32]byte{0xa1}, [32]byte{0xb2}
		for _, c := range []struct {
			tx [32]byte
			p  string
		}{{a, "acc://certen-kernel-t1.acme/intents"}, {b, "acc://certen-kernel-t1.acme/control"}, {a, "acc://other"}} {
			if err := r.SaveCandidate(ctx, c.tx, c.p); err != nil {
				t.Fatal(err)
			}
		}
		w, err := r.WaitingCandidates(ctx, 10)
		if err != nil || len(w) != 2 || w[0].TxHash != a || w[0].Principal != "acc://certen-kernel-t1.acme/intents" || w[1].TxHash != b {
			t.Fatalf("waiting %+v %v (a second save must change nothing)", w, err)
		}
		if err := r.CandidateCertified(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := r.CandidateCertified(ctx, a); err != nil {
			t.Fatal(err)
		}
		if w, err := r.WaitingCandidates(ctx, 10); err != nil || len(w) != 1 || w[0].TxHash != b {
			t.Fatalf("after certifying a: %+v %v", w, err)
		}
		// Saved again after it was certified (discovery replaying the block), it stays certified.
		if err := r.SaveCandidate(ctx, a, "acc://certen-kernel-t1.acme/intents"); err != nil {
			t.Fatal(err)
		}
		if w, _ := r.WaitingCandidates(ctx, 10); len(w) != 1 {
			t.Fatalf("a certified intent was made to wait again: %+v", w)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO kernel_intent_candidates (tx_hash, principal) VALUES ('\x01', 'x')`); err == nil {
			t.Fatal("a 1-byte transaction hash was stored")
		}
	})
}
