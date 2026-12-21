package schema

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
)

// Preview 2026-12-06: the validators refused a Midnight kernel payload paying a contract (MN-2.2) and one naming the
// draft 1 kernel (MN-5), but 00032 admitted only derivation rules as a refusal's reason, so the refusal was retried
// and never recorded. 00033 admits the Midnight kernel's rules and still nothing that is not a rule.
func TestMigration00033RecordsAMidnightRefusal(t *testing.T) {
	conn := os.Getenv("CERTEN_TEST_DB")
	if conn == "" {
		t.Fatal("CERTEN_TEST_DB is required: a skipped gate is not a green gate")
	}
	withThrowawayDatabase(t, conn, func(db *sql.DB) {
		ctx := context.Background()
		all, err := Migrations()
		if err != nil {
			t.Fatal(err)
		}
		var before []Migration
		for _, m := range all {
			if m.Version < "00033" {
				before = append(before, m)
			}
		}
		if err := (Runner{DB: db, catalog: before}).Up(ctx, "before-00033"); err != nil {
			t.Fatalf("migrate to 00032: %v", err)
		}
		n := byte(0)
		refuse := func(reason string) error {
			n++
			tx := append([]byte{n}, make([]byte, 31)...)
			_, err := db.ExecContext(ctx, `INSERT INTO kernel_intent_legs (tx_hash, leg_index, principal, state, reason)
				VALUES ($1, 0, 'acc://certen-kernel-t1.acme/intents', 'refused', $2)`, tx, reason)
			return err
		}
		const mn = "kernel_rule:MN-2.2: midnight: an unshielded payment to a contract cannot execute on Midnight"
		if err := refuse(mn); err == nil || !strings.Contains(err.Error(), "kernel_intent_legs_refused_reason_is_rule") {
			t.Fatalf("before 00033 a Midnight refusal was not refused by the rule check: %v", err)
		}
		if err := refuse("kernel_rule:D-7: a"); err != nil {
			t.Fatalf("before 00033 a derivation refusal: %v", err)
		}

		if err := (Runner{DB: db}).Up(ctx, "00033"); err != nil {
			t.Fatalf("migrate 00033: %v", err)
		}
		for _, ok := range []string{mn, "kernel_rule:MN-5: midnight: not a genuine CERTEN account: it is upgradable", "kernel_rule:D-4: derivation: ill-formed index"} {
			if err := refuse(ok); err != nil {
				t.Fatalf("%q: %v", ok, err)
			}
		}
		for _, bad := range []string{"MN-2.2: no prefix", "kernel_rule:X-1: unknown family", "kernel_rule:MNx", "refused"} {
			if err := refuse(bad); err == nil {
				t.Fatalf("%q was stored as a refusal's rule", bad)
			}
		}
	})
}
