package schema

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
)

// TestRunnerDatabaseGates exercises the stateful migration guarantees against PostgreSQL. It creates
// throwaway databases rather than truncating CERTEN_TEST_DB, so it can coexist with the repository suites.
// CI must provide a database URL; local unit-test runs remain usable without Docker.
func TestRunnerDatabaseGates(t *testing.T) {
	conn := os.Getenv("CERTEN_TEST_DB")
	if conn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI")
		}
		t.Fatal("CERTEN_TEST_DB is required: this test runs against PostgreSQL (a skipped gate is not a green gate)")
	}

	t.Run("fresh install", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			runner := Runner{DB: db}
			if err := runner.Up(context.Background(), "test-suite"); err != nil {
				t.Fatalf("migrate up: %v", err)
			}
			if err := runner.Verify(context.Background(), ""); err != nil {
				t.Fatalf("verify fresh schema: %v", err)
			}
			want, err := runner.ApprovedFingerprint(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got, err := runner.Fingerprint(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("fresh fingerprint = %s, want %s", got, want)
			}
			assertHistoryRows(t, db, migrationCount(t))
		})
	})

	// T-44. The major is the server's, read by two routes; the approved fingerprint and the adoption baseline are chosen by it,
	// and a major nobody reviewed is refused by name.
	t.Run("server major", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			runner := Runner{DB: db}
			major, err := runner.ServerMajor(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var version string
			if err := db.QueryRow("SHOW server_version").Scan(&version); err != nil {
				t.Fatal(err)
			}
			if leading, _, _ := strings.Cut(version, "."); leading != fmt.Sprint(major) {
				t.Fatalf("server major %d, but the server says version %q", major, version)
			}
			approved, err := runner.ApprovedFingerprint(context.Background())
			switch major {
			case 15, 16:
				if want, werr := ApprovedFingerprint(major); err != nil || werr != nil || approved != want {
					t.Fatalf("PostgreSQL %d: approved %q, %v; want %q, %v", major, approved, err, want, werr)
				}
			default:
				if !errors.Is(err, ErrUnknownServerMajor) || approved != "" || !strings.Contains(err.Error(), fmt.Sprintf("PostgreSQL major %d", major)) {
					t.Fatalf("PostgreSQL %d: approved %q, %v; want ErrUnknownServerMajor naming the major", major, approved, err)
				}
				t.Logf("PostgreSQL %d refused by name: %v", major, err)
			}
			baseline, err := runner.BaselineFingerprint(context.Background())
			if major == 15 {
				if want, werr := BaselineFingerprint(15); err != nil || werr != nil || baseline != want {
					t.Fatalf("PostgreSQL 15: baseline %q, %v; want %q, %v", baseline, err, want, werr)
				}
			} else {
				if !errors.Is(err, ErrBaselineMajor) || baseline != "" || !strings.Contains(err.Error(), fmt.Sprintf("PostgreSQL major %d", major)) {
					t.Fatalf("PostgreSQL %d: baseline %q, %v; want ErrBaselineMajor naming the major", major, baseline, err)
				}
				t.Logf("adoption baseline on PostgreSQL %d refused by name: %v", major, err)
			}
		})
	})

	t.Run("adoption", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			runner := Runner{DB: db}
			if err := runner.Up(context.Background(), "fixture"); err != nil {
				t.Fatalf("build adoption fixture: %v", err)
			}
			if _, err := db.Exec("DROP TABLE public.certen_schema_history"); err != nil {
				t.Fatalf("remove fixture-only history: %v", err)
			}
			before, err := runner.Fingerprint(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			// The production baseline is restored from pg_dump by psql and is verified
			// independently in the production-copy gate. This fixture exercises the
			// runner's non-destructive adoption protocol using the exact catalog built
			// by the runner, rather than replaying a pg_dump through a database driver.
			if err := runner.AdoptionPreflight(context.Background(), before, before); err != nil {
				t.Fatalf("adoption dry run: %v", err)
			}
			if err := runner.Adopt(context.Background(), before, before, "test-suite"); err != nil {
				t.Fatalf("adopt: %v", err)
			}
			assertHistoryRows(t, db, 1)
			if err := runner.Verify(context.Background(), "00000"); err != nil {
				t.Fatalf("verify adopted baseline: %v", err)
			}
			after, err := runner.Fingerprint(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if after != before {
				t.Fatalf("adoption changed catalog fingerprint from %s to %s", before, after)
			}
		})
	})

	t.Run("seven concurrent migrators", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			var wg sync.WaitGroup
			errs := make(chan error, 7)
			for range 7 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs <- (Runner{DB: db}).Up(context.Background(), "test-suite")
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("concurrent migrate up: %v", err)
				}
			}
			assertHistoryRows(t, db, migrationCount(t))
			if err := (Runner{DB: db}).Verify(context.Background(), ""); err != nil {
				t.Fatalf("verify concurrent schema: %v", err)
			}
		})
	})

	// A migrator that holds the lock and keeps working - one long statement, or one statement after another - is waited
	// for however long it works, past LockTimeout: the timeout bounds a holder's idleness, not the wait. Under load the
	// first of seven migrators took longer than the fixed 15 s the wait used to allow, and a live migrator's peers were
	// refused.
	//
	// The holder takes the lock, works and releases it in ONE round trip, so it is never idle while it holds the lock -
	// not even when this test process is starved of CPU (a 50 ms client-side pause was measured at 3.3 s under load). A
	// holder that IS idle is the next subtest.
	t.Run("a migrator working longer than the lock timeout is waited for", func(t *testing.T) {
		for _, work := range []struct {
			name  string
			steps string
		}{
			{"one long statement", "SELECT pg_sleep(6)"},
			{"one statement after another", "SELECT pg_sleep(1); SELECT pg_sleep(1); SELECT pg_sleep(1); SELECT pg_sleep(1); " +
				"SELECT pg_sleep(1); SELECT pg_sleep(1)"},
		} {
			t.Run(work.name, func(t *testing.T) {
				withThrowawayDatabase(t, conn, func(db *sql.DB) {
					ctx := context.Background()
					holder, err := db.Conn(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer holder.Close()
					done := make(chan error, 1)
					go func() {
						_, err := holder.ExecContext(ctx, fmt.Sprintf("SELECT pg_advisory_lock(%d); %s; SELECT pg_advisory_unlock(%d)",
							advisoryLockID, work.steps, advisoryLockID))
						done <- err
					}()
					// Start waiting only once the holder has the lock.
					for held := false; !held; {
						if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
AND granted AND objsubid = 1 AND classid::bigint = $1 AND objid::bigint = $2)`,
							int64(uint64(advisoryLockID)>>32), int64(uint64(advisoryLockID)&0xffffffff)).Scan(&held); err != nil {
							t.Fatal(err)
						}
					}
					start := time.Now()
					const limit = 3 * time.Second
					if err := (Runner{DB: db, LockTimeout: limit}).Up(ctx, "test-suite"); err != nil {
						t.Fatalf("a migrator waiting behind a working holder was refused after %s: %v", time.Since(start), err)
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					if waited := time.Since(start); waited < limit {
						t.Fatalf("migrated after %s, before the holder released the lock", waited)
					}
					assertHistoryRows(t, db, migrationCount(t))
				})
			})
		}
	})

	t.Run("advisory lock timeout leaves no partial schema", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			lock, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if _, err := lock.ExecContext(ctx, "SELECT pg_advisory_lock($1)", advisoryLockID); err != nil {
				t.Fatal(err)
			}
			defer lock.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", advisoryLockID)

			err = (Runner{DB: db, LockTimeout: 150 * time.Millisecond}).Up(ctx, "test-suite")
			if err == nil || !strings.Contains(err.Error(), "advisory lock timed out") {
				t.Fatalf("locked migrate up error = %v, want advisory lock timeout", err)
			}
			var exists bool
			if err := db.QueryRow("SELECT to_regclass('public.certen_schema_history') IS NOT NULL").Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				t.Fatal("timed-out migration created schema history")
			}
		})
	})

	t.Run("a busy table is retried, then the file applies once", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			if err := (Runner{DB: db}).Up(ctx, "fixture"); err != nil {
				t.Fatalf("build fixture: %v", err)
			}
			release := holdTableLock(t, db, "anchor_batches")
			go func() { time.Sleep(300 * time.Millisecond); release() }()

			runner := probeRunner(t, db)
			runner.LockRetries, runner.RetryBackoff = 5, 50*time.Millisecond
			if err := runner.Up(ctx, "test-suite"); err != nil {
				t.Fatalf("migrate up with a briefly locked table: %v", err)
			}
			if !columnExists(t, db, "anchor_batches", "retry_probe") {
				t.Fatal("probe column missing after a successful retry")
			}
			assertHistoryRows(t, db, migrationCount(t)+1)
		})
	})

	t.Run("a lock that never clears fails cleanly with nothing applied", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			if err := (Runner{DB: db}).Up(ctx, "fixture"); err != nil {
				t.Fatalf("build fixture: %v", err)
			}
			release := holdTableLock(t, db, "anchor_batches")
			defer release()

			runner := probeRunner(t, db)
			runner.LockRetries, runner.RetryBackoff = 2, 20*time.Millisecond
			err := runner.Up(ctx, "test-suite")
			if err == nil || !isLockTimeout(err) || !strings.Contains(err.Error(), "gave up after 3 attempts") {
				t.Fatalf("locked migrate up error = %v, want a lock timeout after 3 attempts", err)
			}
			release()
			if columnExists(t, db, "anchor_batches", "retry_probe") {
				t.Fatal("a failed file left its column behind")
			}
			assertHistoryRows(t, db, migrationCount(t))
		})
	})

	t.Run("an edited applied file stops the run before anything new applies", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			if err := (Runner{DB: db}).Up(ctx, "fixture"); err != nil {
				t.Fatalf("build fixture: %v", err)
			}
			if _, err := db.Exec("UPDATE public.certen_schema_history SET sha256 = repeat('0', 64) WHERE version = '00001'"); err != nil {
				t.Fatal(err)
			}
			err := probeRunner(t, db).Up(ctx, "test-suite")
			if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
				t.Fatalf("migrate up error = %v, want checksum mismatch", err)
			}
			if columnExists(t, db, "anchor_batches", "retry_probe") {
				t.Fatal("a pending file applied despite a checksum mismatch")
			}
			if err := (Runner{DB: db}).Verify(ctx, ""); err == nil {
				t.Fatal("verify accepted an edited applied file")
			}
		})
	})

	t.Run("a missing lower version stops the run", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			if err := (Runner{DB: db}).Up(ctx, "fixture"); err != nil {
				t.Fatalf("build fixture: %v", err)
			}
			if _, err := db.Exec("DELETE FROM public.certen_schema_history WHERE version = '00001'"); err != nil {
				t.Fatal(err)
			}
			err := probeRunner(t, db).Up(ctx, "test-suite")
			if err == nil || !strings.Contains(err.Error(), "gap before migration") {
				t.Fatalf("migrate up error = %v, want a history gap", err)
			}
			if columnExists(t, db, "anchor_batches", "retry_probe") {
				t.Fatal("a pending file applied despite a history gap")
			}
		})
	})

	t.Run("an older binary accepts a newer schema", func(t *testing.T) {
		withThrowawayDatabase(t, conn, func(db *sql.DB) {
			ctx := context.Background()
			newer := probeRunner(t, db)
			if err := newer.Up(ctx, "newer-binary"); err != nil {
				t.Fatalf("newer binary migrate up: %v", err)
			}
			required, err := LatestVersion()
			if err != nil {
				t.Fatal(err)
			}
			if err := (Runner{DB: db}).Verify(ctx, required); err != nil {
				t.Fatalf("older binary rejected a schema one migration ahead of it: %v", err)
			}
			if err := (Runner{DB: db}).Up(ctx, "older-binary"); err != nil {
				t.Fatalf("older binary migrate up against a newer schema: %v", err)
			}
		})
	})
}

// probeRunner is the production catalog plus one additive file that alters a real table, so the gates
// above can watch a pending migration wait on, retry, or refuse to apply against production objects.
func probeRunner(t *testing.T, db *sql.DB) Runner {
	t.Helper()
	migrations, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	probeSQL := []byte("ALTER TABLE public.anchor_batches ADD COLUMN retry_probe integer;\n")
	probe := Migration{Version: "99990", Name: "99990_retry_probe.sql", SQL: probeSQL, SHA256: sha256.Sum256(probeSQL)}
	return Runner{DB: db, LockTimeout: 200 * time.Millisecond, catalog: append(migrations, probe)}
}

// holdTableLock takes ACCESS EXCLUSIVE on a table in an open transaction; the returned func releases it
// and is safe to call more than once.
func holdTableLock(t *testing.T, db *sql.DB, table string) func() {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("LOCK TABLE public." + pq.QuoteIdentifier(table) + " IN ACCESS EXCLUSIVE MODE"); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	var once sync.Once
	return func() { once.Do(func() { tx.Rollback() }) }
}

func columnExists(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	var exists bool
	err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)`, table, column).Scan(&exists)
	if err != nil {
		t.Fatal(err)
	}
	return exists
}

func withThrowawayDatabase(t *testing.T, conn string, test func(*sql.DB)) {
	t.Helper()
	ctx := context.Background()
	admin, err := sql.Open("postgres", conn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err := admin.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	dbName := fmt.Sprintf("certen_schema_test_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+pq.QuoteIdentifier(dbName)); err != nil {
		t.Fatalf("create throwaway database: %v", err)
	}
	defer func() {
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+pq.QuoteIdentifier(dbName)); err != nil {
			t.Errorf("drop throwaway database %s: %v", dbName, err)
		}
	}()

	target, err := databaseURLForName(conn, dbName)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("postgres", target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close throwaway database: %v", err)
		}
	}()
	test(db)
}

func databaseURLForName(conn, dbName string) (string, error) {
	u, err := url.Parse(conn)
	if err != nil {
		return "", err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", fmt.Errorf("CERTEN_TEST_DB must be a PostgreSQL URL")
	}
	u.Path = "/" + dbName
	u.RawPath = ""
	return u.String(), nil
}

func assertHistoryRows(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow("SELECT count(*) FROM public.certen_schema_history").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("schema history rows = %d, want %d", got, want)
	}
}

func migrationCount(t *testing.T) int {
	t.Helper()
	migrations, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	return len(migrations)
}
