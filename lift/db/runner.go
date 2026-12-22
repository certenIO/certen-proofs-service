package schema

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

const advisoryLockID int64 = 0x4352544E5343484D // "CRTNSCHM"

const noTransactionMarker = "-- schema: no-transaction"

var parenthesizedArrayString = regexp.MustCompile(`\('((?:''|[^'])*)'\)`)

// catalogEntriesQuery describes only the application-owned public catalog. PostgreSQL's TOAST
// relations and the runner's own history table are implementation details, and operations backup tables
// are deliberately outside the adopted schema contract. Every clause which begins from a relation applies
// the same relation filter, so an ignored backup cannot leak back in through its indexes, constraints, or
// triggers.
const catalogEntriesQuery = `WITH app_relations AS (
 SELECT c.oid, c.relname, c.relkind
 FROM pg_class c
 JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public'
   AND c.relkind IN ('r','p','v','m')
   AND c.relname !~ '_backup_[0-9]{8}$'
	 AND c.relname <> 'certen_schema_history'
), objects AS (
 SELECT format('R|public|%I|%s', relname, relkind) AS entry FROM app_relations
 UNION ALL
 SELECT format('C|public|%I|%I|%s|%s|%s|%s|%s|%s', r.relname, a.attname,
   pg_catalog.format_type(a.atttypid,a.atttypmod), a.attnotnull,
   a.attidentity, a.attgenerated,
   COALESCE(coll_ns.nspname || '.' || coll.collname, ''),
   COALESCE(pg_get_expr(ad.adbin,ad.adrelid),''))
 FROM app_relations r
 JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
 LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
 LEFT JOIN pg_collation coll ON coll.oid = a.attcollation
 LEFT JOIN pg_namespace coll_ns ON coll_ns.oid = coll.collnamespace
 UNION ALL
 SELECT 'I|' || pg_get_indexdef(i.indexrelid)
 FROM pg_index i JOIN app_relations r ON r.oid = i.indrelid
 UNION ALL
 SELECT 'K|public|' || r.relname || '|' || pg_get_constraintdef(k.oid)
 FROM pg_constraint k JOIN app_relations r ON r.oid = k.conrelid
 UNION ALL
 SELECT 'V|public|' || r.relname || '|' || pg_get_viewdef(r.oid,true)
 FROM app_relations r WHERE r.relkind IN ('v','m')
 UNION ALL
 SELECT 'F|public|' || p.proname || '|' || pg_get_functiondef(p.oid)
 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
 UNION ALL
 SELECT 'T|public|' || r.relname || '|' || pg_get_triggerdef(t.oid,true)
 FROM pg_trigger t JOIN app_relations r ON r.oid = t.tgrelid WHERE NOT t.tgisinternal
) SELECT entry FROM objects ORDER BY entry`

// Runner applies and verifies the one shared schema catalog. It intentionally has no dependency on either
// service, so the validator and proofs service can use identical history and checksum rules.
type Runner struct {
	DB               *sql.DB
	LockTimeout      time.Duration
	StatementTimeout time.Duration
	// LockRetries is how many more times a transactional file is attempted after it fails on
	// lock_timeout. Each attempt rolls back completely, so a retry starts from a clean slate.
	LockRetries  int
	RetryBackoff time.Duration

	// catalog replaces the embedded catalog in tests, so the stateful gates can exercise a file the
	// production catalog does not contain without editing it.
	catalog []Migration
}

func (r Runner) migrations() ([]Migration, error) {
	if r.catalog != nil {
		return r.catalog, nil
	}
	return Migrations()
}

// Fingerprint hashes the complete live public catalog deterministically. It intentionally contains schema
// definitions only—never table rows or credentials—and is used by adopt and deployment verification.
func (r Runner) Fingerprint(ctx context.Context) (string, error) {
	if r.DB == nil {
		return "", errors.New("schema runner requires a database")
	}
	catalog, err := r.Catalog(ctx)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(strings.Join(catalog, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

// ServerMajor is the PostgreSQL major of the server, from server_version_num. The catalog text, and so the fingerprint, depends
// on it (see ApprovedFingerprint).
func (r Runner) ServerMajor(ctx context.Context) (int, error) {
	if r.DB == nil {
		return 0, errors.New("schema runner requires a database")
	}
	var num int
	if err := r.DB.QueryRowContext(ctx, "SELECT current_setting('server_version_num')::int").Scan(&num); err != nil {
		return 0, fmt.Errorf("read server_version_num: %w", err)
	}
	return MajorOfVersionNum(num)
}

// ApprovedFingerprint is the reviewed fresh-install fingerprint for this server's PostgreSQL major; an unreviewed major is
// refused by name (ErrUnknownServerMajor).
func (r Runner) ApprovedFingerprint(ctx context.Context) (string, error) {
	major, err := r.ServerMajor(ctx)
	if err != nil {
		return "", err
	}
	return ApprovedFingerprint(major)
}

// BaselineFingerprint is the adoption baseline, given only when this server runs the major it was captured on
// (ErrBaselineMajor otherwise).
func (r Runner) BaselineFingerprint(ctx context.Context) (string, error) {
	major, err := r.ServerMajor(ctx)
	if err != nil {
		return "", err
	}
	return BaselineFingerprint(major)
}

// Catalog returns the normalized, ordered entries which are hashed by Fingerprint. It is exposed so
// adoption tooling can show an actionable catalog diff rather than merely two unrelated digests.
func (r Runner) Catalog(ctx context.Context) ([]string, error) {
	if r.DB == nil {
		return nil, errors.New("schema runner requires a database")
	}
	return readCatalog(ctx, r.DB)
}

type sqlQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readCatalog(ctx context.Context, db sqlQueryer) ([]string, error) {
	rows, err := db.QueryContext(ctx, catalogEntriesQuery)
	if err != nil {
		return nil, fmt.Errorf("read schema catalog: %w", err)
	}
	defer rows.Close()
	var catalog []string
	for rows.Next() {
		var entry string
		if err := rows.Scan(&entry); err != nil {
			return nil, fmt.Errorf("scan schema catalog: %w", err)
		}
		catalog = append(catalog, normalizeCatalogEntry(entry))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read schema catalog: %w", err)
	}
	return catalog, nil
}

// normalizeCatalogEntry removes dump transport differences which do not alter PostgreSQL semantics.
// In particular, pg_dump restored from a Windows checkout preserves CRLF and blank-only source lines in
// plpgsql bodies, whereas the production catalog deparses them with LF and without blank-only lines.
// A real code, type, identifier, default, index, constraint, view, trigger, or non-blank function-body
// change remains part of the fingerprint.
func normalizeCatalogEntry(entry string) string {
	entry = strings.ReplaceAll(entry, "\r\n", "\n")
	lines := strings.Split(entry, "\n")
	result := lines[:0]
	for _, line := range lines {
		line = strings.TrimRight(line, " \t")
		if strings.TrimSpace(line) == "" {
			continue
		}
		result = append(result, line)
	}
	entry = strings.Join(result, "\n")
	if strings.HasPrefix(entry, "I|") || strings.HasPrefix(entry, "K|") || strings.HasPrefix(entry, "V|") {
		entry = normalizeCatalogExpression(entry)
	}
	return entry
}

// normalizeCatalogExpression removes only the alternate textual forms PostgreSQL emits for implicit
// varchar-to-text array coercions. The catalog stores the same expression tree for both forms, but
// pg_get_indexdef, pg_get_constraintdef, and pg_get_viewdef preserve different display spellings before
// and after pg_dump/restore. Other casts and all non-array expression text remain fingerprinted.
func normalizeCatalogExpression(entry string) string {
	for searchFrom := 0; ; {
		startOffset := strings.Index(entry[searchFrom:], "ARRAY[")
		if startOffset < 0 {
			return entry
		}
		start := searchFrom + startOffset
		end, ok := arrayLiteralEnd(entry, start)
		if !ok {
			// A malformed deparse must remain visible to the fingerprint instead of
			// being guessed at by a normalizer.
			return entry
		}

		array := entry[start : end+1]
		array = strings.NewReplacer(
			"::character varying", "",
			"::text", "",
		).Replace(array)
		array = parenthesizedArrayString.ReplaceAllString(array, "'$1'")

		prefix := entry[:start]
		suffix := entry[end+1:]
		// pg_dump may introduce one grouping pair solely to carry an implicit
		// ARRAY[...]::text[] coercion. Remove that pair only when both halves
		// are adjacent to this array literal.
		removeWrapper := strings.HasSuffix(prefix, "((") && strings.HasPrefix(suffix, ")::text[]")
		if removeWrapper {
			prefix = prefix[:len(prefix)-1]
			suffix = suffix[len(")::text[]"):]
		} else if strings.HasPrefix(suffix, "::text[]") {
			// This is the same implicit coercion without the extra grouping pair.
			suffix = suffix[len("::text[]"):]
		}
		entry = prefix + array + suffix
		searchFrom = len(prefix) + len(array)
	}
}

// arrayLiteralEnd returns the closing bracket for the ARRAY[ starting at start. It understands SQL
// single-quoted strings (including escaped single quotes) so a bracket in a value cannot confuse it.
func arrayLiteralEnd(entry string, start int) (int, bool) {
	depth := 0
	inString := false
	for i := start + len("ARRAY"); i < len(entry); i++ {
		switch entry[i] {
		case '\'':
			if inString && i+1 < len(entry) && entry[i+1] == '\'' {
				i++
				continue
			}
			inString = !inString
		case '[':
			if !inString {
				depth++
			}
		case ']':
			if !inString {
				depth--
				if depth == 0 {
					return i, true
				}
			}
		}
	}
	return 0, false
}

func (r Runner) defaults() Runner {
	if r.LockTimeout <= 0 {
		r.LockTimeout = 15 * time.Second
	}
	if r.StatementTimeout <= 0 {
		r.StatementTimeout = 2 * time.Minute
	}
	if r.LockRetries < 0 {
		r.LockRetries = 0
	} else if r.LockRetries == 0 {
		r.LockRetries = 4
	}
	if r.RetryBackoff <= 0 {
		r.RetryBackoff = time.Second
	}
	return r
}

func ensureHistory(ctx context.Context, db sqlExecutor) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.certen_schema_history (
version varchar(16) PRIMARY KEY, name text NOT NULL, sha256 char(64) NOT NULL,
applied_at timestamptz NOT NULL DEFAULT now(), applied_by text NOT NULL, duration_ms bigint NOT NULL)`)
	return err
}

type sqlExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (r Runner) withLock(ctx context.Context, fn func(*sql.Conn) error) error {
	conn, err := r.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The wait is judged by the HOLDER, not by how long this migrator has waited. Another migrator that holds the lock
	// and is working (a statement running, or one finished less than LockTimeout ago) is waited for, however long its
	// migrations take: a fixed deadline from the start of the wait timed out behind a live migrator whose migrations
	// took longer than LockTimeout under load. A holder idle for LockTimeout - a session that took the lock and does
	// nothing with it - is refused by name. The caller's context bounds the whole wait.
	start := time.Now()
	for {
		var locked bool
		if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", advisoryLockID).Scan(&locked); err != nil {
			return fmt.Errorf("acquire schema advisory lock: %w", err)
		}
		if locked {
			break
		}
		h, err := lockHolder(ctx, conn)
		if err != nil {
			return err
		}
		if stalled := h.stalled(r.LockTimeout, time.Since(start)); stalled != "" {
			return fmt.Errorf("schema advisory lock timed out: it is held by backend %d, %s (limit %s)", h.pid, stalled, r.LockTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	defer conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", advisoryLockID)
	return fn(conn)
}

// schemaLockHolder is the backend holding the schema advisory lock, as PostgreSQL reports it.
type schemaLockHolder struct {
	found bool
	pid   int64
	// state is pg_stat_activity.state; empty when this role may not read the holder's activity.
	state string
	// idle is how long the holder has been in its current state, by the server's clock.
	idle time.Duration
}

// lockHolder reads who holds the schema advisory lock. A bigint advisory lock is recorded in pg_locks as classid (high
// 32 bits), objid (low 32 bits) and objsubid 1.
func lockHolder(ctx context.Context, conn *sql.Conn) (schemaLockHolder, error) {
	var h schemaLockHolder
	var state sql.NullString
	var idleMs sql.NullFloat64
	err := conn.QueryRowContext(ctx, `SELECT l.pid, a.state, EXTRACT(EPOCH FROM (now() - a.state_change)) * 1000
FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 AND l.classid::bigint = $1 AND l.objid::bigint = $2
LIMIT 1`, int64(uint64(advisoryLockID)>>32), int64(uint64(advisoryLockID)&0xffffffff)).Scan(&h.pid, &state, &idleMs)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil // released since the attempt: try again
	}
	if err != nil {
		return h, fmt.Errorf("read the schema advisory lock's holder: %w", err)
	}
	h.found, h.state = true, state.String
	if idleMs.Valid {
		h.idle = time.Duration(idleMs.Float64) * time.Millisecond
	}
	return h, nil
}

// stalled says why the holder is not a migrator making progress, or "" while it is: no holder (the lock was just
// released), a statement running, or a state entered less than limit ago. A holder whose activity this role may not
// read cannot be judged; it is waited for limit from the start of the wait (waited), then refused by name.
func (h schemaLockHolder) stalled(limit, waited time.Duration) string {
	switch {
	case !h.found:
		return ""
	case h.state == "":
		if waited >= limit {
			return fmt.Sprintf("whose activity this role may not read, waited for %s", waited.Round(time.Millisecond))
		}
		return ""
	case h.state == "active":
		return ""
	case h.idle < limit:
		return ""
	default:
		return fmt.Sprintf("%s for %s with no statement run", h.state, h.idle.Round(time.Millisecond))
	}
}

// Up applies missing migrations atomically, after validating every existing history row's checksum.
func (r Runner) Up(ctx context.Context, appliedBy string) error {
	r = r.defaults()
	if r.DB == nil {
		return errors.New("schema runner requires a database")
	}
	migrations, err := r.migrations()
	if err != nil {
		return err
	}
	for _, m := range migrations {
		if err := Lint(m); err != nil {
			return err
		}
	}
	return r.withLock(ctx, func(conn *sql.Conn) error {
		if err := ensureHistory(ctx, conn); err != nil {
			return fmt.Errorf("create schema history: %w", err)
		}
		history := map[string]string{}
		rows, err := conn.QueryContext(ctx, "SELECT version, sha256 FROM public.certen_schema_history")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v, sum string
			if err := rows.Scan(&v, &sum); err != nil {
				return err
			}
			history[v] = sum
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := validateHistory(migrations, history, migrations[len(migrations)-1].Version, false); err != nil {
			return err
		}
		for _, m := range migrations {
			sum := hex.EncodeToString(m.SHA256[:])
			if actual, ok := history[m.Version]; ok {
				if actual != sum {
					return fmt.Errorf("migration %s checksum mismatch", m.Name)
				}
				continue
			}
			if isNoTransaction(m) {
				if err := applyWithoutTransaction(ctx, conn, m, sum, appliedBy, r); err != nil {
					return err
				}
			} else if err := r.applyWithLockRetry(ctx, conn, m, sum, appliedBy); err != nil {
				return err
			}
		}
		return nil
	})
}

// applyWithLockRetry retries a transactional file that lost a lock race. A busy table is an ordinary
// deploy-time condition, and because the whole file rolled back there is nothing partial to undo.
// A non-transactional file is never retried: it may have committed some of its statements.
func (r Runner) applyWithLockRetry(ctx context.Context, conn *sql.Conn, m Migration, sum, appliedBy string) error {
	backoff := r.RetryBackoff
	for attempt := 0; ; attempt++ {
		err := applyInTransaction(ctx, conn, m, sum, appliedBy, r)
		if err == nil || !isLockTimeout(err) {
			return err
		}
		if attempt >= r.LockRetries {
			return fmt.Errorf("%w (gave up after %d attempts)", err, attempt+1)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
}

func isLockTimeout(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "55P03"
}

// Verify checks that all migrations through requiredVersion have been applied with their expected checksum.
// Newer rows are permitted to support rolling deployments.
func (r Runner) Verify(ctx context.Context, requiredVersion string) error {
	if r.DB == nil {
		return errors.New("schema runner requires a database")
	}
	migrations, err := r.migrations()
	if err != nil {
		return err
	}
	rows, err := r.DB.QueryContext(ctx, "SELECT version, sha256 FROM public.certen_schema_history")
	if err != nil {
		return fmt.Errorf("schema history unavailable: %w", err)
	}
	defer rows.Close()
	history := map[string]string{}
	for rows.Next() {
		var v, sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return err
		}
		history[v] = sum
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if requiredVersion == "" {
		requiredVersion = migrations[len(migrations)-1].Version
	}
	return validateHistory(migrations, history, requiredVersion, true)
}

// Data runs a named, out-of-band data migration. Data migrations are intentionally not part of Up:
// schema deployment must remain bounded and startup must never backfill application rows. No data
// migration is currently registered because the legacy backfill is represented in the production baseline.
func (r Runner) Data(ctx context.Context, name, appliedBy string) error {
	if r.DB == nil {
		return errors.New("schema runner requires a database")
	}
	if name == "" {
		return errors.New("data migration name is required")
	}
	return fmt.Errorf("data migration %q is not registered", name)
}

// Adopt records an already-existing catalog as the baseline without executing any migration SQL. The caller
// must supply a fingerprint captured from the approved production-schema copy; an empty value is rejected
// so adoption can never silently bless an unknown schema.
func (r Runner) Adopt(ctx context.Context, fingerprint, approvedFingerprint, appliedBy string) error {
	r = r.defaults()
	if r.DB == nil {
		return errors.New("schema runner requires a database")
	}
	if err := r.AdoptionPreflight(ctx, fingerprint, approvedFingerprint); err != nil {
		return err
	}
	return r.withLock(ctx, func(conn *sql.Conn) error {
		var exists bool
		if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.certen_schema_history') IS NOT NULL").Scan(&exists); err != nil {
			return err
		}
		if exists {
			var count int
			if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM public.certen_schema_history").Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return errors.New("schema history is not empty; refusing adoption")
			}
		}
		var legacy bool
		if err := conn.QueryRowContext(ctx, "SELECT to_regclass('public.schema_migrations') IS NOT NULL").Scan(&legacy); err != nil {
			return err
		}
		if !legacy {
			return errors.New("legacy schema_migrations table is absent; refusing adoption")
		}
		catalog, err := readCatalog(ctx, conn)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(strings.Join(catalog, "\n")))
		observed := hex.EncodeToString(sum[:])
		if observed != fingerprint {
			return fmt.Errorf("schema changed during adoption preflight: observed %s, now %s", fingerprint, observed)
		}
		if err := ensureHistory(ctx, conn); err != nil {
			return fmt.Errorf("create schema history: %w", err)
		}
		migrations, err := r.migrations()
		if err != nil {
			return err
		}
		baseline := migrations[0]
		_, err = conn.ExecContext(ctx, "INSERT INTO public.certen_schema_history(version,name,sha256,applied_by,duration_ms) VALUES($1,$2,$3,$4,0)", baseline.Version, baseline.Name, hex.EncodeToString(baseline.SHA256[:]), appliedBy)
		return err
	})
}

// AdoptionPreflight performs every non-mutating adoption check. It is safe to run in deployment
// automation before a change window; Adopt repeats the checks while holding the schema lock before writing.
func (r Runner) AdoptionPreflight(ctx context.Context, fingerprint, approvedFingerprint string) error {
	if r.DB == nil {
		return errors.New("schema runner requires a database")
	}
	if fingerprint == "" || approvedFingerprint == "" {
		return errors.New("adoption requires both observed and approved schema fingerprints")
	}
	if fingerprint != approvedFingerprint {
		return fmt.Errorf("schema fingerprint mismatch: observed %s, expected %s", fingerprint, approvedFingerprint)
	}
	var exists bool
	if err := r.DB.QueryRowContext(ctx, "SELECT to_regclass('public.certen_schema_history') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}
	if exists {
		var count int
		if err := r.DB.QueryRowContext(ctx, "SELECT count(*) FROM public.certen_schema_history").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("schema history is not empty; refusing adoption")
		}
	}
	var legacy bool
	if err := r.DB.QueryRowContext(ctx, "SELECT to_regclass('public.schema_migrations') IS NOT NULL").Scan(&legacy); err != nil {
		return err
	}
	if !legacy {
		return errors.New("legacy schema_migrations table is absent; refusing adoption")
	}
	return nil
}

func isNoTransaction(m Migration) bool {
	for _, line := range strings.Split(string(m.SQL), "\n") {
		trimmed := strings.TrimSpace(strings.ToLower(line))
		if trimmed == "" {
			continue
		}
		return trimmed == noTransactionMarker
	}
	return false
}

func validateHistory(migrations []Migration, history map[string]string, requiredVersion string, requireAll bool) error {
	known := make(map[string]Migration, len(migrations))
	for _, migration := range migrations {
		known[migration.Version] = migration
	}
	for version := range history {
		if _, ok := known[version]; !ok && version <= requiredVersion {
			return fmt.Errorf("unknown schema history version %s at or below required catalog version %s", version, requiredVersion)
		}
	}
	seenGap := false
	for _, m := range migrations {
		if m.Version > requiredVersion {
			break
		}
		actual, ok := history[m.Version]
		if !ok {
			seenGap = true
			if requireAll {
				return fmt.Errorf("schema is older than required migration %s", m.Version)
			}
			continue
		}
		if seenGap {
			return fmt.Errorf("schema history has a gap before migration %s", m.Version)
		}
		if actual != hex.EncodeToString(m.SHA256[:]) {
			return fmt.Errorf("migration %s checksum mismatch", m.Name)
		}
	}
	return nil
}

func applyInTransaction(ctx context.Context, conn *sql.Conn, m Migration, sum, appliedBy string, r Runner) error {
	started := time.Now()
	tx, err := conn.BeginTx(ctx, nil)
	if err == nil {
		_, err = tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL lock_timeout = '%dms'; SET LOCAL statement_timeout = '%dms'", r.LockTimeout.Milliseconds(), r.StatementTimeout.Milliseconds()))
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, string(m.SQL))
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO public.certen_schema_history(version,name,sha256,applied_by,duration_ms) VALUES($1,$2,$3,$4,$5)", m.Version, m.Name, sum, appliedBy, time.Since(started).Milliseconds())
	}
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("apply migration %s: %w", m.Name, err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %s: %w", m.Name, err)
	}
	// The production baseline is a pg_dump, whose standard preamble changes search_path and
	// other session settings. This connection returns to the pool in development/test runs, so
	// it must be restored before repository code can reuse it.
	if _, err = conn.ExecContext(ctx, "RESET ALL"); err != nil {
		return fmt.Errorf("reset session after migration %s: %w", m.Name, err)
	}
	return nil
}

func applyWithoutTransaction(ctx context.Context, conn *sql.Conn, m Migration, sum, appliedBy string, r Runner) error {
	started := time.Now()
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("SET lock_timeout = '%dms'; SET statement_timeout = '%dms'", r.LockTimeout.Milliseconds(), r.StatementTimeout.Milliseconds())); err != nil {
		return fmt.Errorf("configure migration %s timeouts: %w", m.Name, err)
	}
	defer conn.ExecContext(context.Background(), "RESET ALL")
	if _, err := conn.ExecContext(ctx, string(m.SQL)); err != nil {
		return fmt.Errorf("apply non-transactional migration %s: %w", m.Name, err)
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO public.certen_schema_history(version,name,sha256,applied_by,duration_ms) VALUES($1,$2,$3,$4,$5)", m.Version, m.Name, sum, appliedBy, time.Since(started).Milliseconds()); err != nil {
		return fmt.Errorf("record non-transactional migration %s: %w", m.Name, err)
	}
	return nil
}
