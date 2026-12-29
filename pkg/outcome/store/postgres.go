package store

import (
	"cmp"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/lib/pq" // also the PostgreSQL driver

	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/pgopen"
)

// Schema makes the tables. The migration job runs it, not the worker.
//
//go:embed schema.sql
var Schema string

// Postgres is the store of a running worker.
type Postgres struct {
	db    *sql.DB
	alone *sql.Conn
}

// OpenPostgres connects to the address of OUTCOME_DATABASE_URL, and refuses a login that could change what is append-only: a superuser, or the owner of a table (3.3).
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	db, err := pgopen.Open("OUTCOME_DATABASE_URL", url)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20) // a program that never waits for one would take all that the server has
	var tables int
	var strong, slots bool
	err = db.QueryRowContext(ctx, `SELECT coalesce((SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user), true)
			OR coalesce(bool_or(pg_has_role(current_user, c.relowner, 'MEMBER')), false), count(*), `+earlySlots+`
		FROM unnest(ARRAY['kernel_leg_outcomes', 'kernel_evidence', 'kernel_step_hops', 'kernel_troubles', 'kernel_log_cursors', 'kernel_logs',
			'kernel_transactions', 'kernel_status_pushes', 'kernel_write_backs', 'kernel_outcome_rulings', 'kernel_alarm_closings',
			'kernel_finality_additions', 'kernel_leg_finality', 'proof_finality_capture', 'kernel_outcome_corrections',
			'kernel_correction_entries', 'kernel_accepted_files', 'kernel_file_approvers', 'kernel_slot_proofs', 'kernel_approvals',
			'kernel_named_slots', 'kernel_early_slots', 'kernel_unproven_slots']) t JOIN pg_class c ON c.oid = to_regclass(t)`).Scan(&strong, &tables, &slots)
	switch {
	case err != nil:
	case tables != 23 || !slots:
		err = errors.New("the database does not have the worker's tables, or not all: run schemamigrate -outcome")
	case strong:
		err = errors.New("the worker's login is a superuser or owns the tables")
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("OUTCOME_DATABASE_URL: %w", err)
	}
	return &Postgres{db: db}, nil
}

// Newest are the transaction hashes of the payments that came last, at most n.
func (p *Postgres) Newest(ctx context.Context, n int) ([]string, error) { return Newest(ctx, p.db, n) }

// Newest is the same with a login that only reads this database.
func Newest(ctx context.Context, db *sql.DB, n int) ([]string, error) {
	return pgopen.Texts(ctx, db, `SELECT tx_hash FROM kernel_leg_outcomes GROUP BY tx_hash ORDER BY max(created_at) DESC LIMIT $1`, n)
}

// Close ends the connections, also the one that holds the lock of Alone.
func (p *Postgres) Close() error {
	if p.alone != nil {
		p.alone.Close()
	}
	return p.db.Close()
}

// Alone makes sure that no other worker runs on this database. The lock lasts as long as the connection that took it.
func (p *Postgres) Alone(ctx context.Context) error {
	c, err := p.db.Conn(ctx)
	if err != nil {
		return err
	}
	var ok bool
	if err = c.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtext('outcome-worker'))`).Scan(&ok); err == nil && !ok {
		err = errors.New("another worker runs on this database")
	}
	if err != nil {
		c.Close()
		return err
	}
	p.alone = c // kept out of the pool until Close
	return nil
}

func (p *Postgres) exec(ctx context.Context, query string, args ...any) error {
	_, err := p.db.ExecContext(ctx, query, args...)
	return err
}

func n(v uint64) string { return strconv.FormatUint(v, 10) }

func (p *Postgres) AddLeg(ctx context.Context, l Leg) error {
	record, err := json.Marshal(l.Record)
	if err != nil {
		return err
	}
	return p.exec(ctx, `INSERT INTO kernel_leg_outcomes (chain_id, kernel, kind, tx_hash, leg_index, accumulate_record, accumulate_operators)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (chain_id, kernel, kind, tx_hash) DO UPDATE SET leg_index = excluded.leg_index, accumulate_record = excluded.accumulate_record,
			accumulate_operators = excluded.accumulate_operators
		WHERE (kernel_leg_outcomes.phase IS NULL OR kernel_leg_outcomes.phase IN ('seen', 'observed', 'held'))
			AND excluded.accumulate_operators >= kernel_leg_outcomes.accumulate_operators`, n(l.ChainID), l.Kernel, l.Kind, l.TxHash, l.Index, string(record), l.Operators)
}

func (p *Postgres) Legs(ctx context.Context) ([]Leg, error) {
	return p.legs(ctx, "WHERE phase IS NULL OR phase IN ('seen', 'observed', 'held')")
}

func (p *Postgres) All(ctx context.Context) ([]Leg, error) { return p.legs(ctx, "") }

// LegsOf is that of Memory.
func (p *Postgres) LegsOf(ctx context.Context, txs []string) ([]Leg, error) {
	return p.legs(ctx, "WHERE tx_hash = ANY($1)", pq.Array(txs))
}

func (p *Postgres) legs(ctx context.Context, which string, args ...any) ([]Leg, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT chain_id, kernel, kind, tx_hash, leg_index, accumulate_record, accumulate_operators FROM kernel_leg_outcomes
		`+which+` ORDER BY created_at, tx_hash, chain_id, kernel, kind`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Leg
	for rows.Next() {
		var l Leg
		var record []byte
		if err := rows.Scan(&l.ChainID, &l.Kernel, &l.Kind, &l.TxHash, &l.Index, &record, &l.Operators); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(record, &l.Record); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (p *Postgres) State(ctx context.Context, k Key) (s State, err error) {
	var effect string
	err = p.db.QueryRowContext(ctx, `SELECT coalesce(phase, ''), coalesce(hold_reason, ''), coalesce(hold_detail, ''), coalesce(status, ''), coalesce(reason, ''),
			coalesce(authorization_status, ''), coalesce(effects, ''), coalesce(deciding_block, 0), coalesce(deciding_block_hash, ''), coalesce(evm_tx, ''),
			coalesce(leaf, ''), coalesce(evidence_sha256, ''), coalesce(evidence_size, 0), coalesce(deciding_block_time, 0), coalesce(file_sha256, ''),
			coalesce(refused_by, ''), final, coalesce(retry_at, 0), coalesce(entry_hash, ''), coalesce(entry_tx, ''), coalesce(entry_position, 0)
		FROM kernel_leg_outcomes WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash).
		Scan(&s.Phase, &s.Hold, &s.Detail, &s.Status, &s.Reason, &s.Authorization, &effect, &s.Block, &s.BlockHash, &s.Tx, &s.Leaf, &s.Evidence, &s.Size, &s.Time, &s.File, &s.Refused, &s.Final, &s.Retry,
			&s.EntryHash, &s.EntryTx, &s.EntryPosition)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	if err == nil {
		err = s.ReadEffects(effect)
	}
	return s, err
}

// The column effects holds the verdict. Where the batch has declared something, the declaration's hash, the unmet ones and the reason stand behind it, and
// "-" for each that there is not. So a row without a declaration is as it always was, and a worker that does not know the others makes no entry of it.
func (s State) effectsText() string {
	if s.Declaration == "" && s.Unmet == "" && s.Why == "" {
		return s.Effect
	}
	return strings.Join([]string{s.Effect, cmp.Or(s.Declaration, "-"), cmp.Or(s.Unmet, "-"), cmp.Or(s.Why, "-")}, " ")
}

// ReadEffects reads the column.
func (s *State) ReadEffects(text string) error {
	x := strings.Split(text, " ")
	if len(x) == 1 {
		s.Effect = text
		return nil
	}
	if len(x) != 4 {
		return fmt.Errorf("the effects of a leg cannot be read: %.100q", text)
	}
	for i := range x {
		if x[i] == "-" {
			x[i] = ""
		}
	}
	s.Effect, s.Declaration, s.Unmet, s.Why = x[0], x[1], x[2], x[3]
	return nil
}

func (p *Postgres) SetState(ctx context.Context, k Key, s State, pushes ...[]byte) error {
	return p.within(ctx, func(tx *sql.Tx) error { return setState(ctx, tx, k, s, pushes) })
}

// within does all of it, or nothing.
func (p *Postgres) within(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := do(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func setState(ctx context.Context, tx *sql.Tx, k Key, s State, pushes [][]byte) error {
	var was State // the row stays locked until the end
	err := tx.QueryRowContext(ctx, `SELECT coalesce(phase, ''), coalesce(evidence_sha256, '') FROM kernel_leg_outcomes
		WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 FOR UPDATE`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash).Scan(&was.Phase, &was.Evidence)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	if err != nil {
		return err
	}
	var said [][]byte
	if len(pushes) > 0 {
		var all []Push
		if all, err = pushesIn(ctx, tx, pushesOfLeg, n(k.ChainID), k.Kernel, k.Kind, k.TxHash); err != nil {
			return err
		}
		for _, x := range all {
			said = append(said, x.Body)
		}
	}
	if err = goes(was, s, said, pushes); err != nil {
		return err
	}
	if err = putState(ctx, tx, k, s); err != nil {
		return err
	}
	for _, body := range pushes {
		if _, err = tx.ExecContext(ctx, `INSERT INTO kernel_status_pushes (chain_id, kernel, kind, tx_hash, body) VALUES ($1, $2, $3, $4, $5)`,
			n(k.ChainID), k.Kernel, k.Kind, k.TxHash, body); err != nil {
			return err
		}
	}
	return nil
}

func putState(ctx context.Context, tx *sql.Tx, k Key, s State) error {
	var block, at, size, retry, position any
	if s.BlockHash != "" {
		block, at = n(s.Block), n(s.Time)
	}
	if s.Evidence != "" {
		size = s.Size
	}
	if s.Retry != 0 {
		retry = n(s.Retry)
	}
	if s.EntryTx != "" {
		position = n(s.EntryPosition)
	}
	_, err := tx.ExecContext(ctx, `UPDATE kernel_leg_outcomes SET phase = nullif($5, ''), hold_reason = nullif($6, ''), hold_detail = nullif($7, ''),
			status = nullif($8, ''), reason = nullif($9, ''), authorization_status = nullif($10, ''), effects = nullif($11, ''), deciding_block = $12,
			deciding_block_hash = nullif($13, ''), evm_tx = nullif($14, ''), leaf = nullif($15, ''), evidence_sha256 = nullif($16, ''), evidence_size = $17,
			updated_at = $18, deciding_block_time = $19, file_sha256 = nullif($20, ''), refused_by = nullif($21, ''), final = $22, retry_at = $23,
			entry_hash = nullif($24, ''), entry_tx = nullif($25, ''), entry_position = $26
		WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash, s.Phase, s.Hold, s.Detail, s.Status,
		s.Reason, s.Authorization, s.effectsText(), block, s.BlockHash, s.Tx, s.Leaf, s.Evidence, size, now(), at, s.File, s.Refused, s.Final, retry,
		s.EntryHash, s.EntryTx, position)
	return err
}

// PutStates writes rebuilt rows in one transaction. It does not ask how far a row was: what was lost is what it is there for.
func (p *Postgres) PutStates(ctx context.Context, rows map[Key]State) error {
	return p.within(ctx, func(tx *sql.Tx) error {
		for k, s := range rows {
			var there bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kernel_leg_outcomes WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4)`,
				n(k.ChainID), k.Kernel, k.Kind, k.TxHash).Scan(&there); err != nil {
				return err
			}
			if !there {
				return ErrAbsent
			}
			if err := putState(ctx, tx, k, s); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Postgres) EachFile(ctx context.Context, do func(string, []byte) error) error {
	rows, err := p.db.QueryContext(ctx, `SELECT sha256, bytes FROM kernel_evidence ORDER BY sha256`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		var raw []byte
		if err := rows.Scan(&hash, &raw); err != nil {
			return err
		}
		if err := do(hash, raw); err != nil {
			return err
		}
	}
	return rows.Err()
}

const ofLeg = `chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4`

// The two reads of pushes, each one whole statement: a query put together at run time cannot be prepared by the
// schema gate (pkg/database TestRepositorySQLPreparesAgainstSharedSchema), and its fragments fail there (T-36).
const pushColumns = `id, chain_id, kernel, kind, tx_hash, body, coalesce(end_state, '')`

const pushesOfLeg = `SELECT ` + pushColumns + ` FROM kernel_status_pushes p WHERE ` + ofLeg + ` ORDER BY id`

const waitingPushes = `SELECT ` + pushColumns + ` FROM kernel_status_pushes p WHERE end_state IS NULL ORDER BY id`

func pushesIn(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]Push, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Push{}
	for rows.Next() {
		var x Push
		if err := rows.Scan(&x.ID, &x.ChainID, &x.Kernel, &x.Kind, &x.TxHash, &x.Body, &x.End); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (p *Postgres) Pushes(ctx context.Context, k Key) ([]Push, error) {
	return pushesIn(ctx, p.db, pushesOfLeg, n(k.ChainID), k.Kernel, k.Kind, k.TxHash)
}

func (p *Postgres) WaitingPushes(ctx context.Context) ([]Push, error) {
	return pushesIn(ctx, p.db, waitingPushes)
}

func (p *Postgres) EndPush(ctx context.Context, id int64, end string) error {
	res, err := p.db.ExecContext(ctx, `UPDATE kernel_status_pushes SET end_state = $2, ended_at = $3 WHERE id = $1`, id, end, now())
	if err != nil {
		return err
	}
	if c, err := res.RowsAffected(); err != nil || c == 1 {
		return err
	}
	return ErrAbsent
}

func (p *Postgres) bytes(ctx context.Context, query string, args ...any) ([]byte, error) {
	var raw []byte
	err := p.db.QueryRowContext(ctx, query, args...).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return raw, err
}

func (p *Postgres) PutFile(ctx context.Context, hash string, raw []byte) error {
	return p.exec(ctx, `INSERT INTO kernel_evidence (sha256, bytes, size) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, hash, raw, len(raw))
}

func (p *Postgres) File(ctx context.Context, hash string) ([]byte, error) {
	return p.bytes(ctx, `SELECT bytes FROM kernel_evidence WHERE sha256 = $1`, hash)
}

func (p *Postgres) PutHop(ctx context.Context, chainID uint64, client string, from, to uint64, raw []byte) error {
	return p.exec(ctx, `INSERT INTO kernel_step_hops (chain_id, light_client, from_height, to_height, bytes) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (chain_id, light_client, from_height, to_height) DO UPDATE SET bytes = excluded.bytes`,
		n(chainID), client, n(from), n(to), append([]byte{}, raw...)) // nil would be NULL
}

func (p *Postgres) Hop(ctx context.Context, chainID uint64, client string, from, to uint64) ([]byte, error) {
	return p.bytes(ctx, `SELECT bytes FROM kernel_step_hops WHERE chain_id = $1 AND light_client = $2 AND from_height = $3 AND to_height = $4`,
		n(chainID), client, n(from), n(to))
}

// Trouble takes the turn to raise the alarm in one statement, so that it is raised once.
func (p *Postgres) Trouble(ctx context.Context, subject, kind string, now time.Time, limit time.Duration) (bool, error) {
	if err := p.exec(ctx, `INSERT INTO kernel_troubles (subject, kind, since) SELECT $1, $2, $3
		WHERE NOT EXISTS (SELECT 1 FROM kernel_alarm_closings WHERE subject = $1 AND lasting) ON CONFLICT DO NOTHING`, subject, kind, now.UTC()); err != nil {
		return false, err
	}
	res, err := p.db.ExecContext(ctx, `UPDATE kernel_troubles SET alarmed_at = $3 WHERE subject = $1 AND kind = $2 AND since <= $4
		AND (alarmed_at IS NULL OR alarmed_at <= $5)`, subject, kind, now.UTC(), now.Add(-limit).UTC(), now.Add(-Again).UTC())
	if err != nil {
		return false, err
	}
	c, err := res.RowsAffected()
	return c == 1, err
}

func (p *Postgres) TroubleOver(ctx context.Context, subject string, but ...string) error {
	return p.exec(ctx, `DELETE FROM kernel_troubles WHERE subject = $1 AND NOT kind = ANY ($2)`, subject, pq.Array(append([]string{}, but...)))
}

func (p *Postgres) Alarms(ctx context.Context) ([]Alarm, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT subject, kind, since FROM kernel_troubles WHERE alarmed_at IS NOT NULL ORDER BY since, subject COLLATE "C", kind COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alarm
	for rows.Next() {
		var a Alarm
		if err := rows.Scan(&a.Subject, &a.Kind, &a.Since); err != nil {
			return nil, err
		}
		a.Since = a.Since.UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// Waits is that of the pool of this program, and of every session of this database. Of others' sessions a limited login sees that they wait, and no more.
func (p *Postgres) Waits(ctx context.Context) (pool int64, locks int, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
		WHERE NOT l.granted AND a.datname = current_database() AND l.waitstart < now() - interval '1 second'`).Scan(&locks)
	return p.db.Stats().WaitCount, locks, err
}

func (p *Postgres) Troubles(ctx context.Context) ([]InTrouble, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT subject, kind, alarmed_at IS NOT NULL FROM kernel_troubles ORDER BY subject COLLATE "C", kind COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InTrouble{}
	for rows.Next() {
		var x InTrouble
		if err := rows.Scan(&x.Subject, &x.Kind, &x.Raised); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (p *Postgres) PutTransaction(ctx context.Context, hash common.Hash, raw []byte) error {
	return p.exec(ctx, `INSERT INTO kernel_transactions (tx_hash, bytes) VALUES ($1, $2) ON CONFLICT DO NOTHING`, hash.Hex(), raw)
}

func (p *Postgres) Transaction(ctx context.Context, hash common.Hash) ([]byte, error) {
	return p.bytes(ctx, `SELECT bytes FROM kernel_transactions WHERE tx_hash = $1`, hash.Hex())
}

// Logs reads cursor and logs in one query, so that another connection cannot change them in between.
func (p *Postgres) Logs(ctx context.Context, chainID uint64, a common.Address) (at lights.Cursor, logs []types.Log, err error) {
	logs = []types.Log{}
	var hash string
	var raw []byte
	err = p.db.QueryRowContext(ctx, `SELECT c.block_number, c.block_hash, (SELECT coalesce(jsonb_agg(l.log ORDER BY l.block_number, l.log_index), '[]') FROM kernel_logs l
			WHERE l.chain_id = c.chain_id AND l.address = c.address) FROM kernel_log_cursors c WHERE c.chain_id = $1 AND c.address = $2`,
		n(chainID), lights.Address(a)).Scan(&at.Number, &hash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return lights.Cursor{}, logs, nil
	}
	if err != nil {
		return at, nil, err
	}
	at.Hash = common.HexToHash(hash)
	return at, logs, json.Unmarshal(raw, &logs)
}

func (p *Postgres) AddLogs(ctx context.Context, chainID uint64, addresses []common.Address, from, to lights.Cursor, logs []types.Log) (err error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	for _, a := range addresses {
		name := lights.Address(a)
		var res sql.Result
		if from == (lights.Cursor{}) {
			res, err = tx.ExecContext(ctx, `INSERT INTO kernel_log_cursors (chain_id, address, block_number, block_hash) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
				n(chainID), name, n(to.Number), to.Hash.Hex())
		} else {
			res, err = tx.ExecContext(ctx, `UPDATE kernel_log_cursors SET block_number = $3, block_hash = $4 WHERE chain_id = $1 AND address = $2
				AND block_number = $5 AND block_hash = $6`, n(chainID), name, n(to.Number), to.Hash.Hex(), n(from.Number), from.Hash.Hex())
		}
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if c != 1 {
			_ = tx.Rollback()
			return ErrMoved
		}
	}
	for _, l := range logs {
		if !slices.Contains(addresses, l.Address) {
			continue
		}
		raw, err := json.Marshal(l)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO kernel_logs (chain_id, address, block_number, log_index, log) VALUES ($1, $2, $3, $4, $5)`,
			n(chainID), lights.Address(l.Address), n(l.BlockNumber), int64(l.Index), string(raw)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("log %d of block %d: %w", l.Index, l.BlockNumber, err)
		}
	}
	return tx.Commit()
}

func (p *Postgres) DropLogs(ctx context.Context, chainID uint64, a common.Address) error {
	return p.exec(ctx, `DELETE FROM kernel_log_cursors WHERE chain_id = $1 AND address = $2`, n(chainID), lights.Address(a))
}
