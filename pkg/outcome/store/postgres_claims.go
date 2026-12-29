package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"
)

// The lines of schema.sql at which the parts begin that a database with the tables of before is given alone.
const (
	additions = "-- What the writer of the permanent entries keeps"
	finals    = "-- What the finality of finished legs needs"
	afterward = "-- What is said of finished legs afterwards"
	given     = "-- Which files with finality are given"
	names     = "-- Who approved a payment"
	held      = "-- What storage slots held"
	early     = "-- What storage slots a customer has named"
	approved  = "\n-- Who approved a transaction"
)

// earlySlots is true for a database with all that the last part of schema.sql makes.
const earlySlots = `(to_regclass('kernel_named_slots') IS NOT NULL AND to_regclass('kernel_unproven_slots') IS NOT NULL AND EXISTS (
	SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('kernel_early_slots') AND attname = 'operator' AND NOT attisdropped))`

// Migrate gives a database the worker's tables, or those that it does not have yet. It changes no row, and does nothing a second time. The owner of the
// tables runs it, not the worker.
func Migrate(ctx context.Context, db *sql.DB) error {
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(hashtext('outcome-worker schema'))`); err != nil {
		return err
	}
	defer func() {
		_, _ = c.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtext('outcome-worker schema'))`)
	}()
	before, after, ok := strings.Cut(Schema, additions)
	writer, rest, more := strings.Cut(after, finals)
	final, rest, lines := strings.Cut(rest, afterward)
	corrections, rest, some := strings.Cut(rest, given)
	files, rest, who := strings.Cut(rest, names)
	approvers, rest, last := strings.Cut(rest, held)
	slots, rest, ahead := strings.Cut(rest, early)
	named, approvals, taken := strings.Cut(rest, approved)
	if !ok || !more || !lines || !some || !who || !last || !ahead || !taken {
		return errors.New("schema.sql has lost a line at which its additions begin")
	}
	for _, x := range []struct{ table, sql string }{{"kernel_leg_outcomes", before}, {"kernel_write_backs", "--" + writer}, {"kernel_leg_finality", "--" + final},
		{"kernel_outcome_corrections", "--" + corrections}, {"kernel_accepted_files", "--" + files}, {"kernel_file_approvers", "--" + approvers},
		{"kernel_slot_proofs", "--" + slots}, {"kernel_named_slots", "--" + named}, {"kernel_approvals", "--" + approvals}} {
		var there bool
		if err := c.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, x.table).Scan(&there); err != nil {
			return err
		}
		if x.table == "kernel_named_slots" {
			if err := c.QueryRowContext(ctx, `SELECT `+earlySlots).Scan(&there); err != nil {
				return err
			}
		}
		if there {
			continue
		}
		if _, err := c.ExecContext(ctx, x.sql); err != nil {
			_, _ = c.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
			return fmt.Errorf("the tables from %s on: %w", x.table, err)
		}
	}
	return nil
}

func (p *Postgres) Unwritten(ctx context.Context) ([]Leg, error) {
	return p.legs(ctx, "WHERE phase IN ('evidence_built', 'verified', 'writing', 'held')")
}

// clash turns the database's own refusal of a second claim into ErrClaimed.
func clash(err error) error {
	var e *pq.Error
	if errors.As(err, &e) && e.Code == "23505" {
		return ErrClaimed
	}
	return err
}

func (p *Postgres) Claim(ctx context.Context, c WriteBack, s State, pushes ...[]byte) error {
	return p.within(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_write_backs (chain_id, kernel, kind, tx_hash, state, account, worker, entry, entry_hash, envelope, envelope_tx, expire)
			VALUES ($1, $2, $3, $4, 'claimed', $5, $6, $7, $8, $9, $10, $11)`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Account, c.Worker, c.Entry, c.EntryHash,
			c.Envelope, c.EnvelopeTx, n(c.Expire)); err != nil {
			return clash(err)
		}
		return setState(ctx, tx, c.Key, s, pushes)
	})
}

// one is for a write that must have found its row.
func one(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if c, err := res.RowsAffected(); err != nil || c == 1 {
		return err
	}
	return ErrAbsent
}

func (p *Postgres) GiveUp(ctx context.Context, id int64, at uint64, s State, pushes ...[]byte) error {
	return p.within(ctx, func(tx *sql.Tx) error {
		var k Key
		err := tx.QueryRowContext(ctx, `UPDATE kernel_write_backs SET state = 'not_sent', given_up_at = $2, ended_at = $3 WHERE id = $1 AND state = 'claimed'
			RETURNING chain_id, kernel, kind, tx_hash`, id, n(at), now()).Scan(&k.ChainID, &k.Kernel, &k.Kind, &k.TxHash)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAbsent
		}
		if err != nil {
			return err
		}
		return setState(ctx, tx, k, s, pushes)
	})
}

func (p *Postgres) Land(ctx context.Context, c WriteBack, s State, pushes ...[]byte) error {
	if len(c.Receipt) == 0 {
		return errors.New("an entry without its place on the account")
	}
	return p.within(ctx, func(tx *sql.Tx) error {
		err := one(tx.ExecContext(ctx, `UPDATE kernel_write_backs SET state = 'written', accumulate_tx = $5, position = $6, receipt = $7, ended_at = $8
			WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND state = 'claimed'`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Tx, n(c.Position),
			string(c.Receipt), now()))
		if errors.Is(err, ErrAbsent) {
			_, err = tx.ExecContext(ctx, `INSERT INTO kernel_write_backs (chain_id, kernel, kind, tx_hash, state, account, worker, entry, entry_hash, accumulate_tx, position, receipt, ended_at)
				VALUES ($1, $2, $3, $4, 'written', $5, $6, $7, $8, $9, $10, $11, $12)`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Account, c.Worker, c.Entry, c.EntryHash,
				c.Tx, n(c.Position), string(c.Receipt), now())
			err = clash(err)
		}
		if err != nil {
			return err
		}
		return setState(ctx, tx, c.Key, s, pushes)
	})
}

func (p *Postgres) WriteBacks(ctx context.Context, state string) ([]WriteBack, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT id, chain_id, kernel, kind, tx_hash, state, account, worker, entry, entry_hash, envelope, coalesce(envelope_tx, ''), coalesce(expire, 0),
			coalesce(accumulate_tx, ''), coalesce(position, 0), receipt, coalesce(given_up_at, 0), created_at FROM kernel_write_backs WHERE state = $1 ORDER BY id`, state)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WriteBack{}
	for rows.Next() {
		var c WriteBack
		if err := rows.Scan(&c.ID, &c.ChainID, &c.Kernel, &c.Kind, &c.TxHash, &c.State, &c.Account, &c.Worker, &c.Entry, &c.EntryHash, &c.Envelope, &c.EnvelopeTx, &c.Expire,
			&c.Tx, &c.Position, &c.Receipt, &c.GivenUp, &c.Since); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) Rule(ctx context.Context, r Ruling) error {
	return clash(p.exec(ctx, `INSERT INTO kernel_outcome_rulings (chain_id, kernel, kind, tx_hash, entry_tx, entry_position, ruling, operator, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, n(r.ChainID), r.Kernel, r.Kind, r.TxHash, r.EntryTx, n(r.Position), r.Ruling, r.Operator, r.Reason))
}

func (p *Postgres) Rulings(ctx context.Context) ([]Ruling, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT chain_id, kernel, kind, tx_hash, entry_tx, entry_position, ruling, operator, reason FROM kernel_outcome_rulings ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ruling{}
	for rows.Next() {
		var r Ruling
		if err := rows.Scan(&r.ChainID, &r.Kernel, &r.Kind, &r.TxHash, &r.EntryTx, &r.Position, &r.Ruling, &r.Operator, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) Ended(ctx context.Context, subject string) (ended bool, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kernel_alarm_closings WHERE subject = $1)`, subject).Scan(&ended)
	return ended, err
}

func (p *Postgres) CloseAlarm(ctx context.Context, subject, operator, reason string, lasting bool) error {
	if err := closing(subject, operator, reason, lasting); err != nil {
		return err
	}
	return p.within(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_alarm_closings (subject, lasting, operator, reason) VALUES ($1, $2, $3, $4)`, subject, lasting, operator, reason); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM kernel_troubles WHERE subject = $1`, subject)
		return err
	})
}
