package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// The entries on the account that correct an entry of a leg (entry.Fix). Each is claimed like the entry of a leg, with rows of its own: the leg's row and the
// row of its entry stay what they are. There is one for each leg and evidence, for ever, but for those that can come to nothing any more.

func (m *Memory) fixOf(k Key, evidence string) *WriteBack {
	for i := range m.fixes {
		if x := &m.fixes[i]; x.Key == k && x.Evidence == evidence && x.State != NotSent {
			return x
		}
	}
	return nil
}

func (c WriteBack) claims() error {
	if len(c.Envelope) == 0 || c.EnvelopeTx == "" || c.Expire == 0 || c.Evidence == "" {
		return errors.New("a claim without a signed envelope, or without its evidence")
	}
	return nil
}

func (c WriteBack) landed() error {
	if c.Tx == "" || len(c.Receipt) == 0 || c.Evidence == "" {
		return errors.New("a correction without its place on the account, or without its evidence")
	}
	return nil
}

// ClaimFix is the insert that is the claim. One leg has one open claim at a time, for a correction names the one before.
func (m *Memory) ClaimFix(_ context.Context, c WriteBack) error {
	if err := c.claims(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.states[c.Key]; !ok || s.Phase != Written {
		return ErrAbsent
	}
	if m.fixOf(c.Key, c.Evidence) != nil || slices.ContainsFunc(m.fixes, func(x WriteBack) bool { return x.EnvelopeTx == c.EnvelopeTx || x.Key == c.Key && x.State == Claimed }) {
		return ErrClaimed
	}
	c.ID, c.State, c.Since = int64(len(m.fixes)+1), Claimed, now()
	c.Entry, c.Envelope = bytes.Clone(c.Entry), bytes.Clone(c.Envelope)
	m.fixes = append(m.fixes, c)
	return nil
}

// GiveUpFix ends a claim that can come to nothing any more. at is the time of the partition that shows it.
func (m *Memory) GiveUpFix(_ context.Context, id int64, at uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > int64(len(m.fixes)) || m.fixes[id-1].State != Claimed {
		return ErrAbsent
	}
	c := &m.fixes[id-1]
	if at <= c.Expire {
		return fmt.Errorf("the claim lasts until %d, and it is %d", c.Expire, at)
	}
	c.State, c.GivenUp = NotSent, at
	return nil
}

// LandFix writes down where a correction was read back. It ends its claim, or makes a row where there was none.
func (m *Memory) LandFix(_ context.Context, c WriteBack, pushes ...[]byte) error {
	if err := c.landed(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.states[c.Key]; !ok {
		return ErrAbsent
	}
	was := m.fixOf(c.Key, c.Evidence)
	if was != nil && was.State != Claimed {
		return ErrClaimed
	}
	if was == nil {
		c.ID, c.Since, c.Envelope, c.EnvelopeTx, c.Expire = int64(len(m.fixes)+1), now(), nil, "", 0
		m.fixes = append(m.fixes, c)
		was = &m.fixes[len(m.fixes)-1]
	}
	was.State, was.Tx, was.Position, was.Receipt = Landed, c.Tx, c.Position, bytes.Clone(c.Receipt)
	m.tell(c.Key, pushes)
	return nil
}

// Fixes are all rows, the oldest first.
func (m *Memory) Fixes(context.Context) ([]WriteBack, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.fixes), nil
}

// ClaimFix is that of Memory.
func (p *Postgres) ClaimFix(ctx context.Context, c WriteBack) error {
	if err := c.claims(); err != nil {
		return err
	}
	err := one(p.db.ExecContext(ctx, `INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, envelope, envelope_tx, expire)
		SELECT chain_id, kernel, kind, tx_hash, $5, 'claimed', $6, $7, $8, $9, $10, $11, $12 FROM kernel_leg_outcomes
		WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND phase = 'written'`,
		n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Evidence, c.Account, c.Worker, c.Entry, c.EntryHash, c.Envelope, c.EnvelopeTx, n(c.Expire)))
	return clash(err)
}

// GiveUpFix is that of Memory.
func (p *Postgres) GiveUpFix(ctx context.Context, id int64, at uint64) error {
	return one(p.db.ExecContext(ctx, `UPDATE kernel_correction_entries SET state = 'not_sent', given_up_at = $2, ended_at = $3 WHERE id = $1 AND state = 'claimed'`, id, n(at), now()))
}

// LandFix is that of Memory.
func (p *Postgres) LandFix(ctx context.Context, c WriteBack, pushes ...[]byte) error {
	if err := c.landed(); err != nil {
		return err
	}
	return p.within(ctx, func(tx *sql.Tx) error {
		err := one(tx.ExecContext(ctx, `UPDATE kernel_correction_entries SET state = 'written', accumulate_tx = $6, position = $7, receipt = $8, ended_at = $9
			WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND evidence_sha256 = $5 AND state = 'claimed'`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Evidence,
			c.Tx, n(c.Position), string(c.Receipt), now()))
		if errors.Is(err, ErrAbsent) {
			_, err = tx.ExecContext(ctx, `INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, accumulate_tx, position, receipt, ended_at)
				VALUES ($1, $2, $3, $4, $5, 'written', $6, $7, $8, $9, $10, $11, $12, $13)`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Evidence, c.Account, c.Worker, c.Entry, c.EntryHash,
				c.Tx, n(c.Position), string(c.Receipt), now())
			err = clash(err)
		}
		if err != nil {
			return err
		}
		return tell(ctx, tx, c.Key, pushes)
	})
}

// Fixes is that of Memory.
func (p *Postgres) Fixes(ctx context.Context) ([]WriteBack, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT id, chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, envelope, coalesce(envelope_tx, ''), coalesce(expire, 0),
			coalesce(accumulate_tx, ''), coalesce(position, 0), receipt, coalesce(given_up_at, 0), created_at FROM kernel_correction_entries ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WriteBack{}
	for rows.Next() {
		var c WriteBack
		if err := rows.Scan(&c.ID, &c.ChainID, &c.Kernel, &c.Kind, &c.TxHash, &c.Evidence, &c.State, &c.Account, &c.Worker, &c.Entry, &c.EntryHash, &c.Envelope, &c.EnvelopeTx, &c.Expire,
			&c.Tx, &c.Position, &c.Receipt, &c.GivenUp, &c.Since); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
