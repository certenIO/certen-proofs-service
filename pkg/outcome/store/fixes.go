package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// The entries on the account that correct an entry of a leg (entry.Fix). Each is claimed like the entry of a leg, with rows of its own: the leg's row and the
// row of its entry stay what they are. This store claims one for each entry that is corrected, for ever, but for those that can come to nothing any more. Another
// worker with a store of its own may have corrected the same entry: both stand on the account, and ChainEnd has the rule which one counts.

func (m *Memory) fixOf(k Key, hash string) *WriteBack {
	for i := range m.fixes {
		if x := &m.fixes[i]; x.Key == k && x.EntryHash == hash && x.State != NotSent {
			return x
		}
	}
	return nil
}

// ChainEnd gives the correction of a leg that counts last, or nil when there is none: that of entry.Chain, by the rows. first is the hash of the leg's entry.
func ChainEnd(first string, rows []WriteBack) *WriteBack {
	rows = slices.DeleteFunc(slices.Clone(rows), func(c WriteBack) bool { return c.State != Landed })
	slices.SortStableFunc(rows, func(a, b WriteBack) int { return cmp.Compare(a.Position, b.Position) })
	var end *WriteBack
	for i := range rows {
		if rows[i].Corrects == first && first != "" {
			first, end = rows[i].EntryHash, &rows[i]
		}
	}
	return end
}

func (c WriteBack) claims() error {
	if len(c.Envelope) == 0 || c.EnvelopeTx == "" || c.Expire == 0 || c.Evidence == "" || c.Corrects == "" {
		return errors.New("a claim without a signed envelope, its evidence, or the entry that it corrects")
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
	if slices.ContainsFunc(m.fixes, func(x WriteBack) bool {
		return x.EnvelopeTx == c.EnvelopeTx || x.Key == c.Key && (x.State == Claimed || x.State == Landed && (x.Corrects == c.Corrects || x.EntryHash == c.EntryHash))
	}) {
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
	was := m.fixOf(c.Key, c.EntryHash)
	if was != nil && was.State != Claimed {
		return ErrClaimed
	}
	if was == nil {
		c.ID, c.Since, c.Envelope, c.EnvelopeTx, c.Expire = int64(len(m.fixes)+1), now(), nil, "", 0
		m.fixes = append(m.fixes, c)
		was = &m.fixes[len(m.fixes)-1]
	}
	was.State, was.Tx, was.Position, was.Receipt = Landed, c.Tx, c.Position, bytes.Clone(c.Receipt)
	if len(was.Envelope) > 0 {
		m.wrote = now()
	}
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
	var corrected bool // by another worker, as this one has read it
	if err := p.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kernel_correction_entries WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND corrects = $5 AND state = 'written')`,
		n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Corrects).Scan(&corrected); err != nil {
		return err
	}
	if corrected {
		return ErrClaimed
	}
	err := one(p.db.ExecContext(ctx, `INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, envelope, envelope_tx, expire, corrects)
		SELECT chain_id, kernel, kind, tx_hash, $5, 'claimed', $6, $7, $8, $9, $10, $11, $12, $13 FROM kernel_leg_outcomes
		WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND phase = 'written'`,
		n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Evidence, c.Account, c.Worker, c.Entry, c.EntryHash, c.Envelope, c.EnvelopeTx, n(c.Expire), c.Corrects))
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
			WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND entry_hash = $5 AND state = 'claimed'`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.EntryHash,
			c.Tx, n(c.Position), string(c.Receipt), now()))
		if errors.Is(err, ErrAbsent) {
			_, err = tx.ExecContext(ctx, `INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, state, account, worker, entry, entry_hash, accumulate_tx, position, receipt, ended_at, corrects)
				VALUES ($1, $2, $3, $4, $5, 'written', $6, $7, $8, $9, $10, $11, $12, $13, nullif($14, ''))`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.Evidence, c.Account, c.Worker, c.Entry, c.EntryHash,
				c.Tx, n(c.Position), string(c.Receipt), now(), c.Corrects)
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
			coalesce(accumulate_tx, ''), coalesce(position, 0), receipt, coalesce(given_up_at, 0), created_at, coalesce(corrects, '') FROM kernel_correction_entries ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WriteBack{}
	for rows.Next() {
		var c WriteBack
		if err := rows.Scan(&c.ID, &c.ChainID, &c.Kernel, &c.Kind, &c.TxHash, &c.Evidence, &c.State, &c.Account, &c.Worker, &c.Entry, &c.EntryHash, &c.Envelope, &c.EnvelopeTx, &c.Expire,
			&c.Tx, &c.Position, &c.Receipt, &c.GivenUp, &c.Since, &c.Corrects); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
