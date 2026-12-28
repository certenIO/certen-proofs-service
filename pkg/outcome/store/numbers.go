package store

import (
	"context"
	"database/sql"
	"time"
)

// Count is of a leg what the numbers for an operator are made of.
type Count struct {
	Key
	Phase    string
	Found    time.Time // when the worker got the leg
	Decided  uint64    // the time of the block that decides, in seconds; 0: not known
	Evidence string    // the leg's own core
	Level    uint8     // the finality of the newest file of that core; 0: it has none that anybody looked at
}

// Counts are those of every leg, in one read.
func (m *Memory) Counts(context.Context) ([]Count, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Count
	for _, l := range m.legs {
		s := m.states[l.Key]
		out = append(out, Count{l.Key, s.Phase, m.found[l.Key], s.Time, s.Evidence, m.finality[s.Evidence].Level})
	}
	return out, nil
}

// LastWrite is when an entry that this worker sent was last read back from the account, or the zero time.
func (m *Memory) LastWrite(context.Context) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wrote, nil
}

// Counts are those of Memory.
func (p *Postgres) Counts(ctx context.Context) ([]Count, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT o.chain_id, o.kernel, o.kind, o.tx_hash, coalesce(o.phase, ''), o.created_at, coalesce(o.deciding_block_time, 0), coalesce(o.evidence_sha256, ''), coalesce(f.level, 0)
		FROM kernel_leg_outcomes o LEFT JOIN kernel_leg_finality f ON f.evidence_sha256 = o.evidence_sha256`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.ChainID, &c.Kernel, &c.Kind, &c.TxHash, &c.Phase, &c.Found, &c.Decided, &c.Evidence, &c.Level); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastWrite is that of Memory. A row without an envelope is of an entry that somebody else has written.
func (p *Postgres) LastWrite(ctx context.Context) (time.Time, error) {
	var at sql.NullTime
	err := p.db.QueryRowContext(ctx, `SELECT max(ended_at) FROM (SELECT ended_at FROM kernel_write_backs WHERE state = 'written' AND envelope IS NOT NULL
		UNION ALL SELECT ended_at FROM kernel_correction_entries WHERE state = 'written' AND envelope IS NOT NULL) x`).Scan(&at)
	return at.Time, err
}
