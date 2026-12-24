package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

// passed are the phases of a leg whose evidence the separate verifier has verified. Only such evidence is given to anybody.
var passed = []string{Verified, "writing", "written"}

// Whole gives the hash of the newest file that holds the core with this hash, both with 0x, or ErrAbsent when no leg stands on it. The newest is the one with
// the highest finality that the separate verifier has confirmed.
func (m *Memory) Whole(_ context.Context, core string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.states {
		if s.Evidence == core && slices.Contains(passed, s.Phase) {
			if f := m.finality[core]; f.File != "" {
				return f.File, nil
			}
			return s.File, nil
		}
	}
	return "", ErrAbsent
}

// Whole is that of Memory.
func (p *Postgres) Whole(ctx context.Context, core string) (file string, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT coalesce(f.file_sha256, o.file_sha256) FROM kernel_leg_outcomes o
		LEFT JOIN kernel_leg_finality f ON f.evidence_sha256 = o.evidence_sha256 WHERE o.evidence_sha256 = $1 AND o.phase IN ($2, $3, $4) LIMIT 1`,
		core, passed[0], passed[1], passed[2]).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return file, err
}
