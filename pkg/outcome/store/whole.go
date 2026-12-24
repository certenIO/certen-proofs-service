package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

// passed are the phases of a leg whose evidence the separate verifier has verified. Only such evidence is given to anybody.
var passed = []string{Verified, "writing", "written"}

// Whole gives the hash of the file that holds the core with this hash, both with 0x, or ErrAbsent when no leg stands on it.
func (m *Memory) Whole(_ context.Context, core string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.states {
		if s.Evidence == core && slices.Contains(passed, s.Phase) {
			return s.File, nil
		}
	}
	return "", ErrAbsent
}

// Whole is that of Memory.
func (p *Postgres) Whole(ctx context.Context, core string) (file string, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT file_sha256 FROM kernel_leg_outcomes WHERE evidence_sha256 = $1 AND phase IN ($2, $3, $4) LIMIT 1`,
		core, passed[0], passed[1], passed[2]).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return file, err
}
