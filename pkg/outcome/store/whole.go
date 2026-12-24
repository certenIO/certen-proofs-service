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
// the highest finality that the separate verifier has confirmed, else that of the last line with this core: the same outcome may have been shown anew. So it is
// for the core of a corrected outcome.
func (m *Memory) Whole(_ context.Context, core string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range slices.Backward(m.corrections) {
		if c.State != nil && c.State.Evidence == core {
			if f := m.finality[core]; f.File != "" {
				return f.File, nil
			}
			return c.State.File, nil
		}
	}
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
	err = p.db.QueryRowContext(ctx, `SELECT file FROM (
		(SELECT coalesce(f.file_sha256, c.file_sha256) AS file, 1 AS place FROM kernel_outcome_corrections c
			LEFT JOIN kernel_leg_finality f ON f.evidence_sha256 = c.evidence_sha256 WHERE c.evidence_sha256 = $1 ORDER BY c.id DESC LIMIT 1)
		UNION ALL (SELECT coalesce(f.file_sha256, o.file_sha256), 2 FROM kernel_leg_outcomes o
			LEFT JOIN kernel_leg_finality f ON f.evidence_sha256 = o.evidence_sha256 WHERE o.evidence_sha256 = $1 AND o.phase IN ($2, $3, $4) LIMIT 1)) x ORDER BY place LIMIT 1`,
		core, passed[0], passed[1], passed[2]).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return file, err
}

// Accepted gives the bytes of a file that the separate verifier has accepted: the own one of a leg whose evidence is verified, or the newest with finality of
// its core, and so of a corrected outcome. ErrAbsent for every other, also when the store has it.
func (m *Memory) Accepted(_ context.Context, file string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.states {
		if slices.Contains(passed, s.Phase) && file != "" && (s.File == file || m.finality[s.Evidence].File == file) {
			if raw, ok := m.files["file/"+file]; ok {
				return raw, nil
			}
		}
	}
	for _, c := range m.corrections {
		if raw, ok := m.files["file/"+file]; ok && c.State != nil && (c.State.File == file || m.finality[c.State.Evidence].File == file) {
			return raw, nil
		}
	}
	return nil, ErrAbsent
}

// Accepted is that of Memory.
func (p *Postgres) Accepted(ctx context.Context, file string) (raw []byte, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT e.bytes FROM kernel_evidence e WHERE e.sha256 = $1 AND (
		EXISTS (SELECT 1 FROM kernel_leg_outcomes o WHERE o.file_sha256 = $1 AND o.phase IN ($2, $3, $4)) OR
		EXISTS (SELECT 1 FROM kernel_leg_finality f JOIN kernel_leg_outcomes o ON o.evidence_sha256 = f.evidence_sha256 WHERE f.file_sha256 = $1 AND o.phase IN ($2, $3, $4)) OR
		EXISTS (SELECT 1 FROM kernel_outcome_corrections c WHERE c.file_sha256 = $1) OR
		EXISTS (SELECT 1 FROM kernel_leg_finality f JOIN kernel_outcome_corrections c ON c.evidence_sha256 = f.evidence_sha256 WHERE f.file_sha256 = $1))`,
		file, passed[0], passed[1], passed[2]).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return raw, err
}
