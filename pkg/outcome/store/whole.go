package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
)

// passed are the phases of a leg whose evidence the separate verifier has verified. Only such evidence is given to anybody.
var passed = []string{Verified, "writing", "written"}

// Whole gives the hash of the newest file that holds the core with this hash, both with 0x, or ErrAbsent when no leg stands on it. The newest is the one with
// the highest finality that the separate verifier has confirmed, else that of the last line with this core: the same outcome may have been shown anew. So it is
// for the core of a corrected outcome. A file with finality does not count while the chain does not have a block on which it rests: its level is that of a block that is
// gone, and the finality keeper makes another one.
func (m *Memory) Whole(_ context.Context, core string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range slices.Backward(m.corrections) {
		if c.State != nil && c.State.Evidence == core {
			return m.best(c.Key, core, c.State.File), nil
		}
	}
	for k, s := range m.states {
		if s.Evidence == core && slices.Contains(passed, s.Phase) {
			return m.best(k, core, s.File), nil
		}
	}
	return "", ErrAbsent
}

// best is the file with finality of a core of this leg when the chain has all its blocks, as far as the lines say, and else this one.
func (m *Memory) best(k Key, core, file string) string {
	f := m.finality[core]
	for _, b := range f.Blocks {
		about := ""
		for _, c := range m.corrections {
			if c.Key == k && c.Hash == b.Hash && c.About != Outcome {
				about = c.About
			}
		}
		if about == Replaced {
			return file
		}
	}
	return cmp.Or(f.File, file)
}

// Whole is that of Memory.
func (p *Postgres) Whole(ctx context.Context, core string) (file string, err error) {
	err = p.db.QueryRowContext(ctx, `SELECT coalesce((SELECT f.file_sha256 FROM kernel_leg_finality f WHERE f.evidence_sha256 = $1 AND NOT EXISTS (
			SELECT 1 FROM jsonb_array_elements(f.blocks) b CROSS JOIN LATERAL (SELECT r.about FROM kernel_outcome_corrections r
				WHERE (r.chain_id, r.kernel, r.kind, r.tx_hash) = (x.chain_id, x.kernel, x.kind, x.tx_hash) AND r.block_hash = b->>'hash' AND r.about <> 'outcome' ORDER BY r.id DESC LIMIT 1) last
			WHERE last.about = 'block_replaced')), x.file)
		FROM ((SELECT c.chain_id, c.kernel, c.kind, c.tx_hash, c.file_sha256 AS file, 1 AS place FROM kernel_outcome_corrections c WHERE c.evidence_sha256 = $1 ORDER BY c.id DESC LIMIT 1)
			UNION ALL (SELECT o.chain_id, o.kernel, o.kind, o.tx_hash, o.file_sha256, 2 FROM kernel_leg_outcomes o WHERE o.evidence_sha256 = $1 AND o.phase IN ($2, $3, $4) LIMIT 1)) x
		ORDER BY x.place LIMIT 1`,
		core, passed[0], passed[1], passed[2]).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return file, err
}

// Accepted gives the bytes of a file that the separate verifier has accepted: the own one of a leg whose evidence is verified, or one with finality of
// its core, and so of a corrected outcome. One with finality is given for ever, also when a newer one took its place: somebody may have kept its hash. The file that the row
// of a core names counts as well: an older version of the program, which knows no list of these files, may have written it. ErrAbsent for every other, also when the store has it.
func (m *Memory) Accepted(_ context.Context, file string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.states {
		if slices.Contains(passed, s.Phase) && file != "" && (s.File == file || s.Evidence != "" && m.shown(file, s.Evidence)) {
			if raw, ok := m.files["file/"+file]; ok {
				return raw, nil
			}
		}
	}
	for _, c := range m.corrections {
		if raw, ok := m.files["file/"+file]; ok && c.State != nil && (c.State.File == file || m.shown(file, c.State.Evidence)) {
			return raw, nil
		}
	}
	return nil, ErrAbsent
}

// shown says whether this is a file with finality of a core.
func (m *Memory) shown(file, core string) bool {
	return m.accepted[file] == core || m.finality[core].File == file
}

// Accepted is that of Memory.
func (p *Postgres) Accepted(ctx context.Context, file string) (raw []byte, err error) {
	err = p.db.QueryRowContext(ctx, `WITH shown AS (SELECT file_sha256, evidence_sha256 FROM kernel_accepted_files WHERE file_sha256 = $1
			UNION ALL SELECT file_sha256, evidence_sha256 FROM kernel_leg_finality WHERE file_sha256 = $1)
		SELECT e.bytes FROM kernel_evidence e WHERE e.sha256 = $1 AND (
		EXISTS (SELECT 1 FROM kernel_leg_outcomes o WHERE o.file_sha256 = $1 AND o.phase IN ($2, $3, $4)) OR
		EXISTS (SELECT 1 FROM shown f JOIN kernel_leg_outcomes o ON o.evidence_sha256 = f.evidence_sha256 WHERE o.phase IN ($2, $3, $4)) OR
		EXISTS (SELECT 1 FROM kernel_outcome_corrections c WHERE c.file_sha256 = $1) OR
		EXISTS (SELECT 1 FROM shown f JOIN kernel_outcome_corrections c ON c.evidence_sha256 = f.evidence_sha256))`,
		file, passed[0], passed[1], passed[2]).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAbsent
	}
	return raw, err
}
