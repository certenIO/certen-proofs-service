package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

func sum(raw []byte) string {
	h := sha256.Sum256(raw)
	return "0x" + hex.EncodeToString(h[:])
}

// SlotProof gives the kept addition with the storage slots of a core, or ErrAbsent.
func (m *Memory) SlotProof(_ context.Context, core string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw, ok := m.slots[core]; ok {
		return slices.Clone(raw), nil
	}
	return nil, ErrAbsent
}

// PutSlotProof keeps it, in place of the one with the hash `was`; that is empty when there was none. ErrMoved: there is another one by now, and nothing is written.
func (m *Memory) PutSlotProof(_ context.Context, core, was string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.slots[core]; ok != (was != "") || ok && sum(old) != was {
		return ErrMoved
	}
	m.slots[core] = slices.Clone(raw)
	return nil
}

// SlotProofs gives the hash of the kept addition of every core that has one.
func (m *Memory) SlotProofs(context.Context) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for core, raw := range m.slots {
		out[core] = sum(raw)
	}
	return out, nil
}

// SlotProof is that of Memory.
func (p *Postgres) SlotProof(ctx context.Context, core string) ([]byte, error) {
	return p.bytes(ctx, `SELECT addition FROM kernel_slot_proofs WHERE evidence_sha256 = $1`, core)
}

// PutSlotProof is that of Memory.
func (p *Postgres) PutSlotProof(ctx context.Context, core, was string, raw []byte) error {
	query, args := `INSERT INTO kernel_slot_proofs (evidence_sha256, sha256, addition) VALUES ($1, $2, $3) ON CONFLICT (evidence_sha256) DO NOTHING`, []any{core, sum(raw), raw}
	if was != "" {
		query, args = `UPDATE kernel_slot_proofs SET sha256 = $2, addition = $3, updated_at = now() WHERE evidence_sha256 = $1 AND sha256 = $4`, append(args, was)
	}
	res, err := p.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if c, err := res.RowsAffected(); err != nil || c == 1 {
		return err
	}
	return ErrMoved
}

// SlotProofs is that of Memory.
func (p *Postgres) SlotProofs(ctx context.Context) (map[string]string, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT evidence_sha256, sha256 FROM kernel_slot_proofs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var core, hash string
		if err := rows.Scan(&core, &hash); err != nil {
			return nil, err
		}
		out[core] = hash
	}
	return out, rows.Err()
}
