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

// PutSlotProof keeps it, in place of an older one.
func (m *Memory) PutSlotProof(_ context.Context, core string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
func (p *Postgres) PutSlotProof(ctx context.Context, core string, raw []byte) error {
	return p.exec(ctx, `INSERT INTO kernel_slot_proofs (evidence_sha256, sha256, addition) VALUES ($1, $2, $3)
		ON CONFLICT (evidence_sha256) DO UPDATE SET sha256 = excluded.sha256, addition = excluded.addition, updated_at = now()`, core, sum(raw), raw)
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
