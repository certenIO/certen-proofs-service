package store

import (
	"context"
	"slices"
)

// Approval gives what was read of who approved a transaction, or ErrAbsent.
func (m *Memory) Approval(_ context.Context, txHash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw, ok := m.approvals[txHash]; ok {
		return slices.Clone(raw), nil
	}
	return nil, ErrAbsent
}

// PutApproval keeps it. The first one stays.
func (m *Memory) PutApproval(_ context.Context, txHash string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.approvals[txHash]; !ok {
		m.approvals[txHash] = slices.Clone(raw)
	}
	return nil
}

// Approval is that of Memory.
func (p *Postgres) Approval(ctx context.Context, txHash string) ([]byte, error) {
	return p.bytes(ctx, `SELECT addition FROM kernel_approvals WHERE tx_hash = $1`, txHash)
}

// PutApproval is that of Memory.
func (p *Postgres) PutApproval(ctx context.Context, txHash string, raw []byte) error {
	return p.exec(ctx, `INSERT INTO kernel_approvals (tx_hash, addition) VALUES ($1, $2) ON CONFLICT DO NOTHING`, txHash, raw)
}
