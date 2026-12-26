package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/certen/proofs-service/lift/pkg/database"
	"github.com/certen/proofs-service/lift/pkg/finality"
)

// Finality is how final the blocks are that a core rests on. Nothing in it is trusted without a look at the file, and all of it can be made again.
type Finality struct {
	Core   string // the hash of the core
	Blocks []Block
	// Level is what the separate verifier gave File, and By which build of the worker asked it. 1: there is no such file.
	Level uint8
	File  string
	By    string
	Waits string // for what the next level waits, for people
}

// Block is a block that a core rests on, by the separate verifier's word.
type Block struct {
	Hash   string `json:"hash"`
	Number string `json:"number"`
	Role   string `json:"role"`
	// Gone: the file of a corrected outcome names this block, and the chain did not have it any more when a person decided for the evidence. Of a line only: see Standing.
	Gone bool `json:"gone,omitempty"`
}

func (f Finality) check() error {
	if has := f.File != ""; f.Level < 1 || f.Level > 3 || (f.Level > 1) != has || (f.By != "") != has {
		return errors.New("a level above 1 has a file that somebody has checked, and level 1 has none")
	}
	return nil
}

func addition(chainID uint64, block string, level uint8) string {
	return fmt.Sprint(chainID, "/", block, "/", level)
}

// Finality gives the row of a core, or ErrAbsent.
func (m *Memory) Finality(_ context.Context, core string) (Finality, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.finality[core]
	if !ok {
		return f, ErrAbsent
	}
	f.Blocks = slices.Clone(f.Blocks)
	return f, nil
}

// SetFinality writes the row of a core, in place of an older one.
func (m *Memory) SetFinality(_ context.Context, f Finality) error {
	if err := f.check(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f.Blocks = slices.Clone(f.Blocks)
	if m.finality[f.Core] = f; f.File != "" {
		m.accepted[f.File] = f.Core
	}
	return nil
}

// Disown takes a file out of those that are given.
func (m *Memory) Disown(_ context.Context, file string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.accepted, file)
	return nil
}

// Addition gives the proof that a block has a level, or ErrAbsent.
func (m *Memory) Addition(_ context.Context, chainID uint64, block string, level uint8) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw, ok := m.proofs[addition(chainID, block, level)]; ok {
		return slices.Clone(raw), nil
	}
	return nil, ErrAbsent
}

// PutAddition keeps a proof, in place of an older one.
func (m *Memory) PutAddition(_ context.Context, chainID, _ uint64, block string, level uint8, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proofs[addition(chainID, block, level)] = slices.Clone(raw)
	return nil
}

// Captures is where the finality library keeps what it saw on Ethereum Sepolia.
func (m *Memory) Captures() finality.CaptureStore { return m.captures }

// Finality is that of Memory.
func (p *Postgres) Finality(ctx context.Context, core string) (Finality, error) {
	f := Finality{Core: core}
	var blocks []byte
	err := p.db.QueryRowContext(ctx, `SELECT blocks, level, coalesce(file_sha256, ''), coalesce(checked_by, ''), coalesce(waits, '') FROM kernel_leg_finality
		WHERE evidence_sha256 = $1`, core).Scan(&blocks, &f.Level, &f.File, &f.By, &f.Waits)
	if errors.Is(err, sql.ErrNoRows) {
		return Finality{}, ErrAbsent
	}
	if err != nil {
		return Finality{}, err
	}
	return f, json.Unmarshal(blocks, &f.Blocks)
}

// SetFinality is that of Memory.
func (p *Postgres) SetFinality(ctx context.Context, f Finality) error {
	if err := f.check(); err != nil {
		return err
	}
	blocks, err := json.Marshal(append([]Block{}, f.Blocks...))
	if err != nil {
		return err
	}
	return p.within(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_leg_finality (evidence_sha256, blocks, level, file_sha256, checked_by, waits, updated_at)
		VALUES ($1, $2, $3, nullif($4, ''), nullif($5, ''), nullif($6, ''), $7)
		ON CONFLICT (evidence_sha256) DO UPDATE SET blocks = excluded.blocks, level = excluded.level, file_sha256 = excluded.file_sha256,
			checked_by = excluded.checked_by, waits = excluded.waits, updated_at = excluded.updated_at`, f.Core, string(blocks), f.Level, f.File, f.By, f.Waits, now()); err != nil || f.File == "" {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO kernel_accepted_files (file_sha256, evidence_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING`, f.File, f.Core)
		return err
	})
}

// Disown is that of Memory.
func (p *Postgres) Disown(ctx context.Context, file string) error {
	return p.exec(ctx, `DELETE FROM kernel_accepted_files WHERE file_sha256 = $1`, file)
}

// Addition is that of Memory.
func (p *Postgres) Addition(ctx context.Context, chainID uint64, block string, level uint8) ([]byte, error) {
	return p.bytes(ctx, `SELECT evidence FROM kernel_finality_additions WHERE chain_id = $1 AND block_hash = $2 AND level = $3`, n(chainID), block, level)
}

// PutAddition is that of Memory.
func (p *Postgres) PutAddition(ctx context.Context, chainID, number uint64, block string, level uint8, raw []byte) error {
	sum := sha256.Sum256(raw)
	return p.exec(ctx, `INSERT INTO kernel_finality_additions (chain_id, block_hash, level, number, evidence, sha256, made_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (chain_id, block_hash, level) DO UPDATE SET number = excluded.number, evidence = excluded.evidence, sha256 = excluded.sha256, made_at = excluded.made_at`,
		n(chainID), block, level, n(number), raw, "0x"+hex.EncodeToString(sum[:]), now())
}

// Captures is that of Memory.
func (p *Postgres) Captures() finality.CaptureStore {
	return database.NewFinalityCaptureStore(database.NewClientFromDB(p.db))
}
