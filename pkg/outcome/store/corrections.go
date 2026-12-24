package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// What a correction says of a leg (DESIGN WP9).
const (
	Replaced = "block_replaced" // the chain has another block in the place of one that the evidence rests on
	Restored = "block_restored" // it has the block again
	Outcome  = "outcome"        // what the chain as it is now says of the leg, with new evidence that the separate verifier has verified
)

// Correction is a line under a leg whose evidence is finished. The leg's own row, its evidence and its entry stay what they are: the lines are only ever
// added, and the last ones count.
type Correction struct {
	Key
	ID     int64
	About  string
	Number uint64 // the block that was replaced or restored; of an outcome, the one that decides
	Hash   string // its hash in the evidence
	Found  string // what the chain has in its place
	State  *State // of an outcome only
	Blocks []Block
	At     time.Time
}

func (c Correction) check() error {
	switch {
	case c.Hash == "":
		return errors.New("a correction without a block")
	case c.About == Replaced && c.Found != "" && c.Found != c.Hash && c.State == nil:
	case c.About == Restored && c.Found == "" && c.State == nil:
	case c.About == Outcome && c.Found == "" && c.State != nil && c.State.Phase == Verified && c.State.Evidence != "" && c.State.File != "" && c.State.BlockHash == c.Hash:
	default:
		return errors.New("a correction that says nothing, or two things")
	}
	return nil
}

// Correct adds a line. The file of an outcome is in the store before.
func (m *Memory) Correct(_ context.Context, c Correction) error {
	if err := c.check(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.states[c.Key]; !ok {
		return ErrAbsent
	}
	if c.State != nil {
		s := *c.State
		c.State = &s
		if _, ok := m.files["file/"+s.File]; !ok {
			return ErrAbsent
		}
	}
	c.ID, c.Blocks, c.At = int64(len(m.corrections)+1), slices.Clone(c.Blocks), now()
	m.corrections = append(m.corrections, c)
	return nil
}

// Corrections are all lines, in the order in which they were added.
func (m *Memory) Corrections(context.Context) ([]Correction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.corrections), nil
}

// Correct is that of Memory.
func (p *Postgres) Correct(ctx context.Context, c Correction) error {
	if err := c.check(); err != nil {
		return err
	}
	var state, evidence, file any
	if c.State != nil {
		raw, err := json.Marshal(c.State)
		if err != nil {
			return err
		}
		state, evidence, file = string(raw), c.State.Evidence, c.State.File
	}
	blocks, err := json.Marshal(append([]Block{}, c.Blocks...))
	if err != nil {
		return err
	}
	return p.exec(ctx, `INSERT INTO kernel_outcome_corrections (chain_id, kernel, kind, tx_hash, about, block_number, block_hash, found_hash, outcome, blocks, evidence_sha256, file_sha256)
		VALUES ($1, $2, $3, $4, $5, $6, $7, nullif($8, ''), $9, $10, $11, $12)`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.About, n(c.Number), c.Hash, c.Found, state, string(blocks),
		evidence, file)
}

// Corrections is that of Memory.
func (p *Postgres) Corrections(ctx context.Context) ([]Correction, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT id, chain_id, kernel, kind, tx_hash, about, block_number, block_hash, coalesce(found_hash, ''), outcome, blocks, created_at
		FROM kernel_outcome_corrections ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Correction
	for rows.Next() {
		var c Correction
		var state, blocks []byte
		if err := rows.Scan(&c.ID, &c.ChainID, &c.Kernel, &c.Kind, &c.TxHash, &c.About, &c.Number, &c.Hash, &c.Found, &state, &blocks, &c.At); err != nil {
			return nil, err
		}
		if state != nil {
			c.State = &State{}
			if err := json.Unmarshal(state, c.State); err != nil {
				return nil, err
			}
		}
		if err := json.Unmarshal(blocks, &c.Blocks); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
