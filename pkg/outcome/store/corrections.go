package store

import (
	"cmp"
	"context"
	"database/sql"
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

// Change is an outcome of a leg that came to count in the place of the one before.
type Change struct {
	Line   int64 // the correction by which it counts
	State  State
	Blocks []Block // those that its evidence rests on; none when it is the leg's own
	// The block of the outcome before that the chain does not have any more, and what it has there.
	Number      uint64
	Hash, Found string
	At          time.Time
}

// Standing is what the lines of a leg come to.
type Standing struct {
	Changes []Change // what came to count after the leg's own outcome, in order
	Now     State    // the last one, or the own one when there is none. Its file may be another than that of the change: the same outcome was shown anew
	Blocks  []Block  // those that Now rests on; none when it is the leg's own
	Stands  bool     // the chain has these blocks, as far as anybody has seen
}

// Stand reads the lines of one leg, which are all of it. The own outcome counts again when the chain has all its blocks again.
func Stand(own State, lines []Correction) (out Standing) {
	of := map[string]int{} // the outcome that rests on a block, by the place of its line; what is not in here is of the own one
	const mine = -1
	owner := func(hash string) int {
		if i, ok := of[hash]; ok {
			return i
		}
		return mine
	}
	gone, now := map[string]Correction{}, mine
	out.Now = own
	newest := func(i int) (last Correction) { // the block of an outcome that was replaced last
		for hash, c := range gone {
			if owner(hash) == i && c.ID > last.ID {
				last = c
			}
		}
		return last
	}
	for i, c := range lines {
		switch c.About {
		case Replaced:
			gone[c.Hash] = c
		case Restored:
			was := gone[c.Hash]
			delete(gone, c.Hash)
			if now != mine && owner(c.Hash) == mine && newest(mine).ID == 0 {
				if out.Now.Evidence != own.Evidence {
					out.Changes = append(out.Changes, Change{Line: c.ID, State: own, Number: c.Number, Hash: was.Found, Found: c.Hash, At: c.At})
				}
				now, out.Now, out.Blocks = mine, own, nil
			}
		case Outcome:
			was := newest(now)
			now = i
			if of[c.Hash] = i; c.State.Evidence != out.Now.Evidence { // else it is the same outcome, with another file
				out.Changes = append(out.Changes, Change{Line: c.ID, State: *c.State, Blocks: c.Blocks, Number: was.Number, Hash: was.Hash, Found: was.Found, At: c.At})
			}
			delete(gone, c.Hash) // what an outcome rests on is on the chain when it is found
			for _, b := range c.Blocks {
				of[b.Hash] = i
				delete(gone, b.Hash)
			}
			out.Now, out.Blocks = *c.State, c.Blocks
		}
	}
	out.Stands = newest(now).ID == 0
	return out
}

// Replacement gives the block of the outcome with this evidence that the chain does not have any more. Where no line names one, because the first outcome holds
// again, it is that of the last change. Evidence that no line has is taken for the leg's own.
func Replacement(own State, lines []Correction, evidence string) Change {
	of, mine := map[string]string{}, own.Evidence
	for _, c := range lines {
		if c.State != nil {
			of[c.Hash] = c.State.Evidence
			for _, b := range c.Blocks {
				if of[b.Hash] == "" {
					of[b.Hash] = c.State.Evidence
				}
			}
		}
	}
	if !slices.ContainsFunc(lines, func(c Correction) bool { return c.State != nil && c.State.Evidence == evidence }) {
		evidence = mine
	}
	for _, c := range slices.Backward(lines) {
		if c.About == Replaced && cmp.Or(of[c.Hash], mine) == evidence {
			return Change{Number: c.Number, Hash: c.Hash, Found: c.Found}
		}
	}
	if all := Stand(own, lines).Changes; len(all) > 0 {
		return all[len(all)-1]
	}
	return Change{}
}

// ByLeg puts lines under their legs.
func ByLeg(list []Correction) map[Key][]Correction {
	out := map[Key][]Correction{}
	for _, c := range list {
		out[c.Key] = append(out[c.Key], c)
	}
	return out
}

// Correct adds a line, together with what the gateway is to hear of it. The file of an outcome is in the store before.
func (m *Memory) Correct(_ context.Context, c Correction, pushes ...[]byte) error {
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
	m.tell(c.Key, pushes)
	return nil
}

func (m *Memory) tell(k Key, pushes [][]byte) {
	for _, body := range pushes {
		m.pushes = append(m.pushes, Push{Key: k, ID: int64(len(m.pushes) + 1), Body: body})
	}
}

// Corrections are all lines, in the order in which they were added.
func (m *Memory) Corrections(context.Context) ([]Correction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.corrections), nil
}

// Correct is that of Memory.
func (p *Postgres) Correct(ctx context.Context, c Correction, pushes ...[]byte) error {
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
	return p.within(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_outcome_corrections (chain_id, kernel, kind, tx_hash, about, block_number, block_hash, found_hash, outcome, blocks, evidence_sha256, file_sha256)
			VALUES ($1, $2, $3, $4, $5, $6, $7, nullif($8, ''), $9, $10, $11, $12)`, n(c.ChainID), c.Kernel, c.Kind, c.TxHash, c.About, n(c.Number), c.Hash, c.Found, state, string(blocks),
			evidence, file); err != nil {
			return err
		}
		return tell(ctx, tx, c.Key, pushes)
	})
}

func tell(ctx context.Context, tx *sql.Tx, k Key, pushes [][]byte) error {
	for _, body := range pushes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_status_pushes (chain_id, kernel, kind, tx_hash, body) VALUES ($1, $2, $3, $4, $5)`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash, body); err != nil {
			return err
		}
	}
	return nil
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
