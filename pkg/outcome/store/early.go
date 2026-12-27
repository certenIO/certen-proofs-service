package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/lib/pq"
)

// Named is a leg with the storage slots that its customer has named, by account, and the blocks for which their proof is kept already.
type Named struct {
	Key
	Want map[common.Address][]common.Hash
	Kept []Early // without the nodes
}

// Early is the proof of the slots of a leg at the block in which its run was seen, taken before that block was final. It is no evidence: whoever uses it compares hash and root
// with the header of the final block, and walks the nodes again.
type Early struct {
	Block      uint64
	Hash, Root common.Hash
	Nodes      [][]byte
	Operator   string // whose node showed the run there
}

// Why the slots of a leg could not be proven while its block was new. NotSeen is for the case that nobody has tried: no look has shown the run in the block that decided the leg.
const (
	StateGone     = "state_gone"
	NoAnswer      = "no_answer"
	TooManyBlocks = "too_many_blocks"
	NotNamed      = "not_named" // a customer has asked for them, no node gave the state any more, and the list of payments has never named them
	NotSeen       = "not_seen"
)

// Reasons are all of them.
var Reasons = []string{StateGone, NoAnswer, TooManyBlocks, NotNamed, NotSeen}

// Unproven is a leg that ran, and whose slots could not be proven while its block was new. Served: they were proven later all the same, with a node that had the state still.
type Unproven struct {
	Key
	Reason string
	Time   uint64 // of the block in which it ran
	Served bool
}

type wish struct {
	until uint64
	want  map[common.Address][]common.Hash
}

// NameSlots keeps what slots a customer has named for a leg that can run until `until`. The first word stands: later ones change nothing.
func (m *Memory) NameSlots(_ context.Context, k Key, until uint64, want map[common.Address][]common.Hash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.wishes[k]; !ok {
		m.wishes[k] = wish{until, maps.Clone(want)}
	}
	return nil
}

// NamedSlots are the legs of a chain with named slots for which a proof may still be taken: those without an outcome that could still run at `since` or later, and those that ran in a
// block of that time or later of which no proof is kept, for a round can see a final block before anybody has looked at the newest ones.
func (m *Memory) NamedSlots(_ context.Context, chainID, since uint64) ([]Named, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Named
	for _, l := range m.legs {
		x, ok := m.wishes[l.Key]
		s := m.states[l.Key]
		lost := s.Status == "executed" && s.Time >= since && !slices.ContainsFunc(m.early[l.Key], func(e Early) bool { return e.Hash == common.HexToHash(s.BlockHash) })
		if !ok || l.ChainID != chainID || x.until < since || s.Status != "" && !lost {
			continue
		}
		one := Named{Key: l.Key, Want: maps.Clone(x.want)}
		for _, e := range m.early[l.Key] {
			one.Kept = append(one.Kept, Early{Block: e.Block, Hash: e.Hash, Root: e.Root, Operator: e.Operator})
		}
		out = append(out, one)
	}
	return out, nil
}

// KeepEarly keeps such a proof beside those of other blocks. One of the same block stays as it is.
func (m *Memory) KeepEarly(_ context.Context, k Key, e Early) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.ContainsFunc(m.early[k], func(x Early) bool { return x.Hash == e.Hash }) {
		m.early[k] = append(m.early[k], e)
	}
	return nil
}

// DropEarly throws the proof of one block away: the chain has replaced it, and the room is needed.
func (m *Memory) DropEarly(_ context.Context, k Key, block common.Hash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.early[k] = slices.DeleteFunc(slices.Clone(m.early[k]), func(x Early) bool { return x.Hash == block })
	return nil
}

// EarlyAt gives the proof that is kept of a leg for the block with this hash, or ErrAbsent.
func (m *Memory) EarlyAt(_ context.Context, k Key, block common.Hash) (Early, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := slices.IndexFunc(m.early[k], func(x Early) bool { return x.Hash == block }); i >= 0 {
		return m.early[k][i], nil
	}
	return Early{}, ErrAbsent
}

// MissSlots keeps why the last try came to nothing. NotNamed is not said of a leg whose slots are named.
func (m *Memory) MissSlots(_ context.Context, k Key, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, named := m.wishes[k]; reason != NotNamed || !named {
		m.missed[k] = reason
	}
	return nil
}

// Unproven are the legs that ran, whose slots were named or asked for, and of whose deciding block there is no early proof. One of which nobody has said why is among them when its block
// is of before `settled`: a look may still come to it.
func (m *Memory) Unproven(_ context.Context, settled uint64) (out []Unproven, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.legs {
		s, why := m.states[l.Key], m.missed[l.Key]
		if _, named := m.wishes[l.Key]; s.Status != "executed" || !named && why == "" ||
			slices.ContainsFunc(m.early[l.Key], func(e Early) bool { return e.Hash == common.HexToHash(s.BlockHash) }) {
			continue
		}
		if why == "" {
			if why = NotSeen; s.Time >= settled {
				continue
			}
		}
		out = append(out, Unproven{l.Key, why, s.Time, s.Evidence != "" && m.slots[s.Evidence] != nil})
	}
	return out, nil
}

// NameSlots is that of Memory.
func (p *Postgres) NameSlots(ctx context.Context, k Key, until uint64, want map[common.Address][]common.Hash) error {
	raw, err := json.Marshal(want)
	if err != nil {
		return err
	}
	return p.exec(ctx, `INSERT INTO kernel_named_slots (chain_id, kernel, kind, tx_hash, not_after, slots) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
		n(k.ChainID), k.Kernel, k.Kind, k.TxHash, n(until), string(raw))
}

// NamedSlots is that of Memory.
func (p *Postgres) NamedSlots(ctx context.Context, chainID, since uint64) ([]Named, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT s.kernel, s.kind, s.tx_hash, s.slots,
			ARRAY(SELECT e.block_number || ' ' || e.block_hash || ' ' || e.state_root || ' ' || e.operator FROM kernel_early_slots e
				WHERE (e.chain_id, e.kernel, e.kind, e.tx_hash) = (s.chain_id, s.kernel, s.kind, s.tx_hash) ORDER BY e.taken_at, e.block_hash)
		FROM kernel_named_slots s JOIN kernel_leg_outcomes l USING (chain_id, kernel, kind, tx_hash)
		WHERE s.chain_id = $1 AND s.not_after >= $2 AND (l.status IS NULL OR l.status = 'executed' AND coalesce(l.deciding_block_time, 0) >= $2 AND NOT EXISTS (
			SELECT 1 FROM kernel_early_slots e WHERE (e.chain_id, e.kernel, e.kind, e.tx_hash, e.block_hash) = (s.chain_id, s.kernel, s.kind, s.tx_hash, l.deciding_block_hash)))
		ORDER BY l.created_at, s.tx_hash, s.kernel, s.kind`, n(chainID), n(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Named
	for rows.Next() {
		one := Named{Key: Key{ChainID: chainID}}
		var raw []byte
		var kept []string
		if err := rows.Scan(&one.Kernel, &one.Kind, &one.TxHash, &raw, pq.Array(&kept)); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &one.Want); err != nil {
			return nil, err
		}
		for _, x := range kept {
			var e Early
			var hash, root string
			if _, err := fmt.Sscan(x, &e.Block, &hash, &root); err != nil {
				return nil, err
			}
			e.Operator = strings.SplitN(x, " ", 4)[3] // it may have spaces
			e.Hash, e.Root = common.HexToHash(hash), common.HexToHash(root)
			one.Kept = append(one.Kept, e)
		}
		out = append(out, one)
	}
	return out, rows.Err()
}

// MissSlots is that of Memory.
func (p *Postgres) MissSlots(ctx context.Context, k Key, reason string) error {
	return p.exec(ctx, `INSERT INTO kernel_unproven_slots AS u (chain_id, kernel, kind, tx_hash, reason) SELECT $1, $2, $3, $4, $5
		WHERE $5 <> 'not_named' OR NOT EXISTS (SELECT 1 FROM kernel_named_slots s WHERE (s.chain_id, s.kernel, s.kind, s.tx_hash) = ($1, $2, $3, $4))
		ON CONFLICT (chain_id, kernel, kind, tx_hash) DO UPDATE SET reason = excluded.reason, said_at = now() WHERE u.reason <> excluded.reason`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash, reason)
}

// Unproven is that of Memory.
func (p *Postgres) Unproven(ctx context.Context, settled uint64) (out []Unproven, err error) {
	rows, err := p.db.QueryContext(ctx, `SELECT chain_id, kernel, kind, tx_hash, coalesce(u.reason, 'not_seen'), coalesce(l.deciding_block_time, 0),
			EXISTS (SELECT 1 FROM kernel_slot_proofs p WHERE p.evidence_sha256 = l.evidence_sha256)
		FROM (SELECT chain_id, kernel, kind, tx_hash FROM kernel_named_slots UNION SELECT chain_id, kernel, kind, tx_hash FROM kernel_unproven_slots) w
			JOIN kernel_leg_outcomes l USING (chain_id, kernel, kind, tx_hash) LEFT JOIN kernel_unproven_slots u USING (chain_id, kernel, kind, tx_hash)
		WHERE l.status = 'executed' AND (u.reason IS NOT NULL OR coalesce(l.deciding_block_time, 0) < $1) AND NOT EXISTS (
			SELECT 1 FROM kernel_early_slots e WHERE (e.chain_id, e.kernel, e.kind, e.tx_hash, e.block_hash) = (l.chain_id, l.kernel, l.kind, l.tx_hash, l.deciding_block_hash))
		ORDER BY l.created_at, tx_hash, kernel, kind`, n(settled))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var x Unproven
		if err := rows.Scan(&x.ChainID, &x.Kernel, &x.Kind, &x.TxHash, &x.Reason, &x.Time, &x.Served); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// KeepEarly is that of Memory.
func (p *Postgres) KeepEarly(ctx context.Context, k Key, e Early) error {
	nodes := make([]hexutil.Bytes, len(e.Nodes))
	for i, x := range e.Nodes {
		nodes[i] = x
	}
	raw, err := json.Marshal(nodes)
	if err != nil {
		return err
	}
	return p.exec(ctx, `INSERT INTO kernel_early_slots (chain_id, kernel, kind, tx_hash, block_number, block_hash, state_root, nodes, operator) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT DO NOTHING`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash, n(e.Block), e.Hash.Hex(), e.Root.Hex(), string(raw), e.Operator)
}

// DropEarly is that of Memory.
func (p *Postgres) DropEarly(ctx context.Context, k Key, block common.Hash) error {
	return p.exec(ctx, `DELETE FROM kernel_early_slots WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND block_hash = $5`,
		n(k.ChainID), k.Kernel, k.Kind, k.TxHash, block.Hex())
}

// EarlyAt is that of Memory.
func (p *Postgres) EarlyAt(ctx context.Context, k Key, block common.Hash) (Early, error) {
	e := Early{Hash: block}
	rows, err := p.db.QueryContext(ctx, `SELECT block_number, state_root, nodes, operator FROM kernel_early_slots
		WHERE chain_id = $1 AND kernel = $2 AND kind = $3 AND tx_hash = $4 AND block_hash = $5`, n(k.ChainID), k.Kernel, k.Kind, k.TxHash, block.Hex())
	if err != nil {
		return e, err
	}
	defer rows.Close()
	if !rows.Next() {
		return e, errors.Join(rows.Err(), ErrAbsent)
	}
	var root string
	var raw []byte
	var nodes []hexutil.Bytes
	if err := rows.Scan(&e.Block, &root, &raw, &e.Operator); err != nil {
		return e, err
	}
	if err := json.Unmarshal(raw, &nodes); err != nil {
		return e, err
	}
	for _, x := range nodes {
		e.Nodes = append(e.Nodes, x)
	}
	e.Root = common.HexToHash(root)
	return e, rows.Err()
}
