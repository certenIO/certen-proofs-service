// Package store is what the outcome worker keeps (C07 DESIGN.md 3.0, 3.1): the legs it watches, the files it made, and what it has read of the
// chains. Nothing in it decides anything. A row lost or out of date is read again from the chain, so a worker may stop between any two writes.
package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/lights"
)

// Key names a leg.
type Key struct {
	ChainID uint64
	Kernel  string
	Kind    uint8
	TxHash  string
}

// Leg is a leg to watch, with what Accumulate says of it.
type Leg struct {
	Key
	Index     int
	Operators int // how many operators' Accumulate nodes gave the record
	Record    accumulate.Record
}

// Phases of DESIGN 2.1 that the worker sets before it writes to Accumulate. A leg without an answer has none.
const (
	Open     = ""
	Observed = "observed"
	Built    = "evidence_built"
	Verified = "verified" // set by the gate only
	Held     = "held"
)

// State is how far a leg is. The outcome stands in it as soon as the chain has given it, held or not.
type State struct {
	Phase, Hold, Detail   string
	Status, Reason        string
	Authorization, Effect string
	Block                 uint64
	BlockHash, Tx         string
	Leaf                  string
	Evidence              string
	Size                  int
}

// Push is a message for the gateway about a leg. ID gives the order in which they were made.
type Push struct {
	Key
	ID   int64
	Body []byte
	End  string
}

// How a push ends. Until then it waits.
const (
	Taken   = "taken"
	Refused = "refused" // the gateway has other facts: an alarm, and the leg's later messages are not sent
)

// Addition is a state or records file for a core, taken at block Number.
type Addition struct {
	Kind      string
	BlockHash string
	Number    uint64
	Bytes     []byte
}

// ErrAbsent: there is no such row.
var ErrAbsent = errors.New("not in the store")

// Store is the worker's own database. Files and additions are written once: putting one again changes nothing.
type Store interface {
	AddLeg(context.Context, Leg) error
	Legs(context.Context) ([]Leg, error) // those without finished evidence, oldest first
	State(context.Context, Key) (State, error)
	SetState(ctx context.Context, k Key, s State, pushes ...[]byte) error // all or nothing
	Pushes(context.Context, Key) ([]Push, error)                          // all ever made for a leg, in order
	WaitingPushes(context.Context) ([]Push, error)                        // in order, without the legs that have a refused one
	EndPush(ctx context.Context, id int64, end string) error

	PutFile(ctx context.Context, hash string, raw []byte) error
	File(ctx context.Context, hash string) ([]byte, error)
	PutAddition(ctx context.Context, core string, a Addition) error
	Additions(ctx context.Context, core string) ([]Addition, error)
	PutControl(ctx context.Context, chainID uint64, kernel, txHash string, raw []byte) error
	Control(ctx context.Context, chainID uint64, kernel, txHash string) ([]byte, error)
	PutHop(ctx context.Context, chainID uint64, client string, from, to uint64, raw []byte) error
	Hop(ctx context.Context, chainID uint64, client string, from, to uint64) ([]byte, error)

	// Logs are all logs of an address up to the cursor. AddLogs adds those of the blocks after `from` up to `to` for several addresses that
	// stand at `from`, and moves them there, or does nothing.
	Logs(ctx context.Context, chainID uint64, address common.Address) (lights.Cursor, []types.Log, error)
	AddLogs(ctx context.Context, chainID uint64, addresses []common.Address, from, to lights.Cursor, logs []types.Log) error
	DropLogs(ctx context.Context, chainID uint64, address common.Address) error
	PutTransaction(ctx context.Context, hash common.Hash, raw []byte) error
	Transaction(ctx context.Context, hash common.Hash) ([]byte, error)
}

// ErrMoved: another writer has moved the cursor.
var ErrMoved = errors.New("the cursor has moved")

type place struct {
	chainID uint64
	address common.Address
}

type progress struct {
	cursor lights.Cursor
	logs   []types.Log
}

// Memory is a store without a disk, for one leg at a time and for tests.
type Memory struct {
	mu        sync.Mutex
	legs      []Leg
	states    map[Key]State
	pushes    []Push
	files     map[string][]byte // files, controls, hops and transactions, by a name with their kind
	additions map[string][]Addition
	progress  map[place]progress
}

// NewMemory is an empty one.
func NewMemory() *Memory {
	return &Memory{states: map[Key]State{}, files: map[string][]byte{}, additions: map[string][]Addition{}, progress: map[place]progress{}}
}

func (m *Memory) AddLeg(_ context.Context, l Leg) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.states[l.Key]; !ok {
		m.legs, m.states[l.Key] = append(m.legs, l), State{}
	}
	return nil
}

func (m *Memory) Legs(context.Context) ([]Leg, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Leg
	for _, l := range m.legs {
		if p := m.states[l.Key].Phase; p != Built && p != Verified {
			out = append(out, l)
		}
	}
	return out, nil
}

func (m *Memory) State(_ context.Context, k Key) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.states[k]; ok {
		return s, nil
	}
	return State{}, ErrAbsent
}

func (m *Memory) SetState(_ context.Context, k Key, s State, pushes ...[]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.states[k]; !ok {
		return ErrAbsent
	}
	m.states[k] = s
	for _, body := range pushes {
		m.pushes = append(m.pushes, Push{Key: k, ID: int64(len(m.pushes) + 1), Body: body})
	}
	return nil
}

func (m *Memory) Pushes(_ context.Context, k Key) ([]Push, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.pushes), func(p Push) bool { return p.Key != k }), nil
}

func (m *Memory) WaitingPushes(context.Context) ([]Push, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.pushes), func(p Push) bool {
		return p.End != "" || slices.ContainsFunc(m.pushes, func(q Push) bool { return q.Key == p.Key && q.End == Refused })
	}), nil
}

func (m *Memory) EndPush(_ context.Context, id int64, end string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > int64(len(m.pushes)) {
		return ErrAbsent
	}
	m.pushes[id-1].End = end
	return nil
}

func (m *Memory) put(name string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; !ok {
		m.files[name] = append([]byte{}, raw...)
	}
	return nil
}

func (m *Memory) get(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw, ok := m.files[name]; ok {
		return raw, nil
	}
	return nil, ErrAbsent
}

func controlName(chainID uint64, kernel, txHash string) string {
	return fmt.Sprint("control/", chainID, "/", kernel, "/", txHash)
}

func hopName(chainID uint64, client string, from, to uint64) string {
	return fmt.Sprint("hop/", chainID, "/", client, "/", from, "/", to)
}

func (m *Memory) PutFile(_ context.Context, hash string, raw []byte) error {
	return m.put("file/"+hash, raw)
}
func (m *Memory) File(_ context.Context, hash string) ([]byte, error) { return m.get("file/" + hash) }
func (m *Memory) PutControl(_ context.Context, chainID uint64, kernel, txHash string, raw []byte) error {
	return m.put(controlName(chainID, kernel, txHash), raw)
}
func (m *Memory) Control(_ context.Context, chainID uint64, kernel, txHash string) ([]byte, error) {
	return m.get(controlName(chainID, kernel, txHash))
}
func (m *Memory) PutHop(_ context.Context, chainID uint64, client string, from, to uint64, raw []byte) error {
	return m.put(hopName(chainID, client, from, to), raw)
}
func (m *Memory) Hop(_ context.Context, chainID uint64, client string, from, to uint64) ([]byte, error) {
	return m.get(hopName(chainID, client, from, to))
}
func (m *Memory) PutTransaction(_ context.Context, hash common.Hash, raw []byte) error {
	return m.put("tx/"+hash.Hex(), raw)
}
func (m *Memory) Transaction(_ context.Context, hash common.Hash) ([]byte, error) {
	return m.get("tx/" + hash.Hex())
}

func (m *Memory) PutAddition(_ context.Context, core string, a Addition) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.additions[core] {
		if x.Kind == a.Kind && x.BlockHash == a.BlockHash {
			return nil
		}
	}
	m.additions[core] = append(m.additions[core], a)
	sort.SliceStable(m.additions[core], func(i, j int) bool { return m.additions[core][i].Number < m.additions[core][j].Number })
	return nil
}

func (m *Memory) Additions(_ context.Context, core string) ([]Addition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Addition{}, m.additions[core]...), nil
}

func (m *Memory) Logs(_ context.Context, chainID uint64, a common.Address) (lights.Cursor, []types.Log, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.progress[place{chainID, a}]
	return p.cursor, append([]types.Log{}, p.logs...), nil
}

func (m *Memory) AddLogs(_ context.Context, chainID uint64, addresses []common.Address, from, to lights.Cursor, logs []types.Log) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range addresses {
		if m.progress[place{chainID, a}].cursor != from {
			return ErrMoved
		}
	}
	for _, a := range addresses {
		p := m.progress[place{chainID, a}]
		p.cursor = to
		for _, l := range logs {
			if l.Address == a {
				p.logs = append(p.logs, l)
			}
		}
		m.progress[place{chainID, a}] = p
	}
	return nil
}

func (m *Memory) DropLogs(_ context.Context, chainID uint64, a common.Address) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.progress, place{chainID, a})
	return nil
}

// now is when a row was written: for people only.
func now() time.Time { return time.Now().UTC() }
