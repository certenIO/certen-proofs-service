// Package store is what the outcome worker keeps (C07 DESIGN.md 3.0, 3.1): the legs it watches, the files it made, and what it has read of the
// chains. Nothing in it decides anything. A row lost or out of date is read again from the chain, so a worker may stop between any two writes.
package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/finality"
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

// Elsewhere is a leg that another writer serves, named By. It is never a row of the store: it is read from Accumulate
// and the config again after each start, and the report of the last run says which payments to read.
type Elsewhere struct {
	Tx      string `json:"tx"`
	Leg     int    `json:"leg"`
	ChainID uint64 `json:"chainId"`
	By      string `json:"by"`
}

// Phases of DESIGN 2.1. A leg without an answer has none.
const (
	Open     = ""
	Observed = "observed"
	Built    = "evidence_built"
	Verified = "verified" // set by the gate only
	Writing  = "writing"  // claimed, and the transaction may be on its way
	Written  = "written"  // the entry was read back from the account
	Held     = "held"
)

// State is how far a leg is. The outcome stands in it as soon as the chain has given it, held or not.
type State struct {
	Phase, Hold, Detail   string
	Status, Reason        string
	Authorization, Effect string
	Block, Time           uint64 // the deciding block and its time
	BlockHash, Tx         string
	Leaf                  string
	Evidence              string // the hash of the core
	Size                  int
	File                  string // the hash of the whole zkev-file/1, as it was judged
	Final                 bool   // the deciding block is certain: on a chain with one operator the committee has signed for it
	Refused               string // the versions of worker and verifier when the gate refused the file
	Retry                 uint64 // when the gate may be asked again about a file that it could not judge, in seconds
	// What stands beside the verdict Effect when a batch has declared effects: the hash of the declaration, the numbers of the unmet ones ("0,3"), and why
	// nothing can be said.
	Declaration        string `json:",omitempty"`
	Unmet              string `json:",omitempty"`
	Why                string `json:",omitempty"`
	EntryHash, EntryTx string // of a written leg: its entry, the transaction that holds it, and its place on the account's main chain
	EntryPosition      uint64
}

// Numbers is a list of effects as State.Unmet has it.
func Numbers[N int | uint32](list []N) string {
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(list), " ", ","), "[]")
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
	Refused = "refused" // the gateway has other facts, and never takes it: an alarm, and the message stays here
)

// ErrAbsent: there is no such row.
var ErrAbsent = errors.New("not in the store")

// ErrDecided: the leg has gone further than this. What is verified is changed by the gate and the writer only, and what is written by nobody; and a message that a
// leg was seen is not told after its outcome. Somebody was late.
var ErrDecided = errors.New("the leg has gone further")

// Decided says whether a message tells the outcome of a leg for good, which is what a customer pays for.
func Decided(body []byte) bool {
	p := phase(body)
	return p != "" && p != "seen" && p != Held
}

func phase(body []byte) string {
	var m struct{ Phase string }
	_ = json.Unmarshal(body, &m) // what is no message has none
	return m.Phase
}

// goes is the rule of ErrDecided, for both stores. said are the messages made before.
func goes(was, is State, said, pushes [][]byte) error {
	last := []string{Verified, Writing, Written}
	gate := (was.Phase == Verified || was.Phase == Writing) && is.Phase == Held && is.Evidence != "" && is.Evidence == was.Evidence
	if slices.Index(last, is.Phase) < slices.Index(last, was.Phase) && !gate ||
		slices.ContainsFunc(said, Decided) && slices.ContainsFunc(pushes, func(b []byte) bool { return phase(b) == "seen" }) {
		return ErrDecided
	}
	return nil
}

// Again is how long an alarm is silent after it was raised.
const Again = 24 * time.Hour

// Alarm is a trouble that somebody was called for, and that is not over.
type Alarm struct {
	Subject, Kind string
	Since         time.Time
}

// InTrouble is a trouble that is not over. Raised: somebody was called for it.
type InTrouble struct {
	Subject, Kind string
	Raised        bool
}

// Store is the worker's own database. A file's name is the hash of its bytes, so what a wrong answer once put there is never found under the name
// of a right one.
type Store interface {
	AddLeg(context.Context, Leg) error   // a leg without finished evidence takes the newer record, unless fewer operators gave it
	Legs(context.Context) ([]Leg, error) // those without finished evidence, oldest first
	All(context.Context) ([]Leg, error)  // every leg, oldest first
	// LegsOf are those of these transactions, oldest first.
	LegsOf(ctx context.Context, txs []string) ([]Leg, error)
	State(context.Context, Key) (State, error)
	SetState(ctx context.Context, k Key, s State, pushes ...[]byte) error // all or nothing; never back, see ErrDecided
	// PutStates puts rebuilt states into the rows of their legs, all or none, also back: see the package rebuild. No worker may run meanwhile.
	PutStates(ctx context.Context, rows map[Key]State) error
	// EachFile gives every file of evidence to do, one at a time, until an error.
	EachFile(ctx context.Context, do func(hash string, raw []byte) error) error
	Pushes(context.Context, Key) ([]Push, error)   // all ever made for a leg, in order
	WaitingPushes(context.Context) ([]Push, error) // those of all legs that the gateway has neither taken nor refused, in order
	EndPush(ctx context.Context, id int64, end string) error

	// Of the writer: see claims.go. Claim, GiveUp and Land change the leg's state in the same write, or do nothing.
	Unwritten(context.Context) ([]Leg, error)
	Claim(ctx context.Context, c WriteBack, s State, pushes ...[]byte) error
	GiveUp(ctx context.Context, id int64, at uint64, s State, pushes ...[]byte) error
	Land(ctx context.Context, c WriteBack, s State, pushes ...[]byte) error
	WriteBacks(ctx context.Context, state string) ([]WriteBack, error)
	Rule(context.Context, Ruling) error
	Rulings(context.Context) ([]Ruling, error)

	PutFile(ctx context.Context, hash string, raw []byte) error
	File(ctx context.Context, hash string) ([]byte, error)
	PutHop(ctx context.Context, chainID uint64, client string, from, to uint64, raw []byte) error // in place of an older one
	Hop(ctx context.Context, chainID uint64, client string, from, to uint64) ([]byte, error)

	// Trouble remembers since when a subject has had a trouble of this kind. It says true when that is `limit` ago or longer and no alarm of it was
	// raised for a day: then the caller raises one. TroubleOver forgets the troubles of the subject, but not
	// those of the kinds in `but`.
	Trouble(ctx context.Context, subject, kind string, now time.Time, limit time.Duration) (bool, error)
	TroubleOver(ctx context.Context, subject string, but ...string) error
	// Alarms are the troubles that last and of which an alarm was raised, the oldest first.
	Alarms(ctx context.Context) ([]Alarm, error)
	// Waits is how many have waited for a free connection since the start, and how many sessions wait for a lock now, for longer than a second.
	Waits(ctx context.Context) (pool int64, locks int, err error)
	// Troubles are all that are not over, by subject and kind.
	Troubles(ctx context.Context) ([]InTrouble, error)

	// CloseAlarm ends all troubles of a subject by the word of a person. lasting: it never has one again (only `payment <hash>`).
	CloseAlarm(ctx context.Context, subject, operator, reason string, lasting bool) error
	// Ended says whether a person has ever ended the troubles of this subject.
	Ended(ctx context.Context, subject string) (bool, error)

	// Logs are all logs of an address up to the cursor. AddLogs adds those of the blocks after `from` up to `to` for several addresses that
	// stand at `from`, and moves them there, or does nothing.
	Logs(ctx context.Context, chainID uint64, address common.Address) (lights.Cursor, []types.Log, error)
	AddLogs(ctx context.Context, chainID uint64, addresses []common.Address, from, to lights.Cursor, logs []types.Log) error
	DropLogs(ctx context.Context, chainID uint64, address common.Address) error
	PutTransaction(ctx context.Context, hash common.Hash, raw []byte) error
	Transaction(ctx context.Context, hash common.Hash) ([]byte, error)

	// Of the finality of finished legs: see finality.go.
	Finality(ctx context.Context, core string) (Finality, error)
	SetFinality(context.Context, Finality) error
	// Disown says that the separate verifier has refused a file with finality that it had accepted. Every other one is given for ever: see Accepted.
	Disown(ctx context.Context, file string) error
	Addition(ctx context.Context, chainID uint64, block string, level uint8) ([]byte, error)
	PutAddition(ctx context.Context, chainID, number uint64, block string, level uint8, raw []byte) error
	Captures() finality.CaptureStore

	// Of the storage slots that were asked about, by core: see slots.go.
	SlotProof(ctx context.Context, core string) ([]byte, error)
	PutSlotProof(ctx context.Context, core, was string, raw []byte) error
	SlotProofs(ctx context.Context) (map[string]string, error)

	// Who approved a transaction, as it was read right after it ran: see approvals.go.
	Approval(ctx context.Context, txHash string) ([]byte, error)
	PutApproval(ctx context.Context, txHash string, raw []byte) error
	// Of the slots that a customer has named beforehand, and their proof while the block of the leg is not final yet: see early.go.
	NameSlots(ctx context.Context, k Key, until uint64, want map[common.Address][]common.Hash) error
	NamedSlots(ctx context.Context, chainID, since uint64) ([]Named, error)
	KeepEarly(ctx context.Context, k Key, e Early) error
	DropEarly(ctx context.Context, k Key, block common.Hash) error
	EarlyAt(ctx context.Context, k Key, block common.Hash) (Early, error)
	// MissSlots says why the slots of a leg could not be proven early, and Unproven are the legs for which that stands.
	MissSlots(ctx context.Context, k Key, reason string) error
	Unproven(ctx context.Context, settled uint64) ([]Unproven, error)

	// Of who approved a payment, by the file that shows it: see approvers.go.
	AskApprovers(ctx context.Context, file string) (question int64, err error)
	SetApprovers(ctx context.Context, file string, question int64, by string, a *Approvers) error
	UnansweredApprovers(ctx context.Context, by string, most int) ([]Unanswered, error)
	Approvers(ctx context.Context, file string) (Approvers, error)

	// Of what is said of finished legs afterwards: see corrections.go. Lines are only ever added.
	Correct(ctx context.Context, c Correction, pushes ...[]byte) error
	Corrections(context.Context) ([]Correction, error)
	// Of the entries that say it on the account: see fixes.go. None of these changes the leg.
	ClaimFix(context.Context, WriteBack) error
	GiveUpFix(ctx context.Context, id int64, at uint64) error
	LandFix(ctx context.Context, c WriteBack, pushes ...[]byte) error
	Fixes(context.Context) ([]WriteBack, error)
}

// ErrMoved: another writer has moved the cursor, or has added a line under the leg, or has kept other storage slots of the core.
var ErrMoved = errors.New("another writer was faster")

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
	// Now is the clock of the questions about approvers; nil is the real one.
	Now func() time.Time

	mu        sync.Mutex
	legs      []Leg
	states    map[Key]State
	pushes    []Push
	files     map[string][]byte // files, hops and transactions, by a name with their kind
	progress  map[place]progress
	troubles  map[[2]string]*trouble
	claims    []WriteBack
	rulings   []Ruling
	closed    map[string]bool // subjects that never have a trouble again
	finality  map[string]Finality
	accepted  map[string]string // every file with finality that was accepted -> its core
	proofs    map[string][]byte
	slots     map[string][]byte    // by core
	approvals map[string][]byte    // by transaction
	approvers map[string]*question // by file
	wishes    map[Key]wish         // what slots were named
	early     map[Key][]Early
	missed    map[Key]string // why the slots of a leg could not be proven early
	captures  *finality.MemCaptureStore

	corrections []Correction
	fixes       []WriteBack // of corrections, on the account

	found map[Key]time.Time // when a leg came in
	wrote time.Time         // when an entry that was claimed here was last read back
}

type trouble struct{ since, alarmed time.Time }

// NewMemory is an empty one.
func NewMemory() *Memory {
	return &Memory{found: map[Key]time.Time{}, accepted: map[string]string{}, states: map[Key]State{}, files: map[string][]byte{}, progress: map[place]progress{}, troubles: map[[2]string]*trouble{},
		finality: map[string]Finality{}, proofs: map[string][]byte{}, slots: map[string][]byte{}, approvals: map[string][]byte{}, approvers: map[string]*question{}, wishes: map[Key]wish{}, early: map[Key][]Early{}, missed: map[Key]string{}, captures: finality.NewMemCaptureStore()}
}

func unfinished(phase string) bool { return phase == Open || phase == Observed || phase == Held }

// LegsOf are the legs of these transactions, oldest first.
func (m *Memory) LegsOf(_ context.Context, txs []string) (out []Leg, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.legs {
		if slices.Contains(txs, l.TxHash) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (m *Memory) AddLeg(_ context.Context, l Leg) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	was, ok := m.states[l.Key]
	if !ok {
		m.legs, m.states[l.Key], m.found[l.Key] = append(m.legs, l), State{}, now()
	} else if i := slices.IndexFunc(m.legs, func(x Leg) bool { return x.Key == l.Key }); unfinished(was.Phase) && l.Operators >= m.legs[i].Operators {
		m.legs[i] = l
	}
	return nil
}

func (m *Memory) Legs(context.Context) ([]Leg, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Leg
	for _, l := range m.legs {
		if unfinished(m.states[l.Key].Phase) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (m *Memory) All(context.Context) ([]Leg, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.legs), nil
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
	return m.setState(k, s, pushes)
}

func (m *Memory) setState(k Key, s State, pushes [][]byte) error {
	was, ok := m.states[k]
	if !ok {
		return ErrAbsent
	}
	if (s.Phase == Written) != (s.EntryTx != "") || (s.EntryTx == "") != (s.EntryHash == "") {
		return errors.New("a leg is written when its entry is known, and only then")
	}
	var said [][]byte
	for _, p := range m.pushes {
		if p.Key == k {
			said = append(said, p.Body)
		}
	}
	if err := goes(was, s, said, pushes); err != nil {
		return err
	}
	m.states[k] = s
	m.tell(k, pushes)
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
	return slices.DeleteFunc(slices.Clone(m.pushes), func(p Push) bool { return p.End != "" }), nil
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

func hopName(chainID uint64, client string, from, to uint64) string {
	return fmt.Sprint("hop/", chainID, "/", client, "/", from, "/", to)
}

func (m *Memory) PutFile(_ context.Context, hash string, raw []byte) error {
	return m.put("file/"+hash, raw)
}
func (m *Memory) File(_ context.Context, hash string) ([]byte, error) { return m.get("file/" + hash) }
func (m *Memory) EachFile(_ context.Context, do func(string, []byte) error) error {
	m.mu.Lock()
	files := maps.Clone(m.files)
	m.mu.Unlock()
	for name, raw := range files {
		if hash, ok := strings.CutPrefix(name, "file/"); ok {
			if err := do(hash, raw); err != nil {
				return err
			}
		}
	}
	return nil
}

// PutStates is that of Postgres.
func (m *Memory) PutStates(_ context.Context, rows map[Key]State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range rows {
		if _, ok := m.states[k]; !ok {
			return ErrAbsent
		}
		if _, ok := m.files["file/"+s.File]; !ok || (s.Phase == Written) != (s.EntryTx != "") {
			return errors.New("a row without its file or its entry")
		}
	}
	maps.Copy(m.states, rows)
	return nil
}
func (m *Memory) PutHop(_ context.Context, chainID uint64, client string, from, to uint64, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[hopName(chainID, client, from, to)] = append([]byte{}, raw...)
	return nil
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

func (m *Memory) Trouble(_ context.Context, subject, kind string, now time.Time, limit time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed[subject] {
		return false, nil
	}
	t := m.troubles[[2]string{subject, kind}]
	if t == nil {
		t = &trouble{since: now}
		m.troubles[[2]string{subject, kind}] = t
	}
	if now.Sub(t.since) < limit || now.Sub(t.alarmed) < Again {
		return false, nil
	}
	t.alarmed = now
	return true, nil
}

func (m *Memory) TroubleOver(_ context.Context, subject string, but ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.troubles, func(k [2]string, _ *trouble) bool { return k[0] == subject && !slices.Contains(but, k[1]) })
	return nil
}

func (m *Memory) Alarms(context.Context) ([]Alarm, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Alarm
	for k, t := range m.troubles {
		if !t.alarmed.IsZero() {
			out = append(out, Alarm{k[0], k[1], t.since})
		}
	}
	slices.SortFunc(out, func(a, b Alarm) int {
		return cmp.Or(a.Since.Compare(b.Since), strings.Compare(a.Subject, b.Subject), strings.Compare(a.Kind, b.Kind))
	})
	return out, nil
}

// Waits: nobody waits for memory.
func (m *Memory) Waits(context.Context) (int64, int, error) { return 0, 0, nil }

func (m *Memory) Troubles(context.Context) ([]InTrouble, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []InTrouble{}
	for k, t := range m.troubles {
		out = append(out, InTrouble{k[0], k[1], !t.alarmed.IsZero()})
	}
	slices.SortFunc(out, func(a, b InTrouble) int {
		return cmp.Or(strings.Compare(a.Subject, b.Subject), strings.Compare(a.Kind, b.Kind))
	})
	return out, nil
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
