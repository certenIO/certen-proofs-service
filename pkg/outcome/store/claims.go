package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// States of a write-back.
const (
	Claimed = "claimed"
	Landed  = "written"
	NotSent = "not_sent" // it can never be executed any more, whether it was sent or not
)

// WriteBack is the claim of a leg's entry, and what became of it (DESIGN 4).
type WriteBack struct {
	Key
	ID         int64
	State      string
	Account    string
	Worker     string
	Entry      []byte
	EntryHash  string
	Envelope   []byte // signed, and the only bytes that are ever sent; nil when the entry stood on the account before
	EnvelopeTx string
	Expire     uint64
	Tx         string // the transaction that holds the entry, and its place on the main chain
	Position   uint64
	Receipt    []byte
	GivenUp    uint64 // the time of the partition when the claim was given up
	Since      time.Time
	Evidence   string // of a correction only: the hash of the core of the outcome that it tells
	Corrects   string // and the hash of the entry that it corrects; empty for the first entry of a leg, where that says an outcome that came in the place of the leg's own
}

// Ruling is what an operator has said of an entry that is not the one this worker would write.
type Ruling struct {
	Key
	EntryTx                  string
	Position                 uint64
	Ruling, Operator, Reason string
}

// The two rulings.
const (
	SameOutcome = "same_outcome"
	EntryWrong  = "entry_wrong"
)

// ErrClaimed: there is a claim of this leg that is not given up, or one with this transaction.
var ErrClaimed = errors.New("the leg is claimed")

// The writer's own holds. The worker does not judge such a leg again: its evidence is good, and what it waits for is on Accumulate.
const (
	NoCredits     = "no_credits"
	Contradictory = "contradictory_entry"
	SubmitUnknown = "submit_unknown"
	Unsure        = "accumulate_disagrees" // the nodes do not show one account
	// Checking is no such hold: the entry on the account is another one, and before anybody is called the worker reads the chain anew (DESIGN 4).
	Checking = "contradictory_entry:checking"
)

// OfWriter says whether a hold is one of the writer's own.
func OfWriter(hold string) bool {
	return slices.Contains([]string{NoCredits, Contradictory, SubmitUnknown, Unsure}, hold)
}

// Unwritten are the legs that have evidence and no entry, or are held.
func (m *Memory) Unwritten(context.Context) ([]Leg, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.legs), func(l Leg) bool {
		p := m.states[l.Key].Phase
		return p != Built && p != Verified && p != Writing && p != Held
	}), nil
}

func (m *Memory) claimOf(k Key) *WriteBack {
	for i := range m.claims {
		if m.claims[i].Key == k && m.claims[i].State != NotSent {
			return &m.claims[i]
		}
	}
	return nil
}

// Claim is the insert that is the claim, together with the leg's new state.
func (m *Memory) Claim(_ context.Context, c WriteBack, s State, pushes ...[]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.claimOf(c.Key) != nil || slices.ContainsFunc(m.claims, func(x WriteBack) bool { return x.EnvelopeTx == c.EnvelopeTx }) {
		return ErrClaimed
	}
	if len(c.Envelope) == 0 || c.EnvelopeTx == "" || c.Expire == 0 {
		return errors.New("a claim without a signed envelope")
	}
	if err := m.setState(c.Key, s, pushes); err != nil {
		return err
	}
	c.ID, c.State, c.Since = int64(len(m.claims)+1), Claimed, now()
	c.Entry, c.Envelope = bytes.Clone(c.Entry), bytes.Clone(c.Envelope)
	m.claims = append(m.claims, c)
	return nil
}

// GiveUp ends a claim that can come to nothing any more. at is the time of the partition that shows it.
func (m *Memory) GiveUp(_ context.Context, id int64, at uint64, s State, pushes ...[]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > int64(len(m.claims)) || m.claims[id-1].State != Claimed {
		return ErrAbsent
	}
	c := &m.claims[id-1]
	if at <= c.Expire {
		return fmt.Errorf("the claim lasts until %d, and it is %d", c.Expire, at)
	}
	if err := m.setState(c.Key, s, pushes); err != nil {
		return err
	}
	c.State, c.GivenUp = NotSent, at
	return nil
}

// Land writes down where the entry of a leg was read back. It ends the leg's claim, or makes a row where there was none.
func (m *Memory) Land(_ context.Context, c WriteBack, s State, pushes ...[]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.Tx == "" || len(c.Receipt) == 0 {
		return errors.New("an entry without its place on the account")
	}
	was := m.claimOf(c.Key)
	if was != nil && was.State != Claimed {
		return ErrClaimed
	}
	if err := m.setState(c.Key, s, pushes); err != nil {
		return err
	}
	if was == nil {
		c.ID, c.Since, c.Envelope, c.EnvelopeTx, c.Expire = int64(len(m.claims)+1), now(), nil, "", 0
		m.claims = append(m.claims, c)
		was = &m.claims[len(m.claims)-1]
	}
	was.State, was.Tx, was.Position, was.Receipt = Landed, c.Tx, c.Position, bytes.Clone(c.Receipt)
	if len(was.Envelope) > 0 {
		m.wrote = now()
	}
	return nil
}

// WriteBacks are those in a state, the oldest first.
func (m *Memory) WriteBacks(_ context.Context, state string) ([]WriteBack, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.claims), func(c WriteBack) bool { return c.State != state }), nil
}

// Rule keeps what an operator has said. It is said once for each entry of a leg.
func (m *Memory) Rule(_ context.Context, r Ruling) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Operator == "" || r.Reason == "" || r.Ruling != SameOutcome && r.Ruling != EntryWrong {
		return errors.New("a ruling needs its word, an operator and a reason")
	}
	if slices.ContainsFunc(m.rulings, func(x Ruling) bool { return x.Key == r.Key && x.EntryTx == r.EntryTx }) {
		return ErrClaimed
	}
	m.rulings = append(m.rulings, r)
	return nil
}

// Rulings are all that were ever made.
func (m *Memory) Rulings(context.Context) ([]Ruling, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.rulings), nil
}

var payment = regexp.MustCompile(`^payment [0-9a-f]{64}$`)

func closing(subject, operator, reason string, lasting bool) error {
	if subject == "" || operator == "" || reason == "" || lasting && !payment.MatchString(subject) {
		return errors.New("an alarm is ended by its subject, an operator and a reason, and for good only that of `payment <hash>`")
	}
	return nil
}

func (m *Memory) Ended(_ context.Context, subject string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.closed[subject]
	return ok, nil
}

func (m *Memory) CloseAlarm(ctx context.Context, subject, operator, reason string, lasting bool) error {
	if err := closing(subject, operator, reason, lasting); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed == nil {
		m.closed = map[string]bool{}
	}
	m.closed[subject] = m.closed[subject] || lasting
	m.mu.Unlock()
	return m.TroubleOver(ctx, subject)
}
