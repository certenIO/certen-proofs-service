package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"unicode/utf8"
)

// Approvers is what the separate verifier says of one file with evidence about who approved the payment. It belongs to those bytes and to no other: another file with the
// same core has an answer of its own, or none. The worker judges nothing of it and passes it on. The names in JSON are those that the gateway reads.
type Approvers struct {
	Said    json.RawMessage `json:"approvers"`        // the object with the names as the verifier wrote it, or NotShown
	Checked bool            `json:"approversChecked"` // the verifier called this file verified, and it is that of the leg
	Reason  string          `json:"approversReason,omitempty"`
}

// NotShown is the verifier's word when it gives no names.
const NotShown = `"not_shown"`

// MostSaid is how many bytes of names are kept.
const MostSaid = 64 << 10

// AReason is the form of a name for why something is not shown or not checked. It is the gateway's.
var AReason = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (a Approvers) check() error {
	none := string(a.Said) == NotShown
	switch {
	case len(a.Said) == 0 || len(a.Said) > MostSaid || !json.Valid(a.Said) || !utf8.Valid(a.Said) || !none && a.Said[0] != '{':
		return errors.New("what is said of the approvers has no form that is kept")
	case a.Reason != "" && !AReason.MatchString(a.Reason) || a.Checked && a.Reason != "" || none && (a.Checked || a.Reason == ""):
		return errors.New("the approvers and the reason why they are not shown do not fit")
	}
	return nil
}

// SetApprovers keeps the answer about a file in place of an older one. nil: the verifier says nothing of approvers, and then nothing is kept.
func (m *Memory) SetApprovers(_ context.Context, file string, a *Approvers) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a == nil {
		delete(m.approvers, file)
		return nil
	}
	if err := a.check(); err != nil {
		return err
	}
	kept := *a
	kept.Said = slices.Clone(a.Said)
	m.approvers[file] = kept
	return nil
}

// Approvers gives the answer about a file, or ErrAbsent when nothing was said. The names are checked only while the verdict about that file holds: when it is the own file of a
// leg whose evidence the gate has refused since, or has not judged yet, they are given as not checked, whatever was kept.
func (m *Memory) Approvers(_ context.Context, file string) (Approvers, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvers[file]
	if !ok {
		return Approvers{}, ErrAbsent
	}
	a.Said = slices.Clone(a.Said)
	for _, s := range m.states {
		a.Checked = a.Checked && !(s.File == file && (s.Refused != "" || s.Phase == Built))
	}
	return a, nil
}

// SetApprovers is that of Memory.
func (p *Postgres) SetApprovers(ctx context.Context, file string, a *Approvers) error {
	if a == nil {
		return p.exec(ctx, `DELETE FROM kernel_file_approvers WHERE file_sha256 = $1`, file)
	}
	if err := a.check(); err != nil {
		return err
	}
	return p.exec(ctx, `INSERT INTO kernel_file_approvers (file_sha256, approvers, checked, reason, updated_at) VALUES ($1, $2, $3, nullif($4, ''), $5)
		ON CONFLICT (file_sha256) DO UPDATE SET approvers = excluded.approvers, checked = excluded.checked, reason = excluded.reason, updated_at = excluded.updated_at`,
		file, string(a.Said), a.Checked, a.Reason, now())
}

// Approvers is that of Memory.
func (p *Postgres) Approvers(ctx context.Context, file string) (a Approvers, err error) {
	var said string
	err = p.db.QueryRowContext(ctx, `SELECT approvers, checked AND NOT EXISTS (SELECT 1 FROM kernel_leg_outcomes o
			WHERE o.file_sha256 = a.file_sha256 AND (o.refused_by IS NOT NULL OR o.phase = 'evidence_built')), coalesce(reason, '')
		FROM kernel_file_approvers a WHERE file_sha256 = $1`, file).Scan(&said, &a.Checked, &a.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Approvers{}, ErrAbsent
	}
	a.Said = json.RawMessage(said)
	return a, err
}
