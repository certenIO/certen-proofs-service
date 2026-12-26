package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"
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

// question is what the store has of a file: how many times the verifier was asked, and its answer to the last question that has one.
type question struct {
	asked, answered int64
	at              time.Time
	by              string
	is              *Approvers // nil: nothing was said
}

// Unanswered is a file that is given for a leg, and of whose approvers the verifier is to be asked again.
type Unanswered struct {
	Key
	File, Core string
}

// How long a question is open before it is asked again: the verifier may take ten minutes. Longer each time, by the number of questions without an answer.
const (
	patient = 15 * time.Minute
	longest = time.Hour
)

// AskApprovers notes that the verifier is about to be asked about a file, and numbers the question. Of two workers the one that notes it later has the higher number, whatever
// their clocks say.
func (m *Memory) AskApprovers(_ context.Context, file string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.approvers[file]
	if q == nil {
		q = &question{}
		m.approvers[file] = q
	}
	q.asked++
	q.at = m.clock()
	return q.asked, nil
}

func (m *Memory) clock() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return now()
}

// SetApprovers keeps the answer to a question about a file, by these versions of worker and verifier, in place of an older one. nil: the verifier says nothing of approvers.
// When somebody has asked again since, nothing is kept and that is no error: the answer to the newer question counts, or that question is asked again.
func (m *Memory) SetApprovers(_ context.Context, file string, number int64, by string, a *Approvers) error {
	if a != nil {
		if err := a.check(); err != nil {
			return err
		}
		kept := *a
		kept.Said = slices.Clone(a.Said)
		a = &kept
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if q := m.approvers[file]; q != nil && q.asked == number {
		q.answered, q.by, q.is = number, by, a
	}
	return nil
}

// Approvers gives the answer about a file, or ErrAbsent when nothing was said. The names are checked only while the verdict about that file holds: when it is the own file of a
// leg whose evidence the gate has refused since, or has not judged yet, they are given as not checked, whatever was kept.
func (m *Memory) Approvers(_ context.Context, file string) (Approvers, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.approvers[file]
	if q == nil || q.is == nil {
		return Approvers{}, ErrAbsent
	}
	a := *q.is
	a.Said = slices.Clone(a.Said)
	for _, s := range m.states {
		a.Checked = a.Checked && !(s.File == file && (s.Refused != "" || s.Phase == Built))
	}
	return a, nil
}

// UnansweredApprovers gives the files of which the verifier `by` is to be asked again who approved, at most so many, those first that wait the longest. They are files that are
// given to others, and of which
//   - the last question has no answer, because a worker crashed or could not keep it, and that for a while, which is longer each time; or
//   - there is no answer, or silence of a verifier that never says anything of approvers, while this one does. After its answer, whatever it is, that is over.
//
// So a verifier that knows no approvers is asked only what is open, and once.
func (m *Memory) UnansweredApprovers(_ context.Context, by string, most int) ([]Unanswered, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	speaks := map[string]bool{}
	for _, q := range m.approvers {
		if q.is != nil {
			speaks[q.by] = true
		}
	}
	at := m.clock()
	var out []Unanswered
	seen := map[string]bool{}
	add := func(k Key, file, core string) {
		if file == "" || seen[file] {
			return
		}
		seen[file] = true
		q := m.approvers[file]
		open := q != nil && q.asked > q.answered
		if open {
			waits := min(patient<<min(q.asked-q.answered-1, 4), longest)
			if gone := at.Sub(q.at); gone >= 0 && gone < waits {
				return
			}
		} else if !speaks[by] || q != nil && (q.is != nil || speaks[q.by]) {
			return
		}
		out = append(out, Unanswered{k, file, core})
	}
	for _, l := range m.legs {
		if s := m.states[l.Key]; slices.Contains(passed, s.Phase) {
			add(l.Key, s.File, s.Evidence)
			add(l.Key, m.finality[s.Evidence].File, s.Evidence)
		}
	}
	for _, c := range m.corrections {
		if c.State != nil {
			add(c.Key, c.State.File, c.State.Evidence)
			add(c.Key, m.finality[c.State.Evidence].File, c.State.Evidence)
		}
	}
	since := func(x Unanswered) time.Time {
		if q := m.approvers[x.File]; q != nil {
			return q.at
		}
		return time.Time{}
	}
	slices.SortStableFunc(out, func(a, b Unanswered) int { return since(a).Compare(since(b)) })
	return out[:min(len(out), most)], nil
}

// AskApprovers is that of Memory.
func (p *Postgres) AskApprovers(ctx context.Context, file string) (number int64, err error) {
	err = p.db.QueryRowContext(ctx, `INSERT INTO kernel_file_approvers AS a (file_sha256, asked, asked_at) VALUES ($1, 1, clock_timestamp())
		ON CONFLICT (file_sha256) DO UPDATE SET asked = a.asked + 1, asked_at = excluded.asked_at RETURNING asked`, file).Scan(&number)
	return number, err
}

// SetApprovers is that of Memory.
func (p *Postgres) SetApprovers(ctx context.Context, file string, number int64, by string, a *Approvers) error {
	var said, reason any
	checked := false
	if a != nil {
		if err := a.check(); err != nil {
			return err
		}
		said, checked = string(a.Said), a.Checked
		if a.Reason != "" {
			reason = a.Reason
		}
	}
	return p.exec(ctx, `UPDATE kernel_file_approvers SET answered = asked, answered_by = $3, approvers = $4, checked = $5, reason = $6, updated_at = clock_timestamp()
		WHERE file_sha256 = $1 AND asked = $2`, file, number, by, said, checked, reason)
}

// Approvers is that of Memory.
func (p *Postgres) Approvers(ctx context.Context, file string) (a Approvers, err error) {
	var said string
	err = p.db.QueryRowContext(ctx, `SELECT approvers, checked AND NOT EXISTS (SELECT 1 FROM kernel_leg_outcomes o
			WHERE o.file_sha256 = a.file_sha256 AND (o.refused_by IS NOT NULL OR o.phase = 'evidence_built')), coalesce(reason, '')
		FROM kernel_file_approvers a WHERE file_sha256 = $1 AND approvers IS NOT NULL`, file).Scan(&said, &a.Checked, &a.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Approvers{}, ErrAbsent
	}
	a.Said = json.RawMessage(said)
	return a, err
}

// UnansweredApprovers is that of Memory.
func (p *Postgres) UnansweredApprovers(ctx context.Context, by string, most int) ([]Unanswered, error) {
	rows, err := p.db.QueryContext(ctx, `WITH speaks AS (SELECT DISTINCT answered_by FROM kernel_file_approvers WHERE approvers IS NOT NULL),
		own AS (SELECT chain_id, kernel, kind, tx_hash, file_sha256, evidence_sha256 FROM kernel_leg_outcomes WHERE phase IN ($3, $4, $5)
			UNION SELECT chain_id, kernel, kind, tx_hash, file_sha256, evidence_sha256 FROM kernel_outcome_corrections WHERE file_sha256 IS NOT NULL),
		given AS (SELECT * FROM own
			UNION SELECT o.chain_id, o.kernel, o.kind, o.tx_hash, f.file_sha256, f.evidence_sha256 FROM own o JOIN kernel_leg_finality f USING (evidence_sha256) WHERE f.file_sha256 IS NOT NULL),
		one AS (SELECT DISTINCT ON (file_sha256) * FROM given ORDER BY file_sha256, tx_hash, chain_id, kernel, kind)
		SELECT g.chain_id, g.kernel, g.kind, g.tx_hash, g.file_sha256, g.evidence_sha256 FROM one g LEFT JOIN kernel_file_approvers a USING (file_sha256)
		WHERE CASE WHEN a.asked > a.answered THEN a.asked_at > clock_timestamp()
				OR a.asked_at <= clock_timestamp() - least(interval '15 minutes' * power(2, least(a.asked - a.answered - 1, 4)), interval '1 hour')
			ELSE EXISTS (SELECT 1 FROM speaks WHERE answered_by = $1) AND a.approvers IS NULL AND NOT EXISTS (SELECT 1 FROM speaks s WHERE s.answered_by = a.answered_by) END
		ORDER BY a.asked_at NULLS FIRST, g.file_sha256 LIMIT $2`, by, most, passed[0], passed[1], passed[2])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Unanswered
	for rows.Next() {
		var x Unanswered
		if err := rows.Scan(&x.ChainID, &x.Kernel, &x.Kind, &x.TxHash, &x.File, &x.Core); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
