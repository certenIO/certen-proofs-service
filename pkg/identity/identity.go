// Package identity knows which Accumulate identities a signed-in user of the web app has proven to be theirs (C10).
//
// The app's own record of a user's identities (Firestore users/{uid}/adis) is written by the user's browser, so it proves nothing. Here the user signs
// a text that names the user, the identity, the purpose and an end, with a key on a key page of the identity. The page is asked of Accumulate when the
// proof is given, and again while it is used: when the key has left the page, the proof ends.
package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/pgopen"
)

// Schema makes the tables.
//
//go:embed schema.sql
var Schema string

const (
	Purpose = "certen-user-identity/1"
	// answerIn is how long a challenge is open. Fresh is how old Accumulate's word may be before it is asked again, and Usable how old while no node answers.
	answerIn = 10 * time.Minute
	Fresh    = time.Minute
	Usable   = 10 * time.Minute
	most     = 20 // proven identities of one user: each costs reads of Accumulate
	slow     = 10 * time.Second
)

// Refusals of a challenge or an answer. The text of each begins with its code.
var (
	ErrIdentity   = errors.New("IDENTITY_NOT_VALID: an identity is written acc://name.acme, without a path")
	ErrPage       = errors.New("KEY_PAGE_NOT_VALID: the key page must be one of the identity's own, such as acc://name.acme/book/1")
	ErrNoQuestion = errors.New("CHALLENGE_NOT_OPEN: there is no open challenge for this identity, or it has expired; ask for a new one")
	ErrSignature  = errors.New("SIGNATURE_NOT_VALID: the signature is not one of this key over the SHA-256 of the challenge")
	ErrTooMany    = fmt.Errorf("TOO_MANY_IDENTITIES: a user can prove %d identities at most", most)
	// ErrUnchecked: whether the key is still on its page is not known, and the last answer is too old.
	ErrUnchecked = errors.New("IDENTITY_NOT_CHECKED: Accumulate cannot be asked now whether the key is on the key page")
)

var (
	names = regexp.MustCompile(`^acc://[a-z0-9][a-z0-9_-]*\.acme$`)
	pages = regexp.MustCompile(`^/[a-z0-9._-]+/[1-9][0-9]{0,4}$`)
	uids  = regexp.MustCompile(`^[!-~]{1,128}$`) // no line break, so that a user id cannot write a line of the text
)

// Service keeps the proofs.
type Service struct {
	DB *sql.DB
	// KeyOn is accumulate.KeyOnNetwork on the service's nodes.
	KeyOn func(ctx context.Context, identity, page, keyHash string, seen uint64) (uint64, error)
	Now   func() time.Time
	Log   *log.Logger
	Nodes []accumulate.Node // those that KeyOn asks
}

// Newest are the key pages of the identities that were proven last, at most n.
func (s *Service) Newest(ctx context.Context, n int) ([]string, error) {
	return pgopen.Texts(ctx, s.DB, `SELECT key_page FROM user_identity_proofs ORDER BY id DESC LIMIT $1`, n)
}

// Proof is a proven identity of a user.
type Proof struct {
	Identity    string    `json:"identity"`
	KeyPage     string    `json:"key_page"`
	PageVersion uint64    `json:"key_page_version"`
	PublicKey   string    `json:"public_key"`
	ProvenAt    time.Time `json:"proven_at"`
	CheckedAt   time.Time `json:"checked_at"`

	id int64
}

// Challenge is the text to sign.
type Challenge struct {
	Identity  string    `json:"identity"`
	KeyPage   string    `json:"key_page"`
	Message   string    `json:"message"`
	Hash      string    `json:"hash"` // SHA-256 of the message: the 32 bytes that an Ed25519 key signs
	ExpiresAt time.Time `json:"expires_at"`
}

func message(uid, identity, page, nonce string, end time.Time) string {
	return strings.Join([]string{
		"CERTEN: show this user the payments of this identity.",
		"This signature moves no funds and approves no transaction.",
		"Purpose: " + Purpose,
		"User: " + uid,
		"Identity: " + identity,
		"Key page: " + page,
		"Nonce: " + nonce,
		"Expires: " + end.UTC().Format(time.RFC3339),
	}, "\n")
}

func clean(uid, identity string) (string, error) {
	identity = strings.ToLower(strings.TrimSpace(identity))
	if !uids.MatchString(uid) || !names.MatchString(identity) || len(identity) > 256 {
		return "", ErrIdentity
	}
	return identity, nil
}

// Ask opens a challenge for the user.
func (s *Service) Ask(ctx context.Context, uid, identity, page string) (*Challenge, error) {
	identity, err := clean(uid, identity)
	if err != nil {
		return nil, err
	}
	page = strings.ToLower(strings.TrimSpace(page))
	if rest, ok := strings.CutPrefix(page, identity); !ok || !pages.MatchString(rest) || len(page) > 256 {
		return nil, ErrPage
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	now := s.Now().UTC()
	nonce, end := hex.EncodeToString(raw[:]), now.Add(answerIn).Truncate(time.Second)
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM user_identity_challenges WHERE uid = $1 AND expires_at <= $2`, uid, now); err != nil {
		return nil, err
	}
	var open int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM user_identity_challenges WHERE uid = $1 AND identity <> $2`, uid, identity).Scan(&open); err != nil {
		return nil, err
	}
	if open >= most {
		return nil, ErrTooMany
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO user_identity_challenges (uid, identity, key_page, nonce, expires_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (uid, identity) DO UPDATE SET key_page = excluded.key_page, nonce = excluded.nonce, expires_at = excluded.expires_at`, uid, identity, page, nonce, end); err != nil {
		return nil, err
	}
	text := message(uid, identity, page, nonce, end)
	sum := sha256.Sum256([]byte(text))
	return &Challenge{identity, page, text, hex.EncodeToString(sum[:]), end}, nil
}

// Prove takes the answer to the user's open challenge, and keeps the identity as proven when the key is on the page now.
func (s *Service) Prove(ctx context.Context, uid, identity, publicKey, signature string) (*Proof, error) {
	identity, err := clean(uid, identity)
	if err != nil {
		return nil, err
	}
	var page, nonce string
	var end time.Time
	err = s.DB.QueryRowContext(ctx, `SELECT key_page, nonce, expires_at FROM user_identity_challenges WHERE uid = $1 AND identity = $2`, uid, identity).Scan(&page, &nonce, &end)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !s.Now().Before(end) {
		return nil, ErrNoQuestion
	}
	if err != nil {
		return nil, err
	}
	key, sig := unhex(publicKey, ed25519.PublicKeySize), unhex(signature, ed25519.SignatureSize)
	text := message(uid, identity, page, nonce, end)
	sum := sha256.Sum256([]byte(text))
	if key == nil || sig == nil || !ed25519.Verify(key, sum[:], sig) {
		return nil, ErrSignature
	}
	asking, stop := context.WithTimeout(ctx, slow)
	defer stop()
	version, err := s.KeyOn(asking, identity, page, keyHash(key), 0)
	if err != nil {
		if !accumulate.Refused(err) {
			s.Log.Printf("identity %s: %v", identity, err)
			err = ErrUnchecked
		}
		return nil, err
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	used, err := tx.ExecContext(ctx, `DELETE FROM user_identity_challenges WHERE uid = $1 AND identity = $2 AND nonce = $3`, uid, identity, nonce)
	if err != nil {
		return nil, err
	}
	if n, err := used.RowsAffected(); err != nil || n != 1 {
		return nil, errors.Join(ErrNoQuestion, err) // another request used it
	}
	now := s.Now().UTC().Truncate(time.Microsecond)
	if _, err := tx.ExecContext(ctx, `UPDATE user_identity_proofs SET ended_at = $3, ended_reason = 'proven again' WHERE uid = $1 AND identity = $2 AND ended_at IS NULL`, uid, identity, now); err != nil {
		return nil, err
	}
	var many int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_identity_proofs WHERE uid = $1 AND ended_at IS NULL`, uid).Scan(&many); err != nil {
		return nil, err
	}
	if many >= most {
		return nil, ErrTooMany
	}
	p := &Proof{Identity: identity, KeyPage: page, PageVersion: version, PublicKey: hex.EncodeToString(key), ProvenAt: now, CheckedAt: now}
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_identity_proofs (uid, identity, key_page, page_version, public_key, message, signature, proven_at, checked_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`, uid, identity, page, int64(version), p.PublicKey, text, hex.EncodeToString(sig), now); err != nil {
		return nil, err
	}
	return p, tx.Commit()
}

// Proven are the identities that the user has proven and whose key is still on its page. ErrUnchecked says that this is not known now.
func (s *Service) Proven(ctx context.Context, uid string) ([]Proof, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, identity, key_page, page_version, public_key, proven_at, checked_at FROM user_identity_proofs
		WHERE uid = $1 AND ended_at IS NULL ORDER BY identity`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Proof
	for rows.Next() {
		var p Proof
		if err := rows.Scan(&p.id, &p.Identity, &p.KeyPage, &p.PageVersion, &p.PublicKey, &p.ProvenAt, &p.CheckedAt); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	still, errs := make([]bool, len(list)), make([]error, len(list))
	var all sync.WaitGroup
	for i := range list {
		all.Add(1)
		go func() {
			defer all.Done()
			still[i], errs[i] = s.still(ctx, &list[i])
		}()
	}
	all.Wait()
	out := []Proof{}
	for i, p := range list {
		if still[i] {
			out = append(out, p)
		}
	}
	return out, errors.Join(errs...)
}

// still says whether the key is on its page, by Accumulate's word of the last minute.
func (s *Service) still(ctx context.Context, p *Proof) (bool, error) {
	now := s.Now().UTC().Truncate(time.Microsecond)
	age := now.Sub(p.CheckedAt)
	if age < Fresh {
		return true, nil
	}
	asking, stop := context.WithTimeout(ctx, slow)
	defer stop()
	version, err := s.KeyOn(asking, p.Identity, p.KeyPage, keyHash(unhex(p.PublicKey, ed25519.PublicKeySize)), p.PageVersion)
	switch {
	case accumulate.Refused(err):
		_, end := s.DB.ExecContext(ctx, `UPDATE user_identity_proofs SET ended_at = $2, ended_reason = $3 WHERE id = $1 AND ended_at IS NULL`, p.id, now, err.Error())
		return false, end
	case err != nil:
		s.Log.Printf("identity %s: %v", p.Identity, err)
		if age < Usable {
			return true, nil
		}
		return false, ErrUnchecked
	}
	// An answer that began before another one never takes its place.
	if _, err := s.DB.ExecContext(ctx, `UPDATE user_identity_proofs SET checked_at = GREATEST(checked_at, $2), page_version = GREATEST(page_version, $3) WHERE id = $1 AND ended_at IS NULL`,
		p.id, now, int64(version)); err != nil {
		return false, err
	}
	p.CheckedAt, p.PageVersion = now, max(version, p.PageVersion)
	return true, nil
}

// Of are the names of the user's proven identities.
func (s *Service) Of(ctx context.Context, uid string) ([]string, error) {
	list, err := s.Proven(ctx, uid)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, p := range list {
		out[i] = p.Identity
	}
	return out, nil
}

func keyHash(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func unhex(s string, size int) []byte {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil || len(raw) != size {
		return nil
	}
	return raw
}

// FromEnv reads the settings: IDENTITY_DATABASE_URL, where the tables of Schema are, and IDENTITY_ACCUMULATE_NODES, a list as
// [{"operator":"..","api":"https://../v3"}]. Without the first the service cannot know a user's identities, and nil is given. The nodes are of two operators
// at least; on a test network that one operator runs IDENTITY_ONE_OPERATOR_NETWORK is its name instead (accumulate.KeyOnNetwork).
func FromEnv(ctx context.Context, env func(string) string, logger *log.Logger) (*Service, error) {
	address, list := env("IDENTITY_DATABASE_URL"), env("IDENTITY_ACCUMULATE_NODES")
	network := env("IDENTITY_ONE_OPERATOR_NETWORK")
	if address == "" && list == "" {
		return nil, nil
	}
	if address == "" || list == "" {
		return nil, errors.New("IDENTITY_DATABASE_URL and IDENTITY_ACCUMULATE_NODES are set together or not at all")
	}
	var nodes []accumulate.Node
	if err := json.Unmarshal([]byte(list), &nodes); err != nil || len(nodes) == 0 {
		return nil, errors.New("IDENTITY_ACCUMULATE_NODES must be a list of nodes, each with an operator and an api")
	}
	for _, n := range nodes {
		if u, err := url.Parse(n.API); err != nil || u.Scheme != "https" && u.Scheme != "http" {
			return nil, errors.New("IDENTITY_ACCUMULATE_NODES: an api is an http address")
		}
	}
	if err := accumulate.Check(nodes); err != nil {
		return nil, fmt.Errorf("IDENTITY_ACCUMULATE_NODES: %w", err)
	}
	operators := map[string]bool{}
	for _, n := range nodes {
		operators[n.Operator] = true
	}
	if strings.Contains(strings.ToLower(network), "main") {
		return nil, errors.New("IDENTITY_ONE_OPERATOR_NETWORK is for test networks, and never for the main network")
	}
	if len(operators) < 2 && network == "" {
		return nil, errors.New("IDENTITY_ACCUMULATE_NODES must name nodes of two operators: one alone cannot say whose an identity is")
	}
	db, err := pgopen.Open("IDENTITY_DATABASE_URL", address)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxLifetime(time.Minute)
	s := &Service{DB: db, Now: time.Now, Log: logger, Nodes: nodes, KeyOn: func(ctx context.Context, identity, page, keyHash string, seen uint64) (uint64, error) {
		return accumulate.KeyOnNetwork(ctx, nodes, network, identity, page, keyHash, seen)
	}}
	// A missing table is told at the start and not by each request.
	if _, err := db.ExecContext(ctx, `SELECT c.uid, p.uid FROM user_identity_challenges c, user_identity_proofs p WHERE false`); err != nil {
		db.Close()
		return nil, fmt.Errorf("IDENTITY_DATABASE_URL: the tables of pkg/identity/schema.sql: %w", err)
	}
	return s, nil
}
