// Package status tells the gateway how far a leg is. A message is made in the same write as the state it tells of, stays in the store until the
// gateway has taken it, and is sent by a loop of its own: a gateway that is down keeps no evidence and no entry waiting.
package status

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/startcheck"
)

// message is the body of POST /internal/v1/kernel/status. The leg stands in it whole, because the gateway may never have heard of it.
type message struct {
	TxHash         string `json:"txHash"`
	LegIndex       int    `json:"legIndex"`
	LegCount       int    `json:"legCount"`
	ChainID        uint64 `json:"chainId"`
	Kernel         string `json:"kernel"`
	Kind           string `json:"kind"`
	PayloadHash    string `json:"payloadHash"`
	NotAfter       uint64 `json:"notAfter"`
	Phase          string `json:"phase"`
	Outcome        string `json:"outcome,omitempty"`
	Reason         string `json:"reason,omitempty"`
	HoldReason     string `json:"holdReason,omitempty"`
	BlockNumber    uint64 `json:"blockNumber,omitempty"`
	BlockHash      string `json:"blockHash,omitempty"`
	ExecuteTx      string `json:"executeTx,omitempty"`
	EvidenceSHA256 string `json:"evidenceSha256,omitempty"`
	EntryTx        string `json:"entryTx,omitempty"` // of phase 9. The gateway takes no hash and no position of the entry; both stand in the store
}

// about names the leg.
func (m *message) about(leg store.Leg, legs []derivation.Leg) {
	g := legs[leg.Index]
	m.TxHash, m.LegIndex, m.LegCount, m.ChainID, m.Kernel = leg.TxHash[2:], leg.Index, len(legs), leg.ChainID, leg.Kernel
	m.Kind, m.PayloadHash, m.NotAfter = "EXECUTE", "0x"+hex.EncodeToString(g.PayloadHash[:]), g.NotAfter
	if leg.Kind == 2 {
		m.Kind = "CONTROL"
	}
}

// MaxNumber is the greatest number that the gateway can read. Nothing can be told of a leg whose window ends later.
const MaxNumber = 1<<53 - 1

// News are the messages that a state adds to those made before for the leg. `observed` settles what the customer pays, so it waits until the
// evidence is built, and only from then on the customer hears an outcome. That a leg ran is told before that, as `seen`, with the transaction and its block and without
// an outcome, however certain the block is: the gateway takes the word `final` for the outcome for good, and it may still be another one until its evidence is built. A leg
// that is seen in another block is told again. Of a leg that seems not to have run nothing is told before the evidence: the state at W may still show that a node has
// hidden the run. After the outcome itself `seen` is not told any more, in whatever block.
func News(leg store.Leg, legs []derivation.Leg, s store.State, before []store.Push) ([][]byte, error) {
	g := legs[leg.Index]
	if g.NotAfter > MaxNumber {
		return nil, nil
	}
	before = slices.DeleteFunc(slices.Clone(before), func(p store.Push) bool { return corrects(p.Body) }) // these say nothing of how far the leg is
	said := [][]byte{}
	for _, p := range before {
		said = append(said, p.Body)
	}
	body := func(m message) []byte {
		m.about(leg, legs)
		raw, _ := json.Marshal(m) // strings and numbers only
		return raw
	}
	has := func(raw []byte) bool {
		return slices.ContainsFunc(said, func(x []byte) bool { return bytes.Equal(x, raw) })
	}
	last := func(raw []byte) bool { return len(said) > 0 && bytes.Equal(said[len(said)-1], raw) }

	m := message{Phase: store.Observed, Outcome: s.Status, BlockNumber: s.Block, BlockHash: s.BlockHash}
	if s.Status == rules.Executed {
		m.ExecuteTx = s.Tx
	} else {
		m.Reason = s.Reason
	}
	way := []string{store.Built, store.Verified, store.Writing, store.Written}
	done := slices.Contains(way, s.Phase)
	if s.Status == rules.Executed && s.Tx != "" && !slices.ContainsFunc(said, store.Decided) {
		seen := message{Phase: "seen", BlockNumber: m.BlockNumber, BlockHash: m.BlockHash, ExecuteTx: m.ExecuteTx}
		var before message // the last that was told of it. An older version told an outcome as well, which counts for nothing here
		for _, raw := range said {
			var x message
			if json.Unmarshal(raw, &x) == nil && x.Phase == seen.Phase {
				before = message{Phase: x.Phase, BlockNumber: x.BlockNumber, BlockHash: x.BlockHash, ExecuteTx: x.ExecuteTx}
			}
		}
		if before != seen {
			said = append(said, body(seen))
		}
	}
	if done {
		phases := []message{m}
		for _, name := range way[:slices.Index(way, s.Phase)+1] {
			x := m
			x.Phase, x.EvidenceSHA256 = name, strings.TrimPrefix(s.Evidence, "0x")
			if name == store.Writing && s.Phase != name { // an entry that stood there already was not on its way
				continue
			}
			if name == store.Written {
				x.EntryTx = strings.TrimPrefix(s.EntryTx, "0x")
			}
			phases = append(phases, x)
		}
		for _, m := range phases { // a phase is news once
			if raw := body(m); !has(raw) {
				said = append(said, raw)
			}
		}
	}
	if s.Phase == store.Held { // a hold is news again when something else was said after it
		if raw := body(message{Phase: store.Held, HoldReason: s.Hold}); !last(raw) {
			said = append(said, raw)
		}
	} else if n := len(said); n == len(before) && n > 0 && bytes.Contains(said[n-1], []byte(`"holdReason"`)) {
		said = append(said, body(message{Phase: store.Held})) // the hold is over, and no new phase says so
	}
	return said[len(before):], nil
}

const (
	path     = "/internal/v1/kernel/status"
	payments = "/internal/v1/kernel/payments"
)

// Sender brings the messages to the gateway.
type Sender struct {
	url    string
	secret []byte
	client *http.Client
	store  store.Store
	log    func(format string, args ...any)
	now    func() time.Time
	later  map[int64]wait // messages that were not taken
	failed int            // how many in a row got no answer that is about them
}

// wait is when a message is sent again, how long it waited the last time, and whether the gateway refused the message itself.
type wait struct {
	until   time.Time
	last    time.Duration
	refused bool
}

// A message that was not taken waits longer each time.
const (
	firstWait = 30 * time.Second
	longest   = time.Hour
	patience  = time.Hour      // before an operator is called
	untold    = 24 * time.Hour // the same for a correction that the gateway does not understand: it may have version 1 only
)

// inRow: after so many the gateway is in trouble, and not the messages. Then one message in each pass is enough to find out.
const inRow = 3

// host checks the gateway's address, which has no path, and the secret of the credential OUTCOME. The client follows no redirect.
func host(gateway, secret string) (string, *http.Client, error) {
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		return "", nil, errors.New("the gateway's address must be http(s)://host and nothing more")
	}
	if secret == "" {
		return "", nil, errors.New("there is a gateway in the config, and OUTCOME_SERVICE_TOKEN_SECRET is empty")
	}
	c := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return u.Scheme + "://" + u.Host, c, nil
}

// NewSender takes the gateway's address and the secret of the credential OUTCOME.
func NewSender(gateway, secret string, s store.Store, log func(string, ...any)) (*Sender, error) {
	at, c, err := host(gateway, secret)
	if err != nil {
		return nil, err
	}
	return &Sender{at + path, []byte(secret), c, s, log, time.Now, map[int64]wait{}, 0}, nil
}

// Payments gives the question for the gateway's list of signed kernel intents that have not ended.
func Payments(gateway, secret string) (func(context.Context) (*http.Response, error), error) {
	at, c, err := host(gateway, secret)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*http.Response, error) {
		q, err := http.NewRequestWithContext(ctx, http.MethodGet, at+payments, nil)
		if err != nil {
			return nil, err
		}
		sign(q, []byte(secret), payments, nil)
		return c.Do(q)
	}, nil
}

// Known is startcheck.Wrong when the gateway does not take the credential. It asks for the list of open payments, which is there for the credential OUTCOME alone.
func Known(ctx context.Context, gateway, secret string) error {
	ask, err := Payments(gateway, secret)
	if err != nil {
		return err
	}
	a, err := ask(ctx)
	if err != nil {
		return err
	}
	said, _ := io.ReadAll(io.LimitReader(a.Body, 4096))
	a.Body.Close()
	switch {
	case a.StatusCode == http.StatusUnauthorized && bytes.Contains(said, []byte("signature-mismatch")):
		return startcheck.Wrong("it is not the secret that the gateway has for the outcome worker")
	case a.StatusCode != http.StatusOK && a.StatusCode != http.StatusNotFound: // a clock that is off, a gateway without the secret, one that is starting
		return fmt.Errorf("the gateway answers %d", a.StatusCode)
	}
	return nil
}

// Run sends what there is, and looks again after a while, until ctx ends.
func (s *Sender) Run(ctx context.Context, every time.Duration) {
	for {
		if err := s.Pass(ctx); err != nil && ctx.Err() == nil {
			s.log("the gateway has not taken the status messages, they stay here: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Pass sends every waiting message whose time has come, those of one leg in their order. One that is not taken keeps back the later ones of its leg
// only, until its own time comes again. The corrections of a leg have an order of their own: they wait for one of the others that got no answer, and not for one that the
// gateway has refused, for they may be what it needs to hear. A message that is refused for good keeps nothing back. It stays in the store as refused, and a person is called.
func (s *Sender) Pass(ctx context.Context) error {
	waiting, err := s.store.WaitingPushes(ctx)
	if err != nil {
		return err
	}
	// The legs of which a message waits that is no correction, those of which one of them got no answer, and those of which a correction waits.
	stuck, silent, untaken := map[store.Key]bool{}, map[store.Key]bool{}, map[store.Key]bool{}
	for _, p := range waiting {
		subject, correction, behind := Subject(p.Key), corrects(p.Body), stuck
		older := fmt.Sprintf("the status of leg %s on chain %d", p.TxHash, p.ChainID) // as versions before this one named it, for all kernels of the chain
		if correction {
			subject, behind = "the correction of "+named(p.Key), untaken
			older = strings.Replace(older, "status", "correction", 1)
		}
		if behind[p.Key] || correction && silent[p.Key] {
			behind[p.Key] = true
			continue
		}
		if w := s.later[p.ID]; s.now().Before(w.until) {
			behind[p.Key] = true
			silent[p.Key] = silent[p.Key] || !correction && !w.refused
			continue
		}
		code, said, err := s.send(ctx, p.Body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && code == http.StatusOK || code == http.StatusConflict {
			delete(s.later, p.ID)
			if s.failed >= inRow { // the gateway was away and is there again, so nobody waits for that
				maps.DeleteFunc(s.later, func(_ int64, w wait) bool { return !w.refused })
			}
			s.failed = 0
			if err := errors.Join(s.store.TroubleOver(ctx, subject, otherFacts), s.store.TroubleOver(ctx, older, otherFacts), s.store.TroubleOver(ctx, "the gateway")); err != nil { // what was refused stays so
				return err
			}
			end := store.Taken // also when it was known already
			if code == http.StatusConflict {
				// The gateway has another outcome for this leg. Saying it again changes nothing.
				if _, err := s.store.Trouble(ctx, subject, otherFacts, s.now(), 0); err != nil {
					return err
				}
				s.log("ALARM %s: %s: the gateway has others than this worker, and has refused message %d (%s) for good: %s. When the evidence of the worker holds, `outcome-worker rule --ruling evidence_holds --holds` with its hash tells the gateway so",
					subject, otherFacts, p.ID, word(p.Body), said)
				end = store.Refused
			}
			if err := s.store.EndPush(ctx, p.ID, end); err != nil {
				return err
			}
			continue
		}
		behind[p.Key] = true
		silent[p.Key] = silent[p.Key] || !correction && !(err == nil && refused(code))
		w := min(max(2*s.later[p.ID].last, firstWait), longest)
		s.later[p.ID] = wait{s.now().Add(w), w, err == nil && refused(code)}
		why := fmt.Sprintf("status %d: %s", code, said)
		if err != nil {
			why = err.Error()
		}
		if err == nil && refused(code) {
			s.failed = 0
			name, limit := "not_understood", time.Duration(0)
			if correction {
				name, limit = "correction_untold", untold
			}
			if err := s.trouble(ctx, subject, name, why, limit); err != nil {
				return err
			}
			continue
		}
		if s.failed++; s.failed >= inRow {
			return errors.Join(errors.New(why), s.trouble(ctx, "the gateway", "no_answer", why, patience))
		}
		if err := s.trouble(ctx, subject, "no_answer", why, patience); err != nil {
			return err
		}
	}
	return nil
}

// otherFacts is the trouble of a message that the gateway has refused for good. Only a person ends it.
const otherFacts = "other_facts"

// Subject names the messages of a leg, as the alarms do.
func Subject(k store.Key) string { return "the status of " + named(k) }

// named has the kernel too, for a payment may have legs to two kernels of one chain.
func named(k store.Key) string {
	return fmt.Sprintf("leg %s of kernel %s on chain %d, kind %d", k.TxHash, k.Kernel, k.ChainID, k.Kind)
}

// refused: the answer is about this message, and not about the gateway or the credential.
func refused(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return code >= 400 && code < 500
}

func (s *Sender) trouble(ctx context.Context, subject, kind, detail string, limit time.Duration) error {
	now, err := s.store.Trouble(ctx, subject, kind, s.now(), limit)
	if now {
		s.log("ALARM %s: %s: %s", subject, kind, detail)
	}
	return err
}

func (s *Sender) send(ctx context.Context, body []byte) (int, string, error) {
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	q.Header.Set("Content-Type", "application/json")
	sign(q, s.secret, path, body)
	a, err := s.client.Do(q)
	if err != nil {
		return 0, "", err
	}
	defer a.Body.Close()
	said, err := io.ReadAll(io.LimitReader(a.Body, 300))
	return a.StatusCode, fmt.Sprintf("%q", said), err
}

func sign(q *http.Request, secret []byte, path string, body []byte) {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce) // never fails
	q.Header.Set("X-Certen-Service-Token", token(secret, time.Now().Unix(), q.Method, path, hex.EncodeToString(nonce), body))
}

// token is the gateway's scheme for calls between services (clients/downstream-auth.ts), over the exact bytes of the body. A call without a body has
// no hash of it.
func token(secret []byte, at int64, method, path, nonce string, body []byte) string {
	hash := ""
	if body != nil {
		hash = fmt.Sprintf("%x", sha256.Sum256(body))
	}
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d.%s.%s.%d.%s.%s", at, method, path, len(body), hash, nonce)
	return fmt.Sprintf("t=%d,m=%s,kv=v1,n=%s,v1=%x", at, method, nonce, m.Sum(nil))
}
