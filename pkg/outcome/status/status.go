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
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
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
}

// News are the messages that a state adds to those made before for the leg. `observed` settles what the customer pays, so it waits until the
// evidence is built: before that, the state at W may still show that a node has hidden the run.
func News(leg store.Leg, legs []derivation.Leg, s store.State, before []store.Push) ([][]byte, error) {
	var out [][]byte
	g := legs[leg.Index]
	add := func(m message) error {
		m.TxHash, m.LegIndex, m.LegCount, m.ChainID, m.Kernel = leg.TxHash[2:], leg.Index, len(legs), leg.ChainID, leg.Kernel
		m.Kind, m.PayloadHash, m.NotAfter = "EXECUTE", "0x"+hex.EncodeToString(g.PayloadHash[:]), g.NotAfter
		if leg.Kind == 2 {
			m.Kind = "CONTROL"
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		for i, p := range before {
			// A phase is news once. A hold is news again when something else was said after it.
			if bytes.Equal(p.Body, raw) && (m.HoldReason == "" || i == len(before)-1) {
				return nil
			}
		}
		out = append(out, raw)
		return nil
	}
	switch s.Phase {
	case store.Held:
		return out, add(message{Phase: store.Held, HoldReason: s.Hold})
	case store.Built, store.Verified:
		m := message{Phase: store.Observed, Outcome: s.Status, BlockNumber: s.Block, BlockHash: s.BlockHash}
		if s.Status == rules.Executed {
			m.ExecuteTx = s.Tx
		} else {
			m.Reason = s.Reason
		}
		if err := add(m); err != nil {
			return nil, err
		}
		m.EvidenceSHA256 = strings.TrimPrefix(s.Evidence, "0x")
		for _, phase := range []string{store.Built, store.Verified} {
			m.Phase = phase
			if err := add(m); err != nil {
				return nil, err
			}
			if phase == s.Phase {
				break
			}
		}
	}
	return out, nil
}

const path = "/internal/v1/kernel/status"

// Sender brings the messages to the gateway.
type Sender struct {
	url    string
	secret []byte
	client *http.Client
	store  store.Store
	log    func(format string, args ...any)
}

// NewSender takes the gateway's address without a path, and the secret of the credential OUTCOME.
func NewSender(gateway, secret string, s store.Store, log func(string, ...any)) (*Sender, error) {
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("the gateway's address must be http(s)://host and nothing more")
	}
	if secret == "" {
		return nil, errors.New("there is a gateway in the config, and OUTCOME_SERVICE_TOKEN_SECRET is empty")
	}
	c := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Sender{u.Scheme + "://" + u.Host + path, []byte(secret), c, s, log}, nil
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

// Pass sends every waiting message once, those of one leg in their order. One that is not taken keeps back the later ones of its leg only.
func (s *Sender) Pass(ctx context.Context) error {
	waiting, err := s.store.WaitingPushes(ctx)
	if err != nil {
		return err
	}
	stuck := map[store.Key]bool{}
	for _, p := range waiting {
		if stuck[p.Key] {
			continue
		}
		code, said, err := s.send(ctx, p.Body)
		switch {
		case err != nil:
			return err
		case code == http.StatusOK: // taken, or known already
			err = s.store.EndPush(ctx, p.ID, store.Taken)
		case code == http.StatusConflict:
			// The gateway has another outcome for this leg. Saying it again changes nothing, and neither does what comes after it.
			s.log("ALARM the gateway has other facts of leg %s on chain %d than this worker, whose messages for it stop here: %s", p.TxHash, p.ChainID, said)
			stuck[p.Key], err = true, s.store.EndPush(ctx, p.ID, store.Refused)
		case code == http.StatusBadRequest || code == http.StatusUnprocessableEntity:
			s.log("ALARM the gateway does not understand a message for leg %s on chain %d: %s", p.TxHash, p.ChainID, said)
			stuck[p.Key] = true
		default: // about the gateway or the credential, not about this message
			return fmt.Errorf("status %d: %s", code, said)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Sender) send(ctx context.Context, body []byte) (int, string, error) {
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce) // never fails
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-Certen-Service-Token", token(s.secret, time.Now().Unix(), hex.EncodeToString(nonce), body))
	a, err := s.client.Do(q)
	if err != nil {
		return 0, "", err
	}
	defer a.Body.Close()
	said, err := io.ReadAll(io.LimitReader(a.Body, 300))
	return a.StatusCode, fmt.Sprintf("%q", said), err
}

// token is the gateway's scheme for calls between services (clients/downstream-auth.ts), over the exact bytes of the body.
func token(secret []byte, at int64, nonce string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d.POST.%s.%d.%x.%s", at, path, len(body), sha256.Sum256(body), nonce)
	return fmt.Sprintf("t=%d,m=POST,kv=v1,n=%s,v1=%x", at, nonce, m.Sum(nil))
}
