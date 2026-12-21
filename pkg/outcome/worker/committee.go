package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/adiri"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// AdiriCommittee checks the certificates of Adiri's epochs, each signed by the committee that the one before it names, from the pinned first
// committee on. The node's word counts for nothing in it.
type AdiriCommittee struct {
	prover *adiri.Prover
	signed map[common.Hash]bool
	open   uint64 // the first epoch without a certificate, when last was found
	last   adiri.NumHash
}

// NewAdiriCommittee reads the certificates from the node at url. Adiri's nodes refuse more than 100 questions at once.
func NewAdiriCommittee(url string, pins *finality.Pins) *AdiriCommittee {
	client := &http.Client{Timeout: time.Minute, Transport: whole{}}
	return &AdiriCommittee{prover: &adiri.Prover{Endpoints: []string{url}, Pins: pins, BatchSize: 100, Client: client}, signed: map[common.Hash]bool{}}
}

// whole is a transport that gives a node's error about a batch as a whole as an error. The prover expects a list, and would only say that it has none.
type whole struct{}

func (whole) RoundTrip(r *http.Request) (*http.Response, error) {
	a, err := http.DefaultTransport.RoundTrip(r)
	if err != nil || a.StatusCode != http.StatusOK {
		return a, err
	}
	b := bufio.NewReader(a.Body)
	if first, _ := b.Peek(1); string(first) == "{" {
		defer a.Body.Close()
		var m struct {
			Error struct {
				Code    int
				Message string
			}
		}
		if err := json.NewDecoder(io.LimitReader(b, 1<<16)).Decode(&m); err != nil {
			return nil, fmt.Errorf("one object for a batch: %w", err)
		}
		return nil, fmt.Errorf("the node answers the batch with error %d: %.200s", m.Error.Code, m.Error.Message)
	}
	a.Body = struct {
		io.Reader
		io.Closer
	}{b, a.Body}
	return a, nil
}

func (a *AdiriCommittee) covers(ctx context.Context, b finality.BlockRef) (bool, *finality.PendingState, error) {
	b.Chain = finality.ChainAdiri
	if a.signed[b.Hash] {
		return true, nil, nil
	}
	signed, pending, err := a.prover.BuildLeg(ctx, b)
	if err != nil || signed == nil {
		return false, pending, err
	}
	a.signed[b.Hash] = true
	return true, nil, nil
}

// Certified is Committee's.
func (a *AdiriCommittee) Certified(ctx context.Context, h *types.Header) (bool, error) {
	raw, err := evidence.Header(h)
	if err != nil {
		return false, err
	}
	ok, _, err := a.covers(ctx, finality.BlockRef{Number: h.Number.Uint64(), Hash: h.Hash(), HeaderRLP: common.FromHex(raw)})
	return ok, err
}

// Last is Committee's: the end of the last epoch before the first one without a certificate.
func (a *AdiriCommittee) Last(ctx context.Context) (uint64, common.Hash, bool, error) {
	if a.open != 0 { // each leg asks, and the way from the first committee is long: while there is no newer record the answer stays
		if _, err := a.prover.RawCall(ctx, "tn_epochRecord", a.open); err != nil {
			return a.last.Number, a.last.Hash, true, ctx.Err()
		}
	}
	// No block has this number, so the answer names the first epoch that no certificate covers.
	_, pending, err := a.covers(ctx, finality.BlockRef{Number: 1 << 62})
	if err != nil {
		return 0, common.Hash{}, false, err
	}
	var open uint64
	if pending != nil {
		open, _ = pending.Judged["epoch"].(uint64)
	}
	if open == 0 {
		return 0, common.Hash{}, false, nil
	}
	if open != a.open {
		raw, err := a.prover.RawCall(ctx, "tn_epochRecord", open-1)
		if err != nil {
			return 0, common.Hash{}, false, err
		}
		_, _, _, _, record, err := adiri.DecodeEpochRecord(json.RawMessage(raw))
		if err != nil {
			return 0, common.Hash{}, false, fmt.Errorf("the record of epoch %d: %w", open-1, err)
		}
		if ok, _, err := a.covers(ctx, finality.BlockRef{Number: record.FinalState.Number, Hash: record.FinalState.Hash}); err != nil || !ok {
			return 0, common.Hash{}, false, err
		}
		a.open, a.last = open, record.FinalState
	}
	return a.last.Number, a.last.Hash, true, nil
}
