package finality

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	lift "github.com/certen/proofs-service/lift/pkg/finality"
	arbbuild "github.com/certen/proofs-service/lift/pkg/finality/arbfinal/build"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/ethsepolia"
	"github.com/certen/proofs-service/lift/pkg/finality/l1adapt"
	"github.com/certen/proofs-service/lift/pkg/finality/lcssz"
)

// head says which block of Ethereum Sepolia is final, by its sync committees. It starts from the newest pinned committee. The library's own source starts from
// the newest pinned checkpoint, which only the first entry of the pins has, and that one is too old.
type head struct {
	urls []string
	pins *lift.Pins
	http *http.Client
	log  func(string, ...any)
	now  func() time.Time
}

// tooOld is the library's own waiting state when the pins end too long before the head.
type tooOld struct{ state *lift.PendingState }

func (e *tooOld) Error() string                    { return e.state.Error() }
func (e *tooOld) PendingState() *lift.PendingState { return e.state }

// FinalizedAt is that of runtime.LCFeed. What a node says is checked here, so one that lies is one that does not answer.
func (h *head) FinalizedAt(ctx context.Context) (ethl1.LC, uint64, error) {
	var bad []error
	for i, url := range h.urls {
		lc, slot, err := h.from(ctx, strings.TrimRight(url, "/"))
		var stop *tooOld
		if err == nil || errors.As(err, &stop) || ctx.Err() != nil {
			return lc, slot, err
		}
		err = fmt.Errorf("light client node %d: %w", i+1, ethrpc.RedactError(err))
		h.log("finality: %v", err)
		bad = append(bad, err)
	}
	return ethl1.LC{}, 0, errors.Join(append(bad, errors.New("no node says which block of Ethereum Sepolia is final"))...)
}

func (h *head) from(ctx context.Context, url string) (ethl1.LC, uint64, error) {
	none := func(err error) (ethl1.LC, uint64, error) { return ethl1.LC{}, 0, err }
	from := &ethsepolia.HTTPSource{Base: url, Client: h.http}
	update, err := from.FinalityUpdate(ctx)
	if err != nil {
		return none(err)
	}
	if len(update) < 8 {
		return none(errors.New("a finality update without a slot"))
	}
	period := binary.LittleEndian.Uint64(update[len(update)-8:]) / 32 / 256
	eth, err := h.pins.Sepolia()
	if err != nil {
		return none(err)
	}
	pin, err := eth.AnchorFor(period)
	if err != nil {
		return none(err)
	}
	if period-pin.Period > uint64(eth.MaxLinks) {
		return none(&tooOld{ethsepolia.LedgerIncomplete(h.pins, eth, period, &pin, h.now())})
	}
	// the committee of a period stands in the update of the period before
	before, err := from.Updates(ctx, pin.Period-1, 1)
	if err != nil {
		return none(err)
	}
	if len(before) != 1 {
		return none(fmt.Errorf("%d updates for one period", len(before)))
	}
	body, err := lcssz.NextCommittee(lcssz.LayoutOfUpdate(before[0]), before[0])
	if err != nil {
		return none(err)
	}
	root, err := hex.DecodeString(strings.TrimPrefix(pin.CommitteeRoot, "0x"))
	if err != nil || len(root) != 32 {
		return none(errors.New("a pinned committee without a root"))
	}
	lc, err := (&arbbuild.BeaconLC{Beacon: url, HTTP: h.http, AnchorKind: 1, AnchorPeriod: pin.Period, AnchorRoot: [32]byte(root),
		AnchorBody: ethl1.LB{Layout: ethl1.LayoutNone, SSZ: body}, MaxLinks: eth.MaxLinks}).LC(ctx)
	if err != nil {
		return none(err)
	}
	if _, err := ethl1.VerifyFinalizedHead(l1adapt.Pins(eth), lc); err != nil {
		return none(l1adapt.State(err))
	}
	return lc, binary.LittleEndian.Uint64(lc.FinalUpdate.SSZ[len(lc.FinalUpdate.SSZ)-8:]), nil
}
