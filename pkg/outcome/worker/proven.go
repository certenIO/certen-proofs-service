package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// path is the header steps of a proven leg.
type path struct {
	steps    rules.Steps
	segments map[string][]byte
	named    []uint64                // the three heights of the statement, the first being N+1
	wrapped  []uint64                // the ends of the wrapped steps
	headers  map[uint64]rules.Header // what the light client's events say
	proof    types.Log               // the first IntentProven, whose words the anchor's record holds
}

// checkRecord says whether the anchor's record of the leg at W holds what its first proof said (zkev/1, rule 17 of a leg that did not run). Later
// proofs of the same hash may add the flags 1 and 16 to it, nothing else.
func (x *path) checkRecord(anchor chain.Account, txHash string, account [32]byte) error {
	s := recordSlots(common.HexToHash(txHash), 0, 4)
	word := func(i int) common.Hash { return common.BytesToHash(x.proof.Data[32*i : 32*i+32]) }
	r := anchor.Slots[s[3]]
	flags, said := binary.BigEndian.Uint32(r[12:16]), word(3)
	switch {
	case r[7] != 1:
		return held("evidence_refused:anchor_record", "the anchor holds no record of the leg")
	case anchor.Slots[s[0]] != x.proof.Topics[2] || anchor.Slots[s[1]] != word(0) || anchor.Slots[s[2]] != account:
		return held("evidence_refused:anchor_record", "the account or the commitment of the anchor's record is not the one of the proof")
	case common.BytesToHash(r[24:32]) != word(1) || common.BytesToHash(r[16:24]) != word(2) || common.BytesToHash(r[8:12]) != word(4):
		return held("evidence_refused:anchor_record", "the height, the index or the executor of the anchor's record is not the one of the proof")
	case common.BytesToHash(said[28:]) != said || flags&binary.BigEndian.Uint32(said[28:]) != binary.BigEndian.Uint32(said[28:]) ||
		(flags^binary.BigEndian.Uint32(said[28:]))&^17 != 0:
		return held("evidence_refused:anchor_record", "the flags of the anchor's record are not the ones of the proof")
	}
	return nil
}

func headerSlots(heights []uint64) []common.Hash {
	var out []common.Hash
	for _, h := range slices.Compact(slices.Sorted(slices.Values(heights))) {
		out = append(out, recordSlots(slot(h), 3, 3)...)
	}
	return out
}

// firstProof includes an IntentProven and requires it to be the first for its hash on its anchor.
func (p *pass) firstProof(ctx context.Context, l types.Log, anchor string) (*evidence.Inclusion, evidence.Receipt, error) {
	in, r, err := p.included(ctx, l)
	if err != nil {
		return nil, r, err
	}
	p.rests = append(p.rests, p.headers[l.BlockNumber])
	if !rules.FirstProof(receiptLogs(r.Logs), r.At, anchor, p.leg.TxHash) {
		return nil, r, p.doubt(ctx, common.HexToAddress(anchor), "log_gap", "the proof in block %d is not the first on its anchor", l.BlockNumber)
	}
	return in, r, nil
}

// proven fills in the authorisation of a leg whose proof the row's anchor has recorded, and finds the header steps below it.
func (p *pass) proven(ctx context.Context, a *evidence.Authorization, row release.Row, l types.Log) (*path, error) {
	in, r, err := p.firstProof(ctx, l, row.Anchor)
	if err != nil {
		return nil, err
	}
	a.Event, a.Adapter, a.Anchor, a.LightClient = in, &row.Adapter, &row.Anchor, &row.LightClient
	next := r.Logs[r.At+1] // FirstProof has required it
	if len(l.Data) < 160 || len(l.Topics) < 3 || len(next.Data) < 96 {
		return nil, errLogs
	}
	height := func(data []byte, i int) uint64 { return binary.BigEndian.Uint64(data[32*i+24 : 32*i+32]) }
	x := path{named: []uint64{height(l.Data, 1), height(next.Data, 0), height(next.Data, 2)}, headers: map[uint64]rules.Header{}, proof: l}

	lc, err := row.Light()
	if err != nil {
		return nil, err
	}
	p.sources = append(p.sources, common.HexToAddress(row.LightClient))
	events, err := p.w.lights(ctx, p.chain, row, p.final, &l)
	if err != nil {
		return nil, err
	}
	if x.steps, x.segments, err = rules.StepsOf(lc, events, x.named); err != nil {
		return nil, p.doubt(ctx, common.HexToAddress(row.LightClient), "log_gap", "the events of light client %s do not lead to the headers of the proof", row.LightClient)
	}
	x.headers[lc.Checkpoint.Height] = lc.Checkpoint
	for _, e := range events {
		x.headers[e.To.Height] = e.To
	}
	if t := x.headers[x.named[0]].Seconds; t != p.rule.Time {
		return nil, held("providers_disagree", "the light client has time %d for the leg's header, Accumulate's nodes said %d", t, p.rule.Time)
	}
	a.Steps = &x.steps
	return &x, x.wraps()
}

// wraps finds the ends of the wrapped steps.
func (x *path) wraps() error {
	x.wrapped = nil
	return x.each(func(s rules.Step) error {
		if s.Kind != "wrapped" {
			return nil
		}
		to, err := strconv.ParseUint(s.To, 10, 64)
		x.wrapped = append(x.wrapped, to)
		return err
	})
}

// each goes over all steps of all paths, those in segment files too.
func (x *path) each(f func(rules.Step) error) error {
	for _, l := range append([]rules.StepList{x.steps.Updates}, x.steps.Backfills...) {
		steps := []rules.Step{}
		for _, name := range l.Segments {
			var g struct{ Steps []rules.Step }
			if err := json.Unmarshal(x.segments[name], &g); err != nil {
				return err
			}
			steps = append(steps, g.Steps...)
		}
		for _, s := range append(steps, l.Rest...) {
			if err := f(s); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkPath judges the steps by the rules, with the hops and the light client's records beside them. shown is the light client's account at W;
// notRun says that the state addition has to show the named headers as well.
func (p *pass) checkPath(ctx context.Context, row release.Row, x *path, shown chain.Account, notRun bool) error {
	lc, err := row.Light()
	if err != nil {
		return err
	}
	record := func(height uint64) (rules.Header, bool) {
		s := recordSlots(slot(height), 3, 3)
		last, ok := shown.Slots[s[2]]
		if !ok || shown.Slots[s[0]] == (common.Hash{}) {
			return rules.Header{}, false
		}
		return rules.Header{Height: height, Hash: shown.Slots[s[0]].Hex(), NextVals: shown.Slots[s[1]].Hex(), Seconds: binary.BigEndian.Uint64(last[24:]),
			Nanos: binary.BigEndian.Uint32(last[20:24])}, true
	}
	if notRun || len(x.wrapped) > 0 {
		if got := shown.CodeHash.Hex(); got != row.LightClientCodeHash {
			return held("evidence_refused:light_client_code", "the code of %s is not the release's", row.LightClient)
		}
	}
	named := map[uint64]string{}
	for _, h := range x.named {
		named[h] = x.headers[h].Hash
		if r, ok := record(h); notRun && !ok {
			return held("evidence_refused:header_anchored", "the light client has no header %d", h)
		} else if notRun && r != x.headers[h] { // hash, next set and time, as zkev/1 compares them
			return held("evidence_refused:header_fork", "the light client does not hold the header %d of its event", h)
		}
	}
	var asked error
	bad := rules.CheckSteps(lc, x.steps, named, rules.StepSources{
		File: func(name string) []byte { return x.segments[name] },
		// A direct step was accepted by the light client itself, which the event in an agreed block shows, and a hop was judged before it
		// was kept. The separate verifier checks every proof again.
		Prove:  func(rules.Step) bool { return true },
		Record: record,
		// A hop was found by a worker that asked the chain whether it is good. One false yes must not last, so it is asked again here.
		Hop: func(from, to string) []rules.Step {
			a, _ := strconv.ParseUint(from, 10, 64)
			b, _ := strconv.ParseUint(to, 10, 64)
			raw, err := p.w.Store.Hop(ctx, p.leg.ChainID, row.LightClient, a, b)
			if errors.Is(err, store.ErrAbsent) || err == nil && len(raw) == 0 {
				return nil
			}
			var h evidence.Hop
			if err == nil {
				err = json.Unmarshal(raw, &h)
			}
			good := err == nil
			for _, step := range h.Steps {
				if good {
					good, err = lights.Accepted(ctx, p.chain.Chain, row, step)
				}
			}
			if err == nil && !good { // an empty one is looked for again
				err = p.w.Store.PutHop(ctx, p.leg.ChainID, row.LightClient, a, b, nil)
			}
			if err != nil {
				asked = err
			}
			if !good {
				return nil
			}
			p.files.hops = append(p.files.hops, hop{a, b, raw})
			return h.Steps
		},
	})
	switch {
	case asked != nil:
		return asked
	case bad == "step_hop_missing", bad == "step_record_missing":
		return held(bad, "for a header step of light client %s", row.LightClient)
	case bad != "":
		return p.doubt(ctx, common.HexToAddress(row.LightClient), "log_gap", "the events of light client %s are not one path (the search begins at block %d of the config): %s", row.LightClient, p.chain.From, bad)
	}
	return nil
}

// lights gives the events of a row's light client up to the log `upTo`, or all when it is nil. What is seen for the first time is kept at once:
// the transaction, and for a step that came through another contract its hop, because nodes forget traces and Accumulate forgets headers.
func (w *Worker) lights(ctx context.Context, c *Chain, row release.Row, final *types.Header, upTo *types.Log) ([]rules.HeaderEvent, error) {
	client := common.HexToAddress(row.LightClient)
	walk := !c.Agreed()
	if walk {
		sure, err := w.signed(ctx, c, final)
		if err != nil {
			return nil, err
		}
		if sure == nil || upTo != nil && sure.Number.Uint64() < upTo.BlockNumber {
			return nil, held("awaiting_committee", "the header walk stands before the proof, as no certificate covers it yet")
		}
		final = sure
	}
	logs, err := w.read(ctx, c, final, walk, client)
	if err != nil {
		return nil, err
	}
	lc, err := row.Light()
	if err != nil {
		return nil, err
	}
	known, head := map[uint64]rules.Header{lc.Checkpoint.Height: lc.Checkpoint}, lc.Checkpoint
	out := []rules.HeaderEvent{}
	for _, l := range logs {
		if upTo != nil && !(logged{log: l}).before(*upTo) {
			break
		}
		raw, err := w.Store.Transaction(ctx, l.TxHash)
		if errors.Is(err, store.ErrAbsent) {
			if raw, err = c.Transaction(ctx, l.TxHash); err == nil {
				err = w.Store.PutTransaction(ctx, l.TxHash, raw)
			}
		}
		var e rules.HeaderEvent
		var ok, odd bool
		if err == nil {
			e, ok, err = lights.Event(l, raw)
			odd = err != nil
		}
		if odd || errors.Is(err, chain.ErrNoTx) { // the log cannot be one of the light client
			return nil, errors.Join(lights.ErrGap, err, w.doubt(ctx, c, store.Key{}, client))
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		from := head
		if e.Backfill {
			from, ok = known[e.From]
		}
		if known[e.To.Height] = e.To; !e.Backfill {
			head = e.To
		}
		out = append(out, e)
		if e.Call == nil && ok {
			if err := w.keepHop(ctx, c, row, from, e, l.TxHash, raw); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// keepHop finds and keeps the hop of a wrapped step once. Not finding it is no error here: only a leg that needs it waits.
func (w *Worker) keepHop(ctx context.Context, c *Chain, row release.Row, from rules.Header, e rules.HeaderEvent, tx common.Hash, raw []byte) error {
	if raw, err := w.Store.Hop(ctx, c.ID, row.LightClient, from.Height, e.To.Height); len(raw) > 0 || err != nil && !errors.Is(err, store.ErrAbsent) {
		return err
	}
	h, err := lights.HopOf(ctx, c.Chain, row, from, e, tx, raw)
	if err != nil {
		if errors.Is(err, chain.ErrTooFew) && ctx.Err() == nil {
			w.Log("no hop yet for header %d of light client %s on chain %d: %v", e.To.Height, row.LightClient, c.ID, err)
			return nil
		}
		return err
	}
	header := fmt.Sprintf("header %d of light client %s on chain %d", e.To.Height, row.LightClient, c.ID)
	if h == nil {
		return w.trouble(ctx, header, "hop_to_be_proved", "its proof cannot be found")
	}
	file, err := evidence.Bytes(&evidence.Hop{From: strconv.FormatUint(h.From, 10), To: strconv.FormatUint(h.To, 10), Steps: h.Steps})
	if err != nil {
		return err
	}
	return errors.Join(w.Store.PutHop(ctx, c.ID, row.LightClient, h.From, h.To, file), w.Store.TroubleOver(ctx, header))
}
