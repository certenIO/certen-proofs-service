package worker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/authority"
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
	named    []uint64                // the heights of the statement (three, in version 5 two), the first being N+1; for a batch the one that it starts from
	wrapped  []uint64                // the ends of the wrapped steps
	headers  map[uint64]rules.Header // what the light client's events say
	proof    types.Log               // the first IntentProven, whose words the anchor's record holds
	time     uint64                  // of the header under which the leg was proven
	chainID  string                  // of the partition's consensus
	heads    []authority.Head        // under which the accounts of the approvers may be taken, the newest first
}

// checkRecord says whether the anchor's record of the leg at W holds what its first proof said (zkev/1, rule 17 of a leg that did not run). Later
// proofs of the same hash may add the flags 1 and 16 to it, nothing else. In version 5 they may add the flag 1, and one that read the ledger whole takes
// the flag 32 away and settles the rules.
func (x *path) checkRecord(row release.Row, anchor chain.Account, txHash string, account [32]byte) error {
	s := anchorRecord(row, txHash)
	word := func(i int) common.Hash { return common.BytesToHash(x.proof.Data[32*i : 32*i+32]) }
	r := anchor.Slots[s[3]]
	now, was := record{binary.BigEndian.Uint32(r[12:16]), binary.BigEndian.Uint32(r[8:12])}, recordIn(x.proof)
	may := was.flags&^now.flags == 0 && (was.flags^now.flags)&^17 == 0 && was.rules == now.rules
	if row.V5() {
		may = was.mayBecome(now)
	}
	switch {
	case r[7] != 1:
		return held("evidence_refused:anchor_record", "the anchor holds no record of the leg")
	case anchor.Slots[s[0]] != x.proof.Topics[2] || anchor.Slots[s[1]] != word(0) || anchor.Slots[s[2]] != account:
		return held("evidence_refused:anchor_record", "the account or the commitment of the anchor's record is not the one of the proof")
	case common.BytesToHash(r[24:32]) != word(1) || common.BytesToHash(r[16:24]) != word(2):
		return held("evidence_refused:anchor_record", "the height or the index of the anchor's record is not the one of the proof")
	case row.V5() && anchor.Slots[s[4]] != slot(x.time):
		return held("evidence_refused:anchor_record", "the time in the anchor's record is not the one of the proof's header")
	case word(3).Big().BitLen() > 32 || word(4).Big().BitLen() > 32 || !may:
		return held("evidence_refused:anchor_record", "the flags or the executor of the anchor's record cannot come from the ones of the proof")
	}
	return nil
}

// anchorRecord gives the slots of an anchor's record: four, and in version 5 a fifth with the time of the header.
func anchorRecord(row release.Row, txHash string) []common.Hash {
	n := 4
	if row.V5() {
		n = 5
	}
	return recordSlots(common.HexToHash(txHash), 0, n)
}

func headerSlots(heights []uint64) []common.Hash {
	var out []common.Hash
	for _, h := range slices.Compact(slices.Sorted(slices.Values(heights))) {
		out = append(out, recordSlots(slot(h), 3, 3)...)
	}
	return out
}

// record is what an anchor holds of flags and rules after a proof. In version 4 the rules are the executor's version alone.
type record struct{ flags, rules uint32 }

const (
	hasResults    = 1  // the block's results corroborate the execution
	unknownFields = 32 // the ledger of Accumulate held something that the program did not read
)

func recordIn(proof types.Log) record {
	return record{binary.BigEndian.Uint32(proof.Data[124:128]), binary.BigEndian.Uint32(proof.Data[156:160])}
}

// normal is what the adapter for payments asks of a record beside the flags that both adapters ask for.
func (r record) normal(row release.Row) bool {
	return r.complete() && row.Listed(r.rules)
}

func (r record) complete() bool { return r.flags&hasResults != 0 && r.flags&unknownFields == 0 }

// mayBecome says whether later proofs can have made `now` of r (zkev/1, 9.2).
func (r record) mayBecome(now record) bool {
	changed := r.flags ^ now.flags
	return changed&^(hasResults|unknownFields) == 0 && r.flags&hasResults&^now.flags == 0 && now.flags&unknownFields&^r.flags == 0 &&
		(r.rules == now.rules || changed&unknownFields != 0)
}

// proofOf is the place of the IntentProven that shows why the leg could run through the row's adapter, or, for a leg that did not run, of the first one
// at or before block D. In version 5 a record may have been changed before the run: the adapter for payments took it from the first normal one on, and
// the one for CONTROL as it stood, which the last one before the run says.
func (p *pass) proofOf(row release.Row, D uint64, notRun bool) int {
	of := func(e logged) bool {
		return e.event.Proof != nil && e.event.Proof.Anchor == row.Anchor && e.log.BlockNumber <= D
	}
	ran := p.ran()
	if !row.V5() || notRun || ran < 0 {
		return slices.IndexFunc(p.events, of)
	}
	found := -1
	for i, e := range p.events {
		if !of(e) || !e.before(p.kernelLog[ran].log) || len(e.log.Data) < 160 {
			continue
		}
		if row.Role == release.Payments {
			if recordIn(e.log).normal(row) {
				return i
			}
			continue
		}
		found = i
	}
	return found
}

// anchors adds the logs of the kernel's anchors for version 5 on a chain with one operator. There the record can change, and of a run through the adapter
// for CONTROL nothing but the logs says how it stood. So they are read by the header walk, which a node cannot leave a log out of, as far as the committee
// has signed. What comes after that is as the node says, and no leg that ran there is finished with it (build).
func (p *pass) anchors(ctx context.Context) ([]types.Log, error) {
	var all []common.Address
	for _, r := range p.w.Releases {
		for _, row := range r.On(p.leg.ChainID) {
			if a := common.HexToAddress(row.Anchor); row.V5() && p.knows(row.Adapter) && !slices.Contains(all, a) {
				all = append(all, a)
			}
		}
	}
	if p.chain.Agreed() || len(all) == 0 {
		return nil, nil
	}
	p.sources = append(p.sources, all...)
	sure, err := p.w.signed(ctx, p.chain, p.final)
	if err != nil {
		return nil, err
	}
	var logs []types.Log
	from := p.chain.start(lights.Cursor{}).Number + 1
	if sure != nil {
		if logs, err = p.w.read(ctx, p.chain, sure, true, all...); err != nil {
			return nil, err
		}
		p.walked, from = sure.Number.Uint64(), sure.Number.Uint64()+1
	}
	return logs, p.w.fetch(ctx, p.chain, from, p.final, all, func(_ lights.Cursor, more []types.Log) error {
		logs = append(logs, more...)
		return nil
	})
}

// firstProof includes an IntentProven and requires it to be the first for its hash on its anchor.
func (p *pass) firstProof(ctx context.Context, l types.Log, row release.Row) (*evidence.Inclusion, evidence.Receipt, error) {
	return p.proofLog(ctx, l, row, true)
}

// unlisted: a proof before the run made the record complete, by rules that the release does not list. No later proof changes such a record, so no log is
// missing: the release is wrong.
func (p *pass) unlisted(row release.Row) bool {
	ran := p.ran()
	return ran >= 0 && row.Role == release.Payments && slices.ContainsFunc(p.events, func(e logged) bool {
		return e.event.Proof != nil && e.event.Proof.Anchor == row.Anchor && e.before(p.kernelLog[ran].log) && len(e.log.Data) >= 160 && recordIn(e.log).complete() && !recordIn(e.log).normal(row)
	})
}

// proofLog includes an IntentProven, and requires it to be the first or, on an anchor for version 5, any that its anchor wrote.
func (p *pass) proofLog(ctx context.Context, l types.Log, row release.Row, first bool) (*evidence.Inclusion, evidence.Receipt, error) {
	in, r, err := p.included(ctx, l)
	if err != nil {
		return nil, r, err
	}
	p.rests = append(p.rests, p.headers[l.BlockNumber])
	is, what := rules.AnyProof, "followed by its ledger header"
	if first {
		is, what = rules.FirstProof, "the first on its anchor"
	}
	if r.At+1 < len(r.Logs) && len(r.Logs[r.At+1].Topics) > 0 && (r.Logs[r.At+1].Topics[0] == intentHeader) != row.V5() {
		return nil, r, held("evidence_refused:statement_version", "the anchor %s is not for the statement that its release says", row.Anchor)
	}
	if !is(receiptLogs(r.Logs), r.At, row.Anchor, p.leg.TxHash) {
		return nil, r, p.doubt(ctx, common.HexToAddress(row.Anchor), "log_gap", "the proof in block %d is not %s", l.BlockNumber, what)
	}
	return in, r, nil
}

// proven fills in the authorisation of a leg whose proof the row's anchor has recorded, and finds the header steps below it.
// notRun: the leg did not run, or it is not known yet; then the proof must be the first.
func (p *pass) proven(ctx context.Context, a *evidence.Authorization, row release.Row, l types.Log, notRun bool) (*path, error) {
	in, r, err := p.proofLog(ctx, l, row, notRun || !row.V5())
	if err != nil {
		return nil, err
	}
	a.Event, a.Adapter, a.Anchor, a.LightClient = in, &row.Adapter, &row.Anchor, &row.LightClient
	next := r.Logs[r.At+1] // FirstProof has required it
	if len(l.Data) < 160 || len(l.Topics) < 3 || len(next.Data) < 96 {
		return nil, errLogs
	}
	height := func(data []byte, i int) uint64 { return binary.BigEndian.Uint64(data[32*i+24 : 32*i+32]) }
	ledger := []uint64{height(next.Data, 0)}
	if !row.V5() {
		ledger = append(ledger, height(next.Data, 2))
	}
	x := path{named: append([]uint64{height(l.Data, 1)}, ledger...), headers: map[uint64]rules.Header{}, proof: l}
	start, err := p.section(ctx, a, row, l, r)
	if err != nil {
		return nil, err
	}
	if start != nil { // the headers of the payment and of the ledger are not on the light client: the batch leads to them from this one
		x.named = []uint64{start.Height}
		x.time = binary.BigEndian.Uint64(r.Logs[r.At+2].Data[56:64])
	}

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
	if start == nil {
		x.time = x.headers[x.named[0]].Seconds
	} else if x.headers[start.Height] != *start {
		return nil, held("evidence_refused:header_hash", "the light client has another header at height %d than the batch starts from", start.Height)
	}
	if t := x.time; t != p.rule.Time {
		return nil, held("providers_disagree", "the light client has time %d for the leg's header, Accumulate's nodes said %d", t, p.rule.Time)
	}
	x.chainID = lc.ChainID
	// A node serves past state only for a while: the newest header that the light client has is tried first, then the one of the statement.
	if head, onward, err := rules.Onward(lc, events, x.named); err == nil {
		x.heads = append(x.heads, authority.Head{Height: head.Height, Hash: common.HexToHash(head.Hash), Steps: onward})
	}
	if h, ok := x.headers[x.named[0]]; ok && (len(x.heads) == 0 || x.heads[0].Height != h.Height) {
		x.heads = append(x.heads, authority.Head{Height: h.Height, Hash: common.HexToHash(h.Hash)})
	}
	a.Steps = &x.steps
	return &x, x.wraps()
}

// sectionBytes is the length of a section of a batch: 13 words.
const sectionBytes = 416

// section finds, for a payment that its anchor recorded out of a batch, the event that shows the section, puts it into the authorisation, and gives the
// header that the batch starts from. Nil when the payment was proven alone.
func (p *pass) section(ctx context.Context, a *evidence.Authorization, row release.Row, l types.Log, r evidence.Receipt) (*rules.Header, error) {
	if a.Batch = nil; !row.V5() || r.At+2 >= len(r.Logs) {
		return nil, nil
	}
	named := r.Logs[r.At+2]
	if named.Address != l.Address || len(named.Topics) != 3 || named.Topics[0] != intentInBatch || named.Topics[1] != l.Topics[1] || len(named.Data) != 64 {
		return nil, nil
	}
	i := slices.IndexFunc(p.sections, func(s types.Log) bool { return s.Address == l.Address && s.Topics[1] == named.Topics[2] })
	if i < 0 || !(logged{log: p.sections[i]}).before(l) {
		return nil, p.doubt(ctx, l.Address, "log_gap", "the leg was recorded out of section %s, and no log before it shows that the anchor took it", named.Topics[2])
	}
	in, shown, err := p.included(ctx, p.sections[i])
	if err != nil {
		return nil, err
	}
	p.rests = append(p.rests, p.headers[p.sections[i].BlockNumber])
	// The bytes are compared as the receipt has them: offset, length, and the section itself.
	data := shown.Logs[shown.At].Data
	if len(data) != 64+sectionBytes || common.BytesToHash(data[:32]) != slot(32) || common.BytesToHash(data[32:64]) != slot(sectionBytes) || sha256.Sum256(data[64:]) != named.Topics[2] {
		return nil, held("evidence_refused:batch_section", "the event of section %s does not show it", named.Topics[2])
	}
	word := func(i int) []byte { return data[64+32*i : 96+32*i] }
	for i, bits := range map[int]int{2: 64, 5: 64, 6: 30} {
		if new(big.Int).SetBytes(word(i)).BitLen() > bits {
			return nil, held("evidence_refused:batch_section", "word %d of section %s is out of its range", i, named.Topics[2])
		}
	}
	a.Batch = in
	return &rules.Header{Height: binary.BigEndian.Uint64(word(2)[24:]), Hash: hx(word(3)), NextVals: hx(word(4)), Seconds: binary.BigEndian.Uint64(word(5)[24:]),
		Nanos: binary.BigEndian.Uint32(word(6)[28:])}, nil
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
