package finality

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// Keeper brings the evidence of every finished leg to the highest level that its chain has. What it knows beside the store it can lose: each look begins at
// the legs in the store.
type Keeper struct {
	Store store.Store
	Maker Maker
	// Header gives the header that the chain's own two providers agree on.
	Header func(ctx context.Context, chainID, number uint64) (*types.Header, error)
	// Rests asks the separate verifier: see worker.Rests.
	Rests func(ctx context.Context, file []byte, leg store.Leg, s store.State) ([]worker.Rests, error)
	// Replaced calls a person when the chain has another block than the one that a leg rests on: see worker.Replaced.
	Replaced func(ctx context.Context, chainID, number uint64, hash, found string) error
	Build    string // of this worker, with its verifier
	Builders int    // proofs that are made at the same time
	Log      func(string, ...any)
	Now      func() time.Time
	Beat     func()
	// Looked hears of each of Chains, after a pass, that all its legs were gone through without a fault. A proof that is waited for is none.
	Looked func(chain uint64)
	Chains []uint64

	mu    sync.Mutex
	units map[unit]*progress
	files map[string]*progress // by core: when the file was last looked at, and when to try again
	done  map[store.Key]ready
	slots map[string]string // by core: the hash of the slots addition that its file has, or has to do without
	bare  map[string]string // and of the one that this verifier does not take
	owed  map[string]bool   // by core: its file may lack who approved it, and nobody has refused that
	plain map[string]string // by core: the leg's own file whose approvers this verifier does not take beside the finality, or that have no room there
	until time.Time         // no more questions of prepare about kept files begin in this pass after that
	fresh time.Time         // and none about new ones after that
}

// unit is one proof that legs may share.
type unit struct {
	chain uint64
	block string
	level lift.Level
}

type progress struct {
	have  bool
	next  time.Time
	wait  time.Duration // 0 but after a fault
	why   string
	since time.Time       // when it was first not there
	named map[string]bool // every reason since then, without what changes with the time
	told  time.Time       // when the log last had one
	check time.Time
}

// How long is waited. A failure waits longer each time; a proof that is to come at a known time is asked for then, and not before.
const (
	first   = time.Minute
	longest = time.Hour
	later   = 5 * time.Minute  // what waits, and nobody knows for how long
	audit   = 24 * time.Hour   // between two looks at a file that is finished
	daily   = 24 * time.Hour   // between two lines about a proof that is still not there
	asking  = time.Minute      // of one pass goes to questions about files, however many there are
	atOnce  = 20               // proofs are tried in one pass, those first that wait the longest
	making  = 10 * time.Minute // no more of them begin in one pass after that: a new leg is only seen when the next pass begins
)

// Run works until ctx ends.
func (k *Keeper) Run(ctx context.Context, every time.Duration) {
	for ctx.Err() == nil {
		if err := k.Pass(ctx); err != nil && ctx.Err() == nil {
			k.Log("finality: %v", err)
		}
		k.beat()
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

func (k *Keeper) beat() {
	if k.Beat != nil {
		k.Beat()
	}
}

func (k *Keeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// ready is when a leg was found finished, and its core.
type ready struct {
	at   time.Time
	core string
}

// want is a leg whose file has not the highest level.
type want struct {
	leg store.Leg
	is  store.State
	row store.Finality
	top uint8
	// blocks are those of a corrected outcome, by the separate verifier's word.
	blocks []store.Block
}

// job is a unit that is due.
type job struct {
	unit
	number uint64
}

// Pass looks once at every finished leg, makes the proofs that are due, and puts together the files that can rise.
func (k *Keeper) Pass(ctx context.Context) error {
	if k.units == nil {
		k.units, k.files, k.done = map[unit]*progress{}, map[string]*progress{}, map[store.Key]ready{}
		k.slots, k.bare, k.owed, k.plain = map[string]string{}, map[string]string{}, map[string]bool{}, map[string]string{}
	}
	k.until = k.now().Add(asking)
	k.fresh = k.until.Add(asking) // after an update every kept file is asked about again; a new leg does not wait for them
	legs, err := k.Store.All(ctx)
	if err != nil {
		return err
	}
	list, err := k.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	slots, err := k.Store.SlotProofs(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)
	var wants []*want
	var due []job
	seen, bad := map[unit]bool{}, map[uint64]bool{}
	for _, l := range legs {
		levels := k.Maker.Levels(l.ChainID)
		if at, ok := k.done[l.Key]; len(levels) == 0 || ok && k.now().Sub(at.at) < audit && len(lines[l.Key]) == 0 && slots[at.core] == k.slots[at.core] {
			continue
		}
		s, err := k.Store.State(ctx, l.Key)
		if err != nil {
			return err
		}
		if s.Phase != store.Verified && s.Phase != store.Writing && s.Phase != store.Written {
			continue
		}
		now := store.Stand(s, lines[l.Key]) // of a corrected leg it is the outcome that holds now which is to rise
		if !now.Stands || now.Old {
			continue // a person was called, and the leg is judged again; or its file rests on a block that is gone, and is made again
		}
		s = now.Now
		w := &want{leg: l, is: s, blocks: now.Blocks, top: uint8(levels[len(levels)-1])}
		if err := k.safely(func() error { return k.prepare(ctx, w) }); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			k.Log("finality of %s: %v", worker.Subject(l.Key), err)
			bad[l.ChainID] = true
			continue
		}
		if err := k.safely(func() error { return k.join(ctx, w, slots[s.Evidence]) }); err != nil && ctx.Err() == nil {
			k.Log("the storage slots of %s: %v", worker.Subject(l.Key), err)
			bad[l.ChainID] = true
		}
		if err := k.name(ctx, w); err != nil && ctx.Err() == nil {
			k.Log("who approved %s: %v", worker.Subject(l.Key), err)
		}
		if w.row.Level >= w.top || len(w.row.Blocks) == 0 {
			bad[l.ChainID] = bad[l.ChainID] || k.file(s.Evidence).wait > 0 || k.file(overSlots(s.Evidence)).wait > 0
			if w.row.Level >= w.top && !k.owed[s.Evidence] && k.now().Sub(k.file(s.Evidence).check) < audit {
				k.done[l.Key] = ready{k.now(), s.Evidence}
			}
			continue
		}
		wants = append(wants, w)
		for _, b := range w.row.Blocks {
			number, err := strconv.ParseUint(b.Number, 10, 64)
			if err != nil {
				continue // prepare has refused such a list
			}
			for _, u := range k.missing(l.ChainID, b.Hash, levels) {
				if !seen[u] && !k.now().Before(k.of(u).next) {
					seen[u] = true
					due = append(due, job{u, number})
				}
			}
		}
	}
	slices.SortStableFunc(due, func(a, b job) int { return k.of(a.unit).next.Compare(k.of(b.unit).next) })
	k.make(ctx, due[:min(len(due), atOnce)])
	for _, w := range wants {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := k.safely(func() error { return k.rise(ctx, w) }); err != nil && ctx.Err() == nil {
			k.Log("finality of %s: %v", worker.Subject(w.leg.Key), err)
			bad[w.leg.ChainID] = true
		}
	}
	for _, w := range wants { // what failed is tried again later, and until then it is a fault
		bad[w.leg.ChainID] = bad[w.leg.ChainID] || k.file(w.is.Evidence).wait > 0 || k.file(overSlots(w.is.Evidence)).wait > 0
		for _, b := range w.row.Blocks {
			for _, u := range k.missing(w.leg.ChainID, b.Hash, k.Maker.Levels(w.leg.ChainID)) {
				bad[w.leg.ChainID] = bad[w.leg.ChainID] || k.of(u).wait > 0
			}
		}
	}
	for _, id := range k.Chains {
		if ctx.Err() == nil && !bad[id] && k.Looked != nil {
			k.Looked(id)
		}
	}
	return ctx.Err()
}

func (k *Keeper) of(u unit) *progress {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.units[u]
	if p == nil {
		p = &progress{}
		k.units[u] = p
	}
	return p
}

func (k *Keeper) file(core string) *progress {
	p := k.files[core]
	if p == nil {
		p = &progress{}
		k.files[core] = p
	}
	return p
}

// What a file can do without has a pause of its own, so that finality does not wait for it.
func overSlots(core string) string     { return "the slots of " + core }
func overApprovers(core string) string { return "the approvers of " + core }

// missing are the proofs that a block still needs: none below a level that it has.
func (k *Keeper) missing(chain uint64, block string, levels []lift.Level) []unit {
	var out []unit
	for i := len(levels) - 1; i >= 0; i-- {
		u := unit{chain, block, levels[i]}
		if k.of(u).have {
			break
		}
		out = append(out, u)
	}
	slices.Reverse(out)
	return out
}

// prepare reads the leg's row and asks for what it lacks. The row is an index, and it is not believed: once after each start, and once a day, the file is
// opened, and what another build has checked is given to the separate verifier again. A row that does not fit is made anew.
func (k *Keeper) prepare(ctx context.Context, w *want) error {
	core := w.is.Evidence
	p := k.file(core)
	row, err := k.Store.Finality(ctx, core)
	if errors.Is(err, store.ErrAbsent) {
		row = store.Finality{Core: core, Level: 1}
	} else if err != nil {
		return err
	}
	if len(w.blocks) > 0 && !slices.Equal(row.Blocks, w.blocks) { // the row is of a file that rests on a block that was replaced, or there is none yet
		row = store.Finality{Core: core, Level: 1, Blocks: w.blocks}
		if err := k.Store.SetFinality(ctx, row); err != nil {
			return err
		}
	}
	if row.File != "" && (row.By != k.Build || k.now().Sub(p.check) >= audit) {
		if k.now().Before(p.next) || k.now().After(k.until) {
			w.row = row
			return nil
		}
		wrong, err := k.look(ctx, w, &row)
		if err != nil {
			p.later(k.now())
			return err
		}
		if wrong != nil {
			k.Log("finality of %s: the kept file is not what the store says, and is made again: %v", worker.Subject(w.leg.Key), wrong)
			if err := k.Store.Disown(ctx, row.File); err != nil {
				return err
			}
			row = store.Finality{Core: core, Level: 1}
		} else {
			row.By = k.Build
		}
		if err := k.Store.SetFinality(ctx, row); err != nil {
			return err
		}
		p.check, p.wait = k.now(), 0
	}
	if len(row.Blocks) == 0 && !k.now().Before(p.next) && !k.now().After(k.fresh) {
		file, err := k.Store.File(ctx, w.is.File)
		if err != nil {
			p.later(k.now())
			return err
		}
		_, rests, _, err := k.taken(ctx, file, w)
		if err != nil {
			p.later(k.now())
			return err
		}
		for _, r := range rests {
			if _, err := strconv.ParseUint(r.Number, 10, 64); err != nil || !isHash(r.Hash) {
				p.later(k.now())
				return errors.New("the separate verifier names a block that is none")
			}
			row.Blocks = append(row.Blocks, store.Block{Hash: r.Hash, Number: r.Number, Role: r.Role})
		}
		if err := k.Store.SetFinality(ctx, row); err != nil {
			return err
		}
		p.wait = 0
	}
	w.row = row
	return nil
}

func isHash(s string) bool {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	return err == nil && len(raw) == 32 && "0x"+hex.EncodeToString(raw) == s
}

// look says what is wrong with a kept file, or nil. An error is no answer. A file that the separate verifier takes only without its approvers goes on without them, at
// the level that it has, and the row names that one. So does one over whose storage slots it gives no answer; join asks about them again.
func (k *Keeper) look(ctx context.Context, w *want, row *store.Finality) (wrong, err error) {
	file, err := k.Store.File(ctx, row.File)
	if errors.Is(err, store.ErrAbsent) {
		return err, nil
	}
	if err != nil {
		return nil, err
	}
	if evidence.Hash(file) != row.File {
		return errors.New("the bytes have another hash"), nil
	}
	_, others, final, err := open(file, row.Core)
	if err != nil {
		return err, nil
	}
	if !slices.ContainsFunc(others, func(a other) bool { return a.kind == "authority" }) && k.plain[row.Core] != w.is.File {
		k.owed[row.Core] = true // perhaps they were lost before this start: see name
	}
	if len(row.Blocks) == 0 {
		return errors.New("the row has no blocks"), nil
	}
	best := map[string]uint8{}
	for _, a := range final {
		if a.Core != row.Core {
			return errors.New("a proof beside another core"), nil
		}
		best[a.Block] = max(best[a.Block], a.Level)
	}
	for _, b := range row.Blocks {
		if best[b.Hash] < row.Level {
			return fmt.Errorf("block %s has level %d in it, and not %d", b.Number, best[b.Hash], row.Level), nil
		}
	}
	if row.By == k.Build {
		return nil, nil // the separate verifier has confirmed these very bytes
	}
	taken, rests, against, err := k.taken(ctx, file, w)
	slotless := false
	if err != nil && !errors.Is(err, worker.ErrOther) && ctx.Err() == nil {
		if less, ok := without(file, "slots"); ok {
			no := err
			if taken, rests, against, err = k.taken(ctx, less, w); err == nil {
				slotless = true
				k.unanswered(w, no)
			}
		}
	}
	if errors.Is(err, worker.ErrOther) {
		return err, nil
	}
	if err != nil {
		return nil, err
	}
	if wrong := short(rests, row.Level); wrong != nil || against == nil && !slotless {
		return wrong, nil
	}
	if against != nil {
		k.lost(w, against)
	}
	if err := k.Store.PutFile(ctx, evidence.Hash(taken), taken); err != nil {
		return nil, err
	}
	if errors.Is(against, worker.ErrOther) { // no answer is no refusal: then the file of before is still given to whoever kept its hash
		if err := k.Store.Disown(ctx, row.File); err != nil {
			return nil, err
		}
	}
	row.File = evidence.Hash(taken)
	return nil, nil
}

// short names the first block to which the separate verifier does not give the level by a proof in the file.
func short(rests []worker.Rests, level uint8) error {
	for _, r := range rests {
		if r.Basis != "finality" || r.Level < level {
			return fmt.Errorf("the separate verifier gives block %s (%s) level %d by %q, and not %d", r.Number, r.Role, r.Level, r.Basis, level)
		}
	}
	return nil
}

func (p *progress) later(now time.Time) { p.pause(now, longest) }

func (p *progress) pause(now time.Time, most time.Duration) {
	p.wait = min(max(2*p.wait, first), most)
	p.next = now.Add(p.wait)
}

// make makes the proofs that are due, a few at a time.
func (k *Keeper) make(ctx context.Context, due []job) {
	work := make(chan job)
	var all sync.WaitGroup
	for range max(k.Builders, 1) {
		all.Add(1)
		go func() {
			defer all.Done()
			for j := range work {
				k.one(ctx, j)
				k.beat()
			}
		}()
	}
	last := k.now().Add(making)
	for _, j := range due {
		if ctx.Err() != nil || k.now().After(last) {
			break
		}
		work <- j
	}
	close(work)
	all.Wait()
}

// one takes a proof from the store, or makes it, and keeps it. What the store holds is judged before it counts.
func (k *Keeper) one(ctx context.Context, j job) {
	p := k.of(j.unit)
	var waits *lift.PendingState
	err := k.safely(func() error {
		h, err := k.Header(ctx, j.chain, j.number)
		if err != nil {
			return err
		}
		if h.Hash() != common.HexToHash(j.block) {
			return errors.Join(fmt.Errorf("the chain has another block %d than %s", j.number, j.block), k.Replaced(ctx, j.chain, j.number, j.block, h.Hash().Hex()))
		}
		header, err := evidence.Header(h)
		if err != nil {
			return err
		}
		b := lift.BlockRef{Chain: j.chain, Number: j.number, Hash: h.Hash(), HeaderRLP: common.FromHex(header)}
		raw, err := k.Store.Addition(ctx, j.chain, j.block, uint8(j.level))
		if err == nil {
			if err = k.Maker.Judge(b, j.level, raw); err == nil {
				return nil
			}
			k.Log("finality: the kept proof of block %d on chain %d, level %d, does not hold, and is made again: %v", j.number, j.chain, j.level, ethrpc.RedactError(err))
		} else if !errors.Is(err, store.ErrAbsent) {
			return err
		}
		raw, waits, err = k.Maker.Make(ctx, h, b, j.level)
		if err != nil || waits != nil {
			return err
		}
		if err := k.Maker.Judge(b, j.level, raw); err != nil {
			return fmt.Errorf("the new proof does not hold: %w", err)
		}
		return k.Store.PutAddition(ctx, j.chain, j.number, j.block, uint8(j.level), raw)
	})
	if ctx.Err() != nil {
		return
	}
	now, why, about := k.now(), "", ""
	switch {
	case err != nil:
		why = ethrpc.RedactError(err).Error()
		about, _, _ = strings.Cut(why, "eta")
		p.later(now)
	case waits != nil:
		why = ethrpc.RedactText(waits.Error())
		about, _, _ = strings.Cut(why, "eta")
		about += waits.Reason // it can stand behind the eta
		if !waits.ETA.IsZero() && now.After(waits.ETA) {
			why += " (that eta is past)"
		}
		p.wait, p.next = 0, now.Add(later)
		if at := waits.ETA.Add(30 * time.Second); at.After(p.next) {
			p.next = at
			if last := now.Add(longest * 6); p.next.After(last) {
				p.next = last
			}
		}
	default:
		p.have = true
		p.since, p.named = time.Time{}, nil
		k.Log("finality: block %d on chain %d has a proof of level %d", j.number, j.chain, j.level)
	}
	if why != "" && p.since.IsZero() {
		p.since = now
	}
	if p.named == nil {
		p.named = map[string]bool{}
	}
	switch {
	case why == "":
	case !p.named[about]:
		p.named[about], p.told = true, now
		k.Log("finality: block %d on chain %d, level %d: %s", j.number, j.chain, j.level, why)
	case now.Sub(p.told) >= daily: // silence would not tell a wait from a leg that is stuck, which can go back and forth between two reasons (T-523)
		p.told = now
		k.Log("finality: block %d on chain %d, level %d, waits at least since %s: %s", j.number, j.chain, j.level, p.since.UTC().Format(time.RFC3339), why)
	}
	p.why = why
}

// sinceMark stands in a row before the time since when its leg waits. The row is all that a restart leaves of it (T-523, L30).
const sinceMark = " (waits at least since "

// sinceOf takes that time off what a row says.
func sinceOf(waits string) (string, time.Time) {
	i := strings.LastIndex(waits, sinceMark)
	if i < 0 {
		return waits, time.Time{}
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSuffix(waits[i+len(sinceMark):], ")"))
	if err != nil {
		return waits, time.Time{}
	}
	return waits[:i], at
}

// rise makes the file of the highest level that every block of a leg has, has it checked by the separate verifier, and keeps it. The leg's own file stays what it is.
func (k *Keeper) rise(ctx context.Context, w *want) error {
	levels := k.Maker.Levels(w.leg.ChainID)
	level, waits := w.top, ""
	best := map[string]lift.Level{}
	for _, b := range w.row.Blocks {
		for _, l := range levels {
			if k.of(unit{w.leg.ChainID, b.Hash, l}).have {
				best[b.Hash] = l
			}
		}
		if has := uint8(max(best[b.Hash], lift.LevelIncluded)); has < level {
			level = has
		}
		if waits == "" && uint8(best[b.Hash]) < w.top {
			old, since := sinceOf(w.row.Waits)
			block := fmt.Sprintf("block %s (%s), level ", b.Number, b.Role)
			for _, u := range k.missing(w.leg.ChainID, b.Hash, levels) {
				p := k.of(u)
				about, why := fmt.Sprintf("%s%d: ", block, u.level), p.why
				if !since.IsZero() && strings.HasPrefix(old, block) && (p.since.IsZero() || since.Before(p.since)) {
					p.since = since // the row names the highest level that was missing before a restart, and what is missing below it was so too
				}
				if why == "" { // nothing was tried since the start: what was known before it still helps whoever reads the row
					if why = strings.TrimPrefix(old, about); why == "" || why == old {
						why = "not tried yet since the start"
					}
				}
				waits = strings.ToValidUTF8(fmt.Sprintf("%s%.500s", about, why), "")
				if !p.since.IsZero() {
					waits += sinceMark + p.since.UTC().Format(time.RFC3339) + ")"
				}
			}
		}
	}
	p := k.file(w.is.Evidence)
	if level <= w.row.Level || k.now().Before(p.next) {
		if level <= w.row.Level && waits != w.row.Waits {
			w.row.Waits = waits
			return k.Store.SetFinality(ctx, w.row)
		}
		return nil
	}
	err := k.assemble(ctx, w, level, best, levels)
	if err != nil {
		p.later(k.now())
		w.row.Waits = strings.ToValidUTF8(fmt.Sprintf("%.500s", err), "")
		if errors.Is(err, worker.ErrOther) {
			w.row.Blocks = nil // it may be the list that is wrong: it is asked for again
		}
		return errors.Join(err, k.Store.SetFinality(ctx, w.row))
	}
	p.wait, p.check, p.next = 0, k.now(), time.Time{}
	w.row.Waits = waits
	if err := k.Store.SetFinality(ctx, w.row); err != nil {
		return err
	}
	k.Log("%s: evidence with finality level %d", worker.Subject(w.leg.Key), level)
	return nil
}

func (k *Keeper) assemble(ctx context.Context, w *want, level uint8, best map[string]lift.Level, levels []lift.Level) error {
	own, err := k.Store.File(ctx, w.is.File)
	if err != nil {
		return err
	}
	collect := func(all bool) ([]proof, error) {
		var out []proof
		done := map[string]bool{}
		for _, b := range w.row.Blocks {
			for _, l := range levels {
				u := unit{w.leg.ChainID, b.Hash, l}
				if done[b.Hash] || !k.of(u).have || !all && l != best[b.Hash] {
					continue
				}
				raw, err := k.Store.Addition(ctx, u.chain, u.block, uint8(l))
				if errors.Is(err, store.ErrAbsent) { // it was here: it is made again
					*k.of(u) = progress{why: "its proof is no longer in the store, and is made again"}
				}
				if err != nil {
					return nil, fmt.Errorf("the proof of block %s, level %d: %w", b.Number, l, err)
				}
				out = append(out, proof{b.Hash, uint8(l), raw})
			}
			done[b.Hash] = true
		}
		return out, nil
	}
	fit := func(own []byte) ([]byte, error) {
		proofs, err := collect(true)
		if err != nil {
			return nil, err
		}
		file, err := with(own, w.is.Evidence, proofs)
		if errors.Is(err, errLarge) {
			k.Log("finality of %s: with every proof the file is too large, so each block has only its highest", worker.Subject(w.leg.Key))
			if proofs, err = collect(false); err == nil {
				file, err = with(own, w.is.Evidence, proofs)
			}
		}
		return file, err
	}
	file, err := fit(own)
	if errors.Is(err, errLarge) {
		if bare, ok := worker.Unapproved(own); ok {
			k.Log("finality of %s: beside who approved it there is no room for its finality, so the file names no approver", worker.Subject(w.leg.Key))
			file, err = fit(bare)
		}
	}
	if err != nil {
		return err
	}
	added, err := k.Store.SlotProof(ctx, w.is.Evidence)
	if err != nil && !errors.Is(err, store.ErrAbsent) {
		return err
	}
	if err == nil && k.bare[w.is.Evidence] != evidence.Hash(added) && !k.now().Before(k.file(overSlots(w.is.Evidence)).next) {
		err := k.safely(func() error { return k.beside(ctx, w, file, added, level) })
		if err == nil || ctx.Err() != nil {
			return err
		}
		if !errors.Is(err, errNoSlots) {
			k.unanswered(w, err)
		}
	}
	return k.confirm(ctx, w, file, level)
}

// confirm has a file checked by the separate verifier, and keeps it as that of the leg.
func (k *Keeper) confirm(ctx context.Context, w *want, file []byte, level uint8) error {
	file, rests, against, err := k.taken(ctx, file, w)
	if err != nil {
		return err
	}
	if wrong := short(rests, level); wrong != nil {
		return fmt.Errorf("%w: %w", worker.ErrOther, wrong)
	}
	hash := evidence.Hash(file)
	if err := k.Store.PutFile(ctx, hash, file); err != nil {
		return err
	}
	w.row.Level, w.row.File, w.row.By = level, hash, k.Build
	k.lost(w, against)
	return nil
}

// lost keeps in mind what was said against the approvers of a file that goes without them. A refusal ends it for this verifier. After no answer they are asked about again.
func (k *Keeper) lost(w *want, against error) {
	core := w.is.Evidence
	if delete(k.owed, core); errors.Is(against, worker.ErrOther) {
		k.plain[core] = w.is.File
	} else if against != nil {
		k.owed[core] = true
		k.file(overApprovers(core)).pause(k.now(), audit)
	}
}

// name puts who approved it, by the leg's own file, back into a kept file that lost it when the verifier gave no answer. The file keeps its level, whatever is said now.
func (k *Keeper) name(ctx context.Context, w *want) error {
	core := w.is.Evidence
	p := k.file(overApprovers(core))
	if !k.owed[core] || w.row.File == "" || w.row.By != k.Build || k.now().Before(p.next) {
		return nil
	}
	err := k.safely(func() error {
		file, err := k.Store.File(ctx, w.row.File)
		if err != nil {
			return err
		}
		own, err := k.Store.File(ctx, w.is.File)
		if err != nil {
			return err
		}
		whole, err := approvedAs(file, own, core)
		if err != nil {
			return fmt.Errorf("%w: %w", worker.ErrOther, err)
		}
		if whole == nil {
			delete(k.owed, core)
			return nil
		}
		if k.now().After(k.until) {
			return nil
		}
		rests, err := k.Rests(ctx, bytes.Clone(whole), w.leg, w.is)
		k.beat()
		if err != nil {
			return err
		}
		if wrong := short(rests, w.row.Level); wrong != nil {
			return fmt.Errorf("%w: %w", worker.ErrOther, wrong)
		}
		row := w.row
		row.File = evidence.Hash(whole)
		if err := errors.Join(k.Store.PutFile(ctx, row.File, whole), k.Store.SetFinality(ctx, row)); err != nil {
			return err
		}
		w.row = row
		delete(k.owed, core)
		return nil
	})
	if errors.Is(err, worker.ErrOther) {
		k.lost(w, err)
	} else if err != nil {
		p.pause(k.now(), audit)
		return err
	}
	if !k.owed[core] {
		*p = progress{}
	}
	return err
}

// taken asks the separate verifier about a file, and gives the one that it takes: see worker.Taken.
func (k *Keeper) taken(ctx context.Context, file []byte, w *want) (taken []byte, rests []worker.Rests, against, err error) {
	taken, rests, against, err = worker.Taken(ctx, file, func(file []byte) ([]worker.Rests, error) {
		defer k.beat()
		return k.Rests(ctx, file, w.leg, w.is)
	})
	if against != nil {
		k.Log("finality of %s: the verifier does not take who approved it (%v), so its file names no approver", worker.Subject(w.leg.Key), against)
	}
	return taken, rests, against, err
}

var errNoSlots = errors.New("the file cannot have its storage slots")

// unanswered lets the file go without its storage slots for now: join asks about them again after a pause.
func (k *Keeper) unanswered(w *want, err error) {
	core := w.is.Evidence
	k.Log("the evidence of %s goes without the proof of its storage slots for now: %v", worker.Subject(w.leg.Key), err)
	delete(k.slots, core)
	k.file(overSlots(core)).pause(k.now(), audit)
}

// beside keeps the file with its storage slots (ZKEV1 9.8). errNoSlots: the separate verifier does not take it so, as one of before that addition does not, or it is too large.
// Then the file goes without them, as its finality must not wait for them, and this program does not try the same again. Any other error is no answer.
func (k *Keeper) beside(ctx context.Context, w *want, file, added []byte, level uint8) error {
	core := w.is.Evidence
	whole, err := evidence.WithSlots(file, added)
	if err == nil && len(whole) > most {
		err = errLarge
	} else if err == nil {
		if err = k.confirm(ctx, w, whole, level); err != nil && !errors.Is(err, worker.ErrOther) {
			return err
		}
	}
	k.slots[core] = evidence.Hash(added)
	*k.file(overSlots(core)) = progress{}
	if err != nil {
		k.bare[core] = evidence.Hash(added)
		k.Log("the evidence of %s goes without the proof of its storage slots: %v", worker.Subject(w.leg.Key), err)
		return errNoSlots
	}
	return nil
}

// join puts storage slots that were asked about later into a file that is there already. newest is the hash of their addition. A file that is not there yet gets them when it is made.
func (k *Keeper) join(ctx context.Context, w *want, newest string) error {
	core := w.is.Evidence
	p := k.file(overSlots(core))
	if newest == "" || k.slots[core] == newest || w.row.File == "" || w.row.By != k.Build || k.now().Before(p.next) || k.now().After(k.until) {
		return nil
	}
	err := k.safely(func() error {
		file, err := k.Store.File(ctx, w.row.File)
		if err != nil {
			return err
		}
		_, others, _, err := open(file, core)
		if err != nil {
			return err
		}
		for _, a := range others {
			if a.kind == "slots" && evidence.Hash(a.raw) == newest {
				k.slots[core] = newest
				return nil
			}
		}
		added, err := k.Store.SlotProof(ctx, core)
		if err != nil {
			return err
		}
		if err := k.beside(ctx, w, file, added, w.row.Level); err != nil {
			return err
		}
		return k.Store.SetFinality(ctx, w.row)
	})
	if errors.Is(err, errNoSlots) {
		return nil
	}
	if err != nil {
		p.pause(k.now(), audit)
	}
	return err
}

// Level3 says whether the newest evidence of a leg has level 3, for the worker's alarm.
func Level3(s store.Store) func(context.Context, store.Leg, store.State) (bool, error) {
	has := func(ctx context.Context, core string) (bool, error) {
		row, err := s.Finality(ctx, core)
		if errors.Is(err, store.ErrAbsent) {
			return false, nil
		}
		return row.Level >= 3 && row.File != "", err
	}
	return func(ctx context.Context, l store.Leg, is store.State) (bool, error) {
		list, err := s.Corrections(ctx)
		if err != nil {
			return false, err
		}
		return has(ctx, store.Stand(is, store.ByLeg(list)[l.Key]).Now.Evidence) // of a corrected leg it is that of the outcome that holds now
	}
}

func (k *Keeper) safely(do func() error) (err error) {
	defer func() {
		if x := recover(); x != nil {
			k.Log("%v\n%s", x, debug.Stack())
			err = fmt.Errorf("it panicked: %v", x)
		}
	}()
	return do()
}
