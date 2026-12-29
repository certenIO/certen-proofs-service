// Package reconcile holds finished evidence against the chains again (C07 DESIGN.md section 5 and WP9). Evidence is made from final blocks, and a chain may
// still replace one: the block "final" of an L2 is what its one sequencer says until its state has been settled. So until a leg has evidence of finality level 3
// the hashes of the blocks that it rests on are read again.
//
// When the chain has another block, a person is called at once, and the leg is judged from the beginning, without anything that was kept. What comes out, once
// the separate verifier has verified it, is added as a correction. Nothing is taken away or changed: not the leg, not its evidence, not its entry.
//
// A correction needs a replaced block. When the block that decided the outcome told before is still on the chain and a new judgement says something else, one of the
// two is wrong: nothing is corrected, the outcome told first stands, both files are kept, and a person is called (worker.Contradiction). He ends the alarm, and the
// first one stands; or he rules which one holds (Rule), and then the other one is corrected like any other. When the file of the one that holds rests on a later block
// that is gone, what stands beside its core is made again on the blocks of now (anew). The core stays, and everybody names the outcome by it, so that is no correction.
//
// What stands on the Accumulate account is held against the store by the writer (accwrite).
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	Every   = 10 * time.Minute // between two passes
	oldest  = 24 * time.Hour   // between two looks at a leg, however old it is
	budget  = 30 * time.Minute // for one leg to be judged again; the next one has its turn then
	settled = 3                // the finality level after which a block is not replaced any more
	pause   = time.Hour        // between two tries to make the file anew of an outcome that holds
)

// Reconciler does it. What it knows beside the store it can lose.
type Reconciler struct {
	Store  store.Store
	Serves map[uint64]bool // the chains that can be asked
	// Header gives the header that enough of the chain's operators agree on.
	Header func(ctx context.Context, chain, number uint64) (*types.Header, error)
	// Again judges a leg from the beginning, with a store that is empty, until its evidence is built or ctx ends, and gives the state and the file.
	// keep is a file whose core is to stay, so that only what stands beside it is new; nil: the chain gives the core. It fails when the chain gives another outcome.
	Again func(ctx context.Context, l store.Leg, keep []byte) (store.State, []byte, error)
	// Rests asks the separate verifier: see worker.Rests. nil: there is none, and then there are alarms, and no corrected outcomes.
	Rests func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error)
	// Replaced calls a person for a block, and Trouble for what else goes wrong: see worker.Worker.
	Replaced func(ctx context.Context, chain, number uint64, hash, found string) error
	Trouble  func(ctx context.Context, subject, kind, detail string) error
	// News makes what the gateway is to hear of a change: see worker.Correction. nil: nothing.
	News func(l store.Leg, was store.State, now store.Change, number int) ([][]byte, error)
	// Upheld makes what it is to hear when a person says that the first outcome holds, which it has refused: see worker.Upheld. nil: nothing.
	Upheld func(ctx context.Context, l store.Leg, is store.State, entryTx string) ([][]byte, error)
	Log    func(string, ...any)
	Now    func() time.Time
	Beat   func()

	next  map[store.Key]time.Time
	tried map[store.Key]time.Time
}

// Leg is one whose evidence rests on a block that the chain has not any more, and that has no other outcome yet.
type Leg struct {
	store.Leg
	Own store.State
}

// Run works until ctx ends. One leg at a time is judged again, beside the passes, so that it keeps no block from being looked at.
func (r *Reconciler) Run(ctx context.Context) {
	var judging chan struct{}
	for ctx.Err() == nil {
		due, err := r.Pass(ctx)
		if err != nil && ctx.Err() == nil {
			r.Log("reconcile: %v", ethrpc.RedactError(err))
		}
		select {
		case <-judging:
			judging = nil
		default:
		}
		if len(due) > 0 && judging == nil && r.Rests != nil {
			l := due[0]
			r.tried[l.Key] = r.now()
			done := make(chan struct{})
			judging = done
			go func() {
				defer close(done)
				if err := r.Judge(ctx, l); err != nil && ctx.Err() == nil {
					r.Log("%s: it is not judged again yet: %v", worker.Subject(l.Key), ethrpc.RedactError(err))
				}
			}()
		}
		for until := r.now().Add(Every); ctx.Err() == nil && r.now().Before(until); { // the report must not grow old meanwhile
			r.beat()
			select {
			case <-ctx.Done():
			case <-time.After(time.Minute):
			}
		}
	}
	if judging != nil {
		<-judging
	}
}

func (r *Reconciler) beat() {
	if r.Beat != nil {
		r.Beat()
	}
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// place is a block's place on a chain.
type place struct{ chain, number uint64 }

type answer struct {
	hash string
	err  error
}

// pass is what one look at all legs has read.
type pass struct {
	*Reconciler
	blocks   map[place]answer
	troubles map[string]bool   // the subjects that are in trouble
	called   []store.InTrouble // those for which somebody was called
	failed   map[uint64]error
	asked    map[uint64]bool
}

// Pass looks at the blocks of every finished leg that is due, and gives the legs that are to be judged again, first those that have waited the longest.
func (r *Reconciler) Pass(ctx context.Context) ([]Leg, error) {
	if r.next == nil {
		r.next, r.tried = map[store.Key]time.Time{}, map[store.Key]time.Time{}
	}
	legs, err := r.Store.All(ctx)
	if err != nil {
		return nil, err
	}
	list, err := r.Store.Corrections(ctx)
	if err != nil {
		return nil, err
	}
	troubles, err := r.Store.Troubles(ctx)
	if err != nil {
		return nil, err
	}
	lines := store.ByLeg(list)
	p := &pass{Reconciler: r, blocks: map[place]answer{}, troubles: map[string]bool{}, failed: map[uint64]error{}, asked: map[uint64]bool{}}
	for _, x := range troubles {
		p.troubles[x.Subject] = true
		if x.Raised {
			p.called = append(p.called, x)
		}
	}
	var due []Leg
	var errs []error
	for _, l := range legs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !r.Serves[l.ChainID] || r.now().Before(r.next[l.Key]) {
			continue
		}
		s, open, err := p.leg(ctx, l, lines[l.Key])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", worker.Subject(l.Key), err))
		} else if open {
			if !p.contradicted(l, store.Told(s, lines[l.Key])) {
				due = append(due, Leg{l, s})
			}
		}
		r.beat()
	}
	for chain := range p.asked {
		about := fmt.Sprintf("the blocks of finished legs on chain %d", chain)
		if err := p.failed[chain]; err != nil {
			errs = append(errs, r.Trouble(ctx, about, worker.Unanswered, ethrpc.RedactError(err).Error()))
		} else if p.troubles[about] {
			errs = append(errs, r.Store.TroubleOver(ctx, about))
		}
	}
	slices.SortStableFunc(due, func(a, b Leg) int { return r.tried[a.Key].Compare(r.tried[b.Key]) })
	return due, errors.Join(errs...)
}

// leg looks at one leg. open: its evidence rests on a block that the chain has not any more, and there is no other outcome that stands.
func (p *pass) leg(ctx context.Context, l store.Leg, lines []store.Correction) (s store.State, open bool, err error) {
	if s, err = p.Store.State(ctx, l.Key); err != nil {
		return s, false, err
	}
	if s.Evidence == "" { // nothing was told of it, and whoever works on it reads the chain. A leg that is held with its evidence is not read by anybody else
		return s, false, nil
	}
	row, err := p.Store.Finality(ctx, s.Evidence)
	if err != nil && !errors.Is(err, store.ErrAbsent) {
		return s, false, err
	}
	if len(lines) == 0 && row.Level >= settled {
		p.next[l.Key] = p.now().Add(oldest)
		return s, false, nil
	}
	if now := store.Stand(s, lines); len(lines) > 0 && now.Stands && now.Now.Evidence != s.Evidence { // of a corrected outcome of level 3 too no block is replaced any more
		if row, err := p.Store.Finality(ctx, now.Now.Evidence); err == nil && row.Level >= settled {
			p.next[l.Key] = p.now().Add(oldest)
			return s, false, nil
		} else if err != nil && !errors.Is(err, store.ErrAbsent) {
			return s, false, err
		}
	}
	// The deciding block alone would do: a chain does not replace a block and keep a later one. The others say which was the first.
	replaced, unknown, err := p.look(ctx, l, s, &lines, blocksOf(s, row.Blocks))
	if err != nil {
		return s, false, err
	}
	if now := store.Stand(s, lines); !replaced && len(now.Blocks) == 0 && !now.Old { // else a person has ruled, and an outcome holds that rests on blocks of its own
		if !unknown {
			// The older a block, the less often: after a day every quarter of an hour, after a month every seven hours.
			age := p.now().Sub(time.Unix(int64(s.Time), 0))
			p.next[l.Key] = p.now().Add(min(max(age/100-Every, 0), oldest))
		}
		return s, false, nil
	}
	for _, c := range slices.Backward(lines) {
		if c.About != store.Outcome {
			continue
		}
		there := slices.DeleteFunc(slices.Clone(c.Blocks), func(b store.Block) bool { return b.Gone })
		gone, unknown, err := p.look(ctx, l, s, &lines, blocksOf(*c.State, there))
		// When the leg's own outcome came back and has gone again, the blocks of the other one may all be there: it is judged anew all the same.
		now := store.Stand(s, lines)
		return s, (gone || !now.Stands || now.Old && p.now().Sub(p.tried[l.Key]) >= pause) && !unknown, err
	}
	return s, !unknown, nil
}

// contradicted says whether a leg is not to be judged again now: a judgement has contradicted an outcome whose block is still on the chain, a person was called,
// and has not decided yet.
func (p *pass) contradicted(l store.Leg, told []store.State) bool {
	return slices.ContainsFunc(p.called, func(x store.InTrouble) bool {
		return worker.Contradicts(x, l.Key) && slices.ContainsFunc(told, func(s store.State) bool {
			about, _ := worker.Contradiction(l.Key, s, worker.Rival(x.Subject))
			return about == x.Subject && p.blocks[place{l.ChainID, s.Block}].hash == s.BlockHash
		})
	})
}

func blocksOf(s store.State, more []store.Block) []store.Block {
	own := store.Block{Hash: s.BlockHash, Number: strconv.FormatUint(s.Block, 10), Role: "the deciding block"}
	if slices.ContainsFunc(more, func(b store.Block) bool { return b.Hash == own.Hash }) {
		return more
	}
	return append([]store.Block{own}, more...)
}

// look reads the hashes of blocks that evidence of the leg rests on, and writes down what has changed. unknown: a block could not be read.
func (p *pass) look(ctx context.Context, l store.Leg, own store.State, lines *[]store.Correction, blocks []store.Block) (replaced, unknown bool, err error) {
	for _, b := range blocks {
		number, err := strconv.ParseUint(b.Number, 10, 64)
		if err != nil {
			return false, false, fmt.Errorf("the store names a block %.40q", b.Number)
		}
		at := place{l.ChainID, number}
		is, ok := p.blocks[at]
		if !ok {
			p.asked[l.ChainID] = true
			h, err := p.Header(ctx, l.ChainID, number)
			if err != nil {
				is.err = err
				p.failed[l.ChainID] = fmt.Errorf("block %d: %w", number, err)
			} else {
				is.hash = h.Hash().Hex()
			}
			p.blocks[at] = is
		}
		if is.err != nil {
			unknown = true
			continue
		}
		var last store.Correction // of this block
		for _, c := range *lines {
			if c.Hash == b.Hash && c.About != store.Outcome {
				last = c
			}
		}
		if is.hash == b.Hash {
			if about := worker.Block(l.ChainID, number, b.Hash); p.troubles[about] {
				if err := p.Store.TroubleOver(ctx, about); err != nil {
					return false, false, err
				}
			}
			if last.About == store.Replaced {
				p.Log("%s: the chain has block %d (%s) again", worker.Subject(l.Key), number, b.Hash)
				if err := p.correct(ctx, l, own, lines, store.Correction{Key: l.Key, About: store.Restored, Number: number, Hash: b.Hash}); err != nil {
					return false, false, err
				}
			}
			continue
		}
		replaced = true
		if last.About == store.Replaced && last.Found == is.hash && settledAfter(*lines, last) {
			continue // a person was called, and what holds now is written down
		}
		if err := p.Replaced(ctx, l.ChainID, number, b.Hash, is.hash); err != nil {
			return false, false, err
		}
		if last.About != store.Replaced || last.Found != is.hash {
			p.Log("%s: it rests on block %d (%s), and the chain has %s there now", worker.Subject(l.Key), number, b.Hash, is.hash)
			if err := p.correct(ctx, l, own, lines, store.Correction{Key: l.Key, About: store.Replaced, Number: number, Hash: b.Hash, Found: is.hash}); err != nil {
				return false, false, err
			}
		}
	}
	return replaced, unknown, nil
}

// settledAfter says whether the leg has got another outcome since that line.
func settledAfter(lines []store.Correction, since store.Correction) bool {
	return slices.ContainsFunc(lines, func(c store.Correction) bool { return c.About == store.Outcome && c.ID > since.ID })
}

// correct adds a line under a leg. When another outcome holds by it, a person is called, and the gateway hears of it.
// news is for the gateway beside that.
func (r *Reconciler) correct(ctx context.Context, l store.Leg, own store.State, lines *[]store.Correction, c store.Correction, news ...[]byte) error {
	was := store.Stand(own, *lines)
	known := len(*lines)
	c.After, c.ID = &known, 1 // after all others; the store gives the true one
	if known > 0 {
		c.ID = (*lines)[known-1].ID + 1
	}
	now := store.Stand(own, append(slices.Clone(*lines), c))
	if n := len(now.Changes); n > len(was.Changes) {
		x := now.Changes[n-1]
		if r.News != nil {
			said, err := r.Store.Pushes(ctx, l.Key)
			if err != nil {
				return err
			}
			if news, err = r.News(l, was.Now, x, n+status.Shift(said)); err != nil {
				return err
			}
		}
		// First the call: a program that is stopped between the two calls twice, and never not at all.
		if err := r.Trouble(ctx, worker.Outcome(l.Key), worker.Corrected, fmt.Sprintf("it was %s %s by block %d (%s), and now it is %s %s by block %d (%s), with the evidence %s. What was written stays, and the correction stands beside it",
			was.Now.Status, was.Now.Reason, was.Now.Block, was.Now.BlockHash, x.State.Status, x.State.Reason, x.State.Block, x.State.BlockHash, x.State.Evidence)); err != nil {
			return err
		}
	}
	if err := r.Store.Correct(ctx, c, news...); err != nil {
		return err
	}
	*lines = append(*lines, c)
	return nil
}

// Judge judges one leg from the beginning, and adds the outcome that the chain gives now when the separate verifier has verified its evidence.
func (r *Reconciler) Judge(all context.Context, l Leg) (err error) {
	defer func() {
		if x := recover(); x != nil {
			r.Log("%v\n%s", x, debug.Stack())
			err = fmt.Errorf("a fault of this program: %v", x)
		}
	}()
	slow := chain.Each(budget, func(waited time.Duration) {
		r.Log("%s: requestsPerSecond of chain %d is low for the work: the new judgement of this leg has waited %s for its turn at the nodes", worker.Subject(l.Key), l.ChainID, waited.Round(time.Second))
	})
	ctx, stop := chain.Within(all, budget, func(waited time.Duration) { r.beat(); slow(waited) })
	defer stop()
	is, file, err := r.Again(ctx, l.Leg, nil)
	if err != nil {
		return err
	}
	if is.Phase != store.Built || evidence.Hash(file) != is.File {
		return errors.New("there is no evidence yet")
	}
	list, err := r.Store.Corrections(ctx)
	if err != nil {
		return err
	}
	lines := store.ByLeg(list)[l.Key]
	before := store.Stand(l.Own, lines)
	if before.Stands && !before.Old { // it was settled meanwhile
		return nil
	}
	if is.Evidence == before.Now.Evidence && !before.Old {
		// The same outcome. Either the chain has every block again, and the next pass says so, or a later block of the file is another one: then the new file counts.
		gone, err := r.gone(ctx, l.ChainID, lines)
		if err != nil || !gone {
			return err
		}
	}
	first, err := worker.Against(store.Told(l.Own, lines), before.Now, is, func(s store.State) (bool, error) { return r.has(ctx, l.ChainID, s.Block, s.BlockHash) })
	if err != nil {
		return err
	}
	if first != nil {
		if err := r.Store.PutFile(all, is.File, file); err != nil {
			return err
		}
		if goesOn, err := r.contradiction(all, l, lines, *first, is); err != nil || !goesOn {
			return err
		}
	}
	var c store.Correction
	if first == nil {
		c, file, err = r.outcome(ctx, l.Leg, is, file, false)
	} else if c, file, err = r.anew(ctx, l.Leg, *first); err != nil && c.State != nil && !before.Stands { // a person has decided for it, and it holds again
		r.Log("%s: its evidence rests on a block that is gone, and is not made again yet: %v", worker.Subject(l.Key), ethrpc.RedactError(err))
		err = nil
	}
	if err != nil {
		return err
	}
	is = *c.State
	if err := r.Store.PutFile(all, is.File, file); err != nil {
		return err
	}
	if err := r.correct(all, l.Leg, l.Own, &lines, c); err != nil {
		return err
	}
	r.Log("%s: the chain says now %s %s by block %d", worker.Subject(l.Key), is.Status, is.Reason, is.Block)
	return nil
}

// anew makes the line that an outcome holds for which a person has decided. When its file rests on a block that the chain does not have any more, what stands beside the
// core is made again on the blocks of now, and the separate verifier must confirm the new file for the same core. With an error c is the line with the file of before, if there can be one.
func (r *Reconciler) anew(ctx context.Context, l store.Leg, is store.State) (c store.Correction, file []byte, err error) {
	if file, err = r.Store.File(ctx, is.File); err != nil {
		return c, nil, err
	}
	if c, file, err = r.outcome(ctx, l, is, file, true); err != nil {
		return store.Correction{}, nil, err
	}
	if !slices.ContainsFunc(c.Blocks, func(b store.Block) bool { return b.Gone }) {
		return c, file, nil
	}
	now, raw, err := r.Again(ctx, l, file)
	if err != nil {
		return c, file, err
	}
	if now.Phase != store.Built || now.Evidence != is.Evidence || evidence.Hash(raw) != now.File {
		return c, file, errors.New("the file that was made again holds another core")
	}
	is.File = now.File
	x, raw, err := r.outcome(ctx, l, is, raw, false)
	if err != nil {
		return c, file, err
	}
	return x, raw, nil
}

// gone says whether the chain still lacks a block that the lines call replaced.
func (r *Reconciler) gone(ctx context.Context, chain uint64, lines []store.Correction) (bool, error) {
	open := map[string]store.Correction{}
	for _, c := range lines {
		if delete(open, c.Hash); c.About == store.Replaced {
			open[c.Hash] = c
		}
	}
	for hash, c := range open {
		h, err := r.Header(ctx, chain, c.Number)
		if err != nil {
			return false, err
		}
		if h.Hash().Hex() != hash {
			return true, nil
		}
	}
	return false, nil
}

func (r *Reconciler) has(ctx context.Context, chain, number uint64, hash string) (bool, error) {
	h, err := r.Header(ctx, chain, number)
	return err == nil && h.Hash().Hex() == hash, err
}

// outcome makes the line that this outcome holds, when the separate verifier confirms it and the chain has the blocks that it rests on. person: he has decided for this
// evidence. Then it holds also when the chain has replaced one of them that is not the deciding one, and the line says of that block that it is gone.
// The file of the line is the one that the verifier takes (worker.Taken), which is given too: it is to be kept with the line.
func (r *Reconciler) outcome(ctx context.Context, l store.Leg, is store.State, file []byte, person bool) (c store.Correction, taken []byte, err error) {
	taken, rests, against, err := worker.Taken(ctx, file, func(file []byte) ([]worker.Rests, error) { return r.Rests(ctx, file, l, is) })
	if err != nil {
		return c, nil, err
	}
	if against != nil {
		r.Log("%s: the verifier does not take who approved it (%v), so its file names no approver", worker.Subject(l.Key), against)
		is.File = evidence.Hash(taken)
	}
	c = store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash}
	if still, err := r.has(ctx, l.ChainID, is.Block, is.BlockHash); err != nil {
		return c, nil, err
	} else if !still {
		return c, nil, fmt.Errorf("the chain does not have block %d (%s), which decides this outcome", is.Block, is.BlockHash)
	}
	for _, b := range rests {
		number, err := strconv.ParseUint(b.Number, 10, 64)
		if err != nil || !strings.HasPrefix(b.Hash, "0x") {
			return c, nil, errors.New("the separate verifier names a block that is none")
		}
		if still, err := r.has(ctx, l.ChainID, number, b.Hash); err != nil {
			return c, nil, err
		} else if !still && !person {
			return c, nil, fmt.Errorf("the chain has another block %d again than the one on which the new evidence rests", number)
		} else {
			c.Blocks = append(c.Blocks, store.Block{Hash: b.Hash, Number: b.Number, Role: b.Role, Gone: !still})
		}
	}
	is.Phase, is.Hold, is.Detail, is.Refused, is.Retry, is.EntryHash, is.EntryTx, is.EntryPosition = store.Verified, "", "", "", 0, "", "", 0
	c.State = &is
	return c, taken, nil
}

// contradiction calls a person. Nothing is corrected. goesOn: he has ended this one before, or ruled against the new outcome, so the first one stands.
func (r *Reconciler) contradiction(ctx context.Context, l Leg, lines []store.Correction, first, is store.State) (goesOn bool, err error) {
	about, kind := worker.Contradiction(l.Key, first, is.Evidence)
	ended, err := r.Store.Ended(ctx, about)
	if err != nil {
		return false, err
	}
	if ended || store.Overruled(l.Own, lines, is.Evidence) {
		r.Log("%s: %s, and a person has decided that before: %s", worker.Subject(l.Key), kind, worker.Differ(first, is))
		return true, nil
	}
	return false, r.Trouble(ctx, about, kind, worker.Differ(first, is))
}
