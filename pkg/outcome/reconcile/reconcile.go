// Package reconcile holds finished evidence against the chains again (C07 DESIGN.md section 5 and WP9). Evidence is made from final blocks, and a chain may
// still replace one: the block "final" of an L2 is what its one sequencer says until its state has been settled. So until a leg has evidence of finality level 3
// the hashes of the blocks that it rests on are read again.
//
// When the chain has another block, a person is called at once, and the leg is judged from the beginning, without anything that was kept. What comes out, once
// the separate verifier has verified it, is added as a correction. Nothing is taken away or changed: not the leg, not its evidence, not its entry.
//
// A correction needs a replaced block. When the block that decided the outcome told before is still on the chain and a new judgement says something else, one of the
// two is wrong: nothing is corrected, the outcome told first stands, both files are kept, and a person is called (worker.Contradiction).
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
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	Every   = 10 * time.Minute // between two passes
	oldest  = 24 * time.Hour   // between two looks at a leg, however old it is
	budget  = 30 * time.Minute // for one leg to be judged again; the next one has its turn then
	settled = 3                // the finality level after which a block is not replaced any more
)

// Reconciler does it. What it knows beside the store it can lose.
type Reconciler struct {
	Store  store.Store
	Serves map[uint64]bool // the chains that can be asked
	// Header gives the header that enough of the chain's operators agree on.
	Header func(ctx context.Context, chain, number uint64) (*types.Header, error)
	// Again judges a leg from the beginning, with a store that is empty, until its evidence is built or ctx ends, and gives the state and the file.
	Again func(ctx context.Context, l store.Leg) (store.State, []byte, error)
	// Rests asks the separate verifier: see worker.Rests. nil: there is none, and then there are alarms, and no corrected outcomes.
	Rests func(ctx context.Context, file []byte, l store.Leg, s store.State) ([]worker.Rests, error)
	// Replaced calls a person for a block, and Trouble for what else goes wrong: see worker.Worker.
	Replaced func(ctx context.Context, chain, number uint64, hash, found string) error
	Trouble  func(ctx context.Context, subject, kind, detail string) error
	// News makes what the gateway is to hear of a change: see worker.Correction. nil: nothing.
	News func(l store.Leg, was store.State, now store.Change, number int) ([][]byte, error)
	Log  func(string, ...any)
	Now  func() time.Time
	Beat func()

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
	troubles map[string]bool // the subjects that are in trouble
	called   map[string]bool // those for which somebody was called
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
	p := &pass{Reconciler: r, blocks: map[place]answer{}, troubles: map[string]bool{}, called: map[string]bool{}, failed: map[uint64]error{}, asked: map[uint64]bool{}}
	for _, x := range troubles {
		p.troubles[x.Subject] = true
		if x.Raised {
			p.called[x.Subject] = true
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
			if waits, err := p.contradicted(ctx, l, told(s, lines[l.Key])); err != nil {
				errs = append(errs, err)
			} else if !waits {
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
	if !slices.Contains([]string{store.Built, store.Verified, store.Writing, store.Written}, s.Phase) {
		return s, false, nil // whoever works on it reads the chain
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
	if !replaced {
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
		gone, unknown, err := p.look(ctx, l, s, &lines, blocksOf(*c.State, c.Blocks))
		return s, gone && !unknown, err
	}
	return s, !unknown, nil
}

// told are the outcomes that were found for a leg, the first one first.
func told(own store.State, lines []store.Correction) []store.State {
	out := []store.State{own}
	for _, c := range lines {
		if c.State != nil {
			out = append(out, *c.State)
		}
	}
	return out
}

// contradicted says whether a leg is not to be judged again now: a judgement has contradicted an outcome whose block is still on the chain, and would again. After a
// person has ended that, it is judged once a day, for its evidence must come to rest on the blocks that the chain has.
func (p *pass) contradicted(ctx context.Context, l store.Leg, outcomes []store.State) (bool, error) {
	for _, s := range outcomes {
		if p.blocks[place{l.ChainID, s.Block}].hash != s.BlockHash {
			continue
		}
		about, _ := worker.Contradiction(l.Key, s.Block)
		if p.called[about] {
			return true, nil
		}
		if ended, err := p.Store.Ended(ctx, about); err != nil {
			return false, err
		} else if ended && p.now().Sub(p.tried[l.Key]) < oldest {
			return true, nil
		}
	}
	return false, nil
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
func (r *Reconciler) correct(ctx context.Context, l store.Leg, own store.State, lines *[]store.Correction, c store.Correction) error {
	was := store.Stand(own, *lines)
	c.ID = 1 // after all others; the store gives the true one
	if n := len(*lines); n > 0 {
		c.ID = (*lines)[n-1].ID + 1
	}
	now := store.Stand(own, append(slices.Clone(*lines), c))
	var news [][]byte
	if n := len(now.Changes); n > len(was.Changes) {
		x, err := now.Changes[n-1], error(nil)
		if r.News != nil {
			if news, err = r.News(l, was.Now, x, n); err != nil {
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
	ctx, stop := context.WithTimeout(all, budget)
	defer stop()
	is, file, err := r.Again(ctx, l.Leg)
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
	if before.Stands { // it was settled meanwhile
		return nil
	}
	if is.Evidence == before.Now.Evidence {
		// The same outcome. Either the chain has every block again, and the next pass says so, or a later block of the file is another one: then the new file counts.
		gone, err := r.gone(ctx, l.ChainID, lines)
		if err != nil || !gone {
			return err
		}
	}
	if first, err := r.contradicted(ctx, l.ChainID, told(l.Own, lines), before.Now, is); err != nil {
		return err
	} else if first != nil {
		return r.contradiction(all, l.Leg, *first, is, file)
	}
	rests, err := r.Rests(ctx, file, l.Leg, is)
	if err != nil {
		return err
	}
	c := store.Correction{Key: l.Key, About: store.Outcome, Number: is.Block, Hash: is.BlockHash}
	for _, b := range rests {
		if _, err := strconv.ParseUint(b.Number, 10, 64); err != nil || !strings.HasPrefix(b.Hash, "0x") {
			return errors.New("the separate verifier names a block that is none")
		}
		c.Blocks = append(c.Blocks, store.Block{Hash: b.Hash, Number: b.Number, Role: b.Role})
	}
	is.Phase, c.State = store.Verified, &is
	if err := r.Store.PutFile(all, is.File, file); err != nil {
		return err
	}
	if err := r.correct(all, l.Leg, l.Own, &lines, c); err != nil {
		return err
	}
	r.Log("%s: the chain says now %s %s by block %d", worker.Subject(l.Key), is.Status, is.Reason, is.Block)
	return nil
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

// contradicted gives the outcome told before that the new one contradicts: the chain still has the block that decided it. An error is no answer yet: a block could
// not be read, or the chain has moved on since the leg was judged.
func (r *Reconciler) contradicted(ctx context.Context, chain uint64, outcomes []store.State, now, is store.State) (*store.State, error) {
	for _, s := range outcomes { // the same block needs no look at the chain
		if s.Block == is.Block && s.BlockHash == is.BlockHash && s.Evidence != is.Evidence {
			return &s, nil
		}
	}
	if is.Evidence == now.Evidence {
		return nil, nil
	}
	has := func(s store.State) (bool, error) {
		h, err := r.Header(ctx, chain, s.Block)
		if err != nil {
			return false, fmt.Errorf("whether the chain still has block %d: %w", s.Block, err)
		}
		return h.Hash().Hex() == s.BlockHash, nil
	}
	if still, err := has(is); err != nil {
		return nil, err
	} else if !still {
		return nil, fmt.Errorf("the chain has another block %d again than the one by which the leg was judged", is.Block)
	}
	if still, err := has(now); err != nil || !still {
		return nil, err
	}
	return &now, nil
}

// contradiction calls a person and keeps the second file. Nothing is corrected. When a person has ended this one before, only the log says it.
func (r *Reconciler) contradiction(ctx context.Context, l store.Leg, first, is store.State, file []byte) error {
	about, kind := worker.Contradiction(l.Key, first.Block)
	detail := fmt.Sprintf("told first: %s %s by block %d in %q; and now: %s %s by block %d (%s) in %q. %s. Nothing is corrected; the files are %s and %s", first.Status, first.Reason, first.Block,
		first.Tx, is.Status, is.Reason, is.Block, is.BlockHash, is.Tx, worker.Differ(first.Evidence, is.Evidence), first.File, is.File)
	if ended, err := r.Store.Ended(ctx, about); err != nil {
		return err
	} else if ended {
		r.Log("%s: %s, and a person has ended that alarm: %s", worker.Subject(l.Key), kind, detail)
		return nil
	}
	if err := r.Store.PutFile(ctx, is.File, file); err != nil {
		return err
	}
	return r.Trouble(ctx, about, kind, detail)
}
