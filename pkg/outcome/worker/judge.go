// Package worker says of a kernel leg, with evidence, whether it ran or can never run (C07 DESIGN.md, phase 8 without the writing). It reads the
// chain, lets pkg/outcome/rules decide, builds the files of zkev/1, and judges them by the same rules before it calls a leg finished. What it
// cannot judge is held under a name of the design. Every pass starts from the chain again, so nothing it has written before can mislead it.
package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/authority"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/served"
	"github.com/certen/proofs-service/pkg/outcome/status"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Committee stands in for the second operator on Adiri (DESIGN 4.2).
type Committee interface {
	// Certified says whether the committee's certificate covers the block, checked from the pinned genesis on. false: there is none yet.
	Certified(ctx context.Context, h *types.Header) (bool, error)
	// Last is the last block that a certificate covers; ok is false when there is none yet.
	Last(ctx context.Context) (number uint64, hash common.Hash, ok bool, err error)
}

// Chain is a chain and where its contracts begin: no kernel, anchor or light client of the releases is in a block before From. One goroutine
// at a time looks at it. What it remembers is lost with the process, and that costs time only.
type Chain struct {
	*chain.Chain
	From      uint64
	Committee Committee                      // on Adiri only
	Salts     map[common.Address]common.Hash // of kernels whose salt nodes do not show; the kernel's address proves it

	step, good uint64                    // how many blocks one request for logs spans, and how many such requests went well
	taken      map[store.Key]taken       // state proofs for legs that are not finished
	asserters  map[release.Asserter]bool // whose code was proven
	begun      map[store.Key]begun       // what was agreed on for a leg when the time of a round was over
	births     map[common.Address]*birth // the search for the creation of kernels of which there is no log yet
	dropped    map[common.Address]doubts // whose logs were thrown away
	salts      map[string]string         // by the epoch or the kernel that they made
	own        map[string]error          // the searches for such a salt in a transaction itself that found none
	vain       map[string]vain           // and such searches with a trace
	said       map[string]said           // the troubles of the chain, its legs and light clients that are in the log
	last       store.Key                 // the leg that was looked at last
	fitting    map[string]bool           // the rows for version 5 whose contracts say the same, see stated
	final      uint64
	finalTime  uint64
	watched    time.Time            // when finality was looked at last
	explained  map[store.Key]string // by which transaction a finished leg has run, or "" when it has not: see strange
	odd        map[string]bool      // kernels with an execution that no leg explains
	lookedBack bool                 // since the start

	// FinalityWithin is how long after its block a leg may be without evidence of finality level 3. 0: nobody watches that.
	FinalityWithin time.Duration
}

// said is a line in the log about a trouble that lasts, and when it was written.
type said struct {
	gist string
	at   time.Time
}

type taken struct {
	chain.State
	at time.Time
}

// doubts are when the logs of an address were thrown away, and for which leg first; for none when they did not fit the chain itself.
type doubts struct {
	first, last time.Time
	by          store.Key
}

type begun struct {
	headers map[uint64]*types.Header
	blocks  map[uint64]*ethproof.Block
}

// Worker judges legs. One worker uses a store at a time.
type Worker struct {
	Chains   map[uint64]*Chain
	Releases release.List
	Store    store.Store
	Log      func(format string, args ...any)
	// DraftEffects lets the worker judge declared effects by certen-effects/1, which is a draft. Without it a leg whose batch calls an asserter of the
	// release is held.
	DraftEffects bool
	// Payload gives the bytes of a transaction on Accumulate, where the salt of a CONTROL stands.
	Payload func(ctx context.Context, txHash [32]byte) ([]byte, error)
	// Capture makes the addition that shows who approved a leg (authority.Capture over the Accumulate nodes). nil: files name no approver.
	Capture  func(ctx context.Context, want authority.Want, heads []authority.Head) ([]byte, error)
	taken    sync.Mutex
	taking   map[string]*taking // by transaction: who approved it is being read, see who.go
	captured sync.WaitGroup
	reading  int // how many are being read now
	// Operators is how many operators' Accumulate nodes must have given a leg. One with fewer is left alone, and an operator hears of it.
	Operators int
	// Build names the versions of this worker and of the verifier behind the gate. What the gate has refused waits for another one.
	Build string
	// Now is the clock; nil is the real one.
	Now func() time.Time
	// Ends is how far this worker brings the legs of a chain: store.Built, which is what it is without an entry here, Verified or Written.
	Ends map[uint64]string
	// Level3 is whether there is evidence of finality level 3 for a leg. nil: nobody here makes any, so no leg has it.
	Level3 func(ctx context.Context, l store.Leg, s store.State) (bool, error)
	// OneOperatorNetwork is the test network on which one operator's word is taken for two, for the report; "": none.
	OneOperatorNetwork string
	// Keep is a file with evidence whose core is to stay: what stands beside it is made anew, on the blocks that the chain has now. Such a worker judges the leg of that
	// file and no other, with a store of its own (ErrCore). nil: the chain gives the core.
	Keep []byte
	// Served is the list of who is served, as it is written on Accumulate; nil: whatever the releases have.
	Served *served.Reader
	// Others gives the legs that another writer serves, for the report; nil: nobody knows them.
	Others func() []store.Elsewhere

	beats  sync.Map // *Chain: when its last round ended
	gate   sync.Mutex
	waited int64 // how many had to wait for a connection until now
	// details are what the report adds to some troubles, by subject and kind. After a start they come with the next look.
	details sync.Map

	probes  sync.Map         // probeOf: Probe
	minute  time.Duration    // see probeMinute; 0: a minute
	losing  sync.Map         // block hash: when its state was first said to be gone, see confirmed
	proving sync.Mutex       // one proof of slots is kept at a time
	keeping sync.Mutex       // one answer about approvers is kept at a time
	owing   sync.Mutex       // of owes, and never held for long
	owes    map[string]*owed // by file: what is said of its approvers and is not in the store yet
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// hold is the named state of a leg that cannot be judged now.
type hold struct{ name, detail string }

func (h *hold) Error() string { return h.name + ": " + h.detail }

// held cuts and cleans the detail: it may quote a node or a kernel, and PostgreSQL takes no zero byte.
func held(name, format string, args ...any) *hold {
	detail := strings.ToValidUTF8(strings.ReplaceAll(fmt.Sprintf(format, args...), "\x00", ""), "")
	return &hold{name, strings.ToValidUTF8(detail[:min(len(detail), 1000)], "")}
}

// pass is one look at one leg.
type pass struct {
	w        *Worker
	chain    *Chain
	leg      store.Leg
	intent   accumulate.Intent
	kernel   common.Address
	account  [32]byte         // the id of the account whose kind of leg this is, as the leaf and an anchor's record hold it
	creation *evidence.Kernel // what its creation said, once the history is read
	rule     rules.Leg
	releases []rules.Release
	final    *types.Header
	headers  map[uint64]*types.Header
	blocks   map[uint64]*ethproof.Block

	kernelLog []logged
	events    []logged             // the kernel's and the proofs of this leg
	controls  map[string]rules.Log // what each CONTROL's own receipt says
	sections  []types.Log          // of batches, that the anchors took
	sources   []common.Address     // whose logs the answer is made of
	walked    uint64               // up to this block the header walk has read the logs of the anchors for version 5
	short     error                // an epoch of the chain that was too short
	judged    bool                 // the rules have taken the logs for a history
	doubted   bool                 // and still something did not fit them
	rests     []*types.Header      // the blocks that the answer rests on
	files     files                // what stands beside the core
	out       store.State
}

// Judge looks at a leg once and writes down what it found: files first, and only of blocks that are certain, the state last. The error is for what
// is not an answer, such as a node that is down; the leg then stays as it was.
func (w *Worker) Judge(ctx context.Context, leg store.Leg) (store.State, error) {
	p := &pass{w: w, leg: leg, headers: map[uint64]*types.Header{}, blocks: map[uint64]*ethproof.Block{}, controls: map[string]rules.Log{}}
	w.takeApprovers(ctx, leg)
	c := w.Chains[leg.ChainID]
	if c != nil {
		if b, ok := c.begun[leg.Key]; ok {
			p.headers, p.blocks = b.headers, b.blocks
			delete(c.begun, leg.Key) // whatever comes out now, the next look reads all of it again
		}
	}
	err := p.judge(ctx)
	var h *hold
	if (p.judged || errors.As(err, &h)) && !p.doubted && !errors.Is(err, lights.ErrGap) {
		// The logs have led to an answer, if only that the leg can still run, or is held for something else. So the next doubt is a new one. The doubts
		// of another leg stay: it may have them for good, and would else read the chain again in every pass.
		for _, a := range p.sources {
			if by := c.dropped[a].by; by == leg.Key || by == (store.Key{}) {
				delete(c.dropped, a)
			}
		}
	}
	switch {
	case err == nil:
	case errors.As(err, &h):
	case errors.Is(err, chain.ErrDisagree):
		h = held("providers_disagree", "%v", err)
	case errors.Is(err, chain.ErrReset):
		h = held(reset, "%v", err)
	case errors.Is(err, lights.ErrGap):
		h = held("log_gap", "%v", err)
	default:
		if c != nil && ctx.Err() != nil { // only its time was over, so the next round goes on from here
			if c.begun == nil {
				c.begun = map[store.Key]begun{}
			}
			c.begun[leg.Key] = begun{p.headers, p.blocks}
		}
		return store.State{}, err
	}
	switch {
	case h == nil:
	case h.name == "open":
		p.out = store.State{}
	default:
		p.out.Phase, p.out.Hold, p.out.Detail = store.Held, h.name, h.detail
	}
	was, err := w.Store.State(ctx, leg.Key)
	if err != nil {
		return store.State{}, err
	}
	if p.out, err = w.weigh(ctx, leg, was, p.out); err != nil {
		return store.State{}, err
	}
	return p.out, w.note(ctx, leg, p.out)
}

// doubt is for logs that cannot be all that the chain has. They are thrown away and read again in the next pass, from another provider where there
// is one. Where that does not help it is done less and less often, so that a leg which waits for good does not read the chain again in every pass.
func (w *Worker) doubt(ctx context.Context, c *Chain, by store.Key, addresses ...common.Address) error {
	c.Turn()
	if c.dropped == nil {
		c.dropped = map[common.Address]doubts{}
	}
	now := w.now()
	for _, a := range addresses {
		at, again := c.dropped[a]
		if again && tooSoon(at.first, at.last, now) {
			continue
		}
		if err := w.Store.DropLogs(ctx, c.ID, a); err != nil {
			return err
		}
		delete(c.births, a)
		if !again {
			at.first, at.by = now, by
		}
		at.last = now
		c.dropped[a] = at
	}
	return nil
}

// tooSoon is for work that was in vain since `first`, the last time at `last`: the older that is, the longer the next try waits.
func tooSoon(first, last, now time.Time) bool {
	return now.Sub(last) < min(max(now.Sub(first)/4, 10*time.Minute), 6*time.Hour)
}

func (p *pass) doubt(ctx context.Context, a common.Address, name, format string, args ...any) error {
	p.doubted = true
	if err := p.w.doubt(ctx, p.chain, p.leg.Key, a); err != nil {
		return err
	}
	return held(name, format, args...)
}

// Key is the name of a leg of a transaction.
func Key(g derivation.Leg, txHash [32]byte) store.Key {
	return store.Key{ChainID: g.ChainID.Uint64(), Kernel: hx(g.Kernel[:]), Kind: g.Kind, TxHash: hx(txHash[:])}
}

// open reads the leg from its transaction.
func (p *pass) open() error {
	var ok bool
	if p.chain, ok = p.w.Chains[p.leg.ChainID]; !ok {
		return held("chain_not_served", "chain %d is not in the config", p.leg.ChainID)
	}
	in, err := accumulate.Open(p.leg.Record.Transaction)
	if err != nil {
		return err
	}
	if p.leg.Index >= len(in.Legs) || !in.Legs[p.leg.Index].ChainID.IsUint64() || Key(in.Legs[p.leg.Index], in.TxHash) != p.leg.Key {
		return errors.New("the transaction has no such leg")
	}
	if in.Payloads != len(in.Legs) {
		return held("payloads_do_not_match", "%d legs and %d payloads: no evidence of this transaction can be verified", len(in.Legs), in.Payloads)
	}
	g := in.Legs[p.leg.Index]
	if g.NotAfter > status.MaxNumber {
		return held("window_too_far", "the window ends at %d, which no JSON number holds", g.NotAfter)
	}
	account, err := derivation.PrincipalAccountID(in.Principal)
	if err != nil {
		return err
	}
	leaf := derivation.Leaf(g, account, in.TxHash)
	p.intent, p.kernel, p.account, p.releases = in, g.Kernel, account, p.w.Releases.Rules(p.leg.ChainID)
	p.rule = rules.Leg{TxHash: p.leg.TxHash, Kind: g.Kind, Leaf: hx(leaf[:]), Epoch: hx(g.Epoch[:]), NotAfter: g.NotAfter, Time: p.leg.Record.Time, ByEpoch: p.byEpoch()}
	if g.Epoch == [32]byte{} {
		p.rule.Epoch = "0"
	}
	if g.AfterTx != [32]byte{} {
		p.rule.AfterTx = hx(g.AfterTx[:])
	}
	p.out.Leaf = p.rule.Leaf
	return nil
}

func (p *pass) judge(ctx context.Context) error {
	if err := p.open(); err != nil {
		return err
	}
	if err := p.chain.CheckPin(ctx); err != nil {
		return err
	}
	var err error
	if p.final, err = p.chain.Final(ctx); err != nil {
		return err
	}
	p.headers[p.final.Number.Uint64()] = p.final

	// The kernel's logs and the anchors' logs say what happened. What they leave out, the state shows later.
	p.sources = []common.Address{p.kernel}
	five := map[common.Address]bool{} // read apart, on a chain with one operator
	for _, r := range p.w.Releases {
		for _, x := range r.On(p.leg.ChainID) {
			five[common.HexToAddress(x.Anchor)] = x.V5()
		}
	}
	for _, r := range p.releases {
		for _, x := range r.Rows {
			if a := common.HexToAddress(x.Anchor); !slices.Contains(p.sources, a) && (p.chain.Agreed() || !five[a]) {
				p.sources = append(p.sources, a)
			}
		}
	}
	for _, r := range p.w.Releases {
		for _, x := range r.On(p.chain.ID) {
			// Anybody can write such a leg, and a doubt about it would throw away logs that all legs of the chain need.
			if p.kernel == common.HexToAddress(x.Anchor) || p.kernel == common.HexToAddress(x.LightClient) {
				return held("kernel_code_unknown", "the address is a contract of the release, and no kernel")
			}
		}
	}
	if err := p.made(ctx); err != nil {
		return err
	}
	logs, err := p.w.read(ctx, p.chain, p.final, false, p.sources...)
	if err != nil {
		return err
	}
	if p.kernelLog, err = kernelEvents(slices.DeleteFunc(slices.Clone(logs), func(l types.Log) bool { return l.Address != p.kernel })); err != nil {
		return p.doubt(ctx, p.kernel, "log_gap", "%v", err)
	}
	if len(p.kernelLog) == 0 {
		return p.noLog(ctx)
	}
	created := p.kernelLog[0]
	if created.event.Create == nil {
		return p.doubt(ctx, p.kernel, "log_gap", "the kernel's first log is not its creation")
	}
	if _, _, err := p.fromReceipt(ctx, created); err != nil {
		return err
	}
	kernel, args, err := p.born(created)
	if err != nil {
		return err
	}
	if source := []string{kernel.PrincipalURL, kernel.ControlURL}[p.rule.Kind-1]; source != p.intent.Principal {
		return held("not_the_kernels_account", "the intent is written to %s, and the kernel takes this kind from %s only", p.intent.Principal, source)
	}
	more, err := p.anchors(ctx)
	if err != nil {
		return err
	}
	logs = append(logs, more...)
	for _, l := range logs {
		if l.Address != p.kernel && len(l.Topics) == 2 && l.Topics[0] == sectionAccepted {
			p.sections = append(p.sections, l)
		}
	}
	p.events = append(slices.Clone(p.kernelLog), proofs(slices.DeleteFunc(logs, func(l types.Log) bool { return l.Address == p.kernel }), p.leg.TxHash)...)
	slices.SortStableFunc(p.events, func(a, b logged) int {
		if a.before(b.log) {
			return -1
		}
		return 1
	})
	marks, err := p.candidates(ctx, created.log.BlockNumber)
	if err != nil {
		return err
	}
	f, err := p.history(ctx, p.events, marks...)
	if err != nil {
		return err
	}
	d, err := rules.Decide(f.Facts)
	if err != nil {
		return p.doubt(ctx, p.kernel, "log_gap", "the events that the nodes gave are not the history of a kernel")
	}
	p.judged = true
	switch d.Hold {
	case "":
	case "foreign_leaf": // it lasts, so the receipt has to say it too
		l := p.kernelLog[p.ran()].log
		if _, _, err := p.included(ctx, l); err != nil {
			return err
		}
		return held(d.Hold, "transaction %s used the hash for another leaf", l.TxHash)
	case "open", "awaiting_next_epoch":
		p.early(ctx)
		return held(d.Hold, "the final blocks do not decide yet")
	default:
		return held(d.Hold, "the final blocks do not decide")
	}
	if d.Status == rules.NotExecuted && p.short != nil {
		return p.short
	}
	at := p.headers[f.number[d.Block]]
	if d.Status == rules.NotExecuted && f.number[d.Block-1] != at.Number.Uint64()-1 {
		return fmt.Errorf("block %d decides, and the one before it was not read", at.Number)
	}
	// Whatever is still missing, the answer of the chain is known now. That a leg ran is told at once; that one did not run is certain only with the
	// state that shows it.
	effect, _ := rules.EntryEffects(d.Status == rules.Executed, false)
	asserter, declares := p.w.Releases.InForce(p.leg.ChainID, at.Time).Asserter(p.leg.ChainID)
	if declares = declares && d.Status == rules.Executed && p.leg.Kind == 1; declares {
		effect.Verdict = "" // the receipt says it, below
	}
	p.out = store.State{Phase: store.Observed, Status: d.Status, Reason: d.Reason, Authorization: d.Authorization, Effect: effect.Verdict,
		Block: at.Number.Uint64(), BlockHash: at.Hash().Hex(), Time: at.Time, Leaf: p.rule.Leaf}
	if p.out.Final = p.chain.Committee == nil; !p.out.Final {
		// Where this fails, the same question is asked again below, before anything is kept.
		ok, err := p.chain.Committee.Certified(ctx, at)
		p.out.Final = ok && err == nil
	}
	var run *evidence.Inclusion
	if d.Status == rules.Executed {
		l := p.kernelLog[p.ran()].log
		var receipt evidence.Receipt
		if run, receipt, err = p.included(ctx, l); err != nil {
			return err
		}
		p.out.Tx = l.TxHash.Hex()
		if declares {
			if err := p.effects(ctx, asserter, receipt); err != nil {
				return err
			}
		}
	}
	was, err := p.w.Store.State(ctx, p.leg.Key)
	if err != nil {
		return err
	}
	// No node may show the salt. That keeps the file back, and not the news that the leg ran. But until the address is proved to be a kernel's, any
	// contract may have written these logs, so the state is not final.
	launched := p.launch(ctx, created, kernel, args)
	told, err := p.w.toldCore(ctx, p.leg.Key)
	if err != nil {
		return err
	}
	if p.out.Final = p.out.Final && launched == nil; told == "" && was.Evidence == "" && (was.Status == "" || p.out.Final && !was.Final) {
		if err := p.w.note(context.WithoutCancel(ctx), p.leg, p.out); err != nil {
			return err
		}
	}
	if launched != nil {
		return launched
	}
	return p.build(ctx, kernel, run, marks, d, at)
}

// ran is the place of the first log under the leg's kind and hash.
func (p *pass) ran() int {
	return slices.IndexFunc(p.kernelLog, func(e logged) bool {
		return p.rule.Kind == 1 && e.event.Run != nil && e.event.Run.TxHash == p.leg.TxHash ||
			p.rule.Kind == 2 && e.event.Control != nil && e.event.Control.TxHash == p.leg.TxHash
	})
}

// build makes the files of a leg that the chain has decided in block `at`, which is D.
func (p *pass) build(ctx context.Context, kernel *evidence.Kernel, run *evidence.Inclusion, marks []uint64, d rules.Decision, at *types.Header) error {
	rel := p.w.Releases.InForce(p.leg.ChainID, at.Time)
	p.creation = kernel
	block, err := evidence.Header(at)
	if err != nil {
		return err
	}
	var stays *stays
	if p.w.Keep != nil {
		if stays, err = keeps(p.w.Keep); err == nil {
			rel, err = stays.release(p.w.Releases)
		}
		if err != nil {
			return err
		}
	}
	if stays == nil && d.Authorization == rules.ProvenOnChain && p.rule.Kind == 1 { // a CONTROL that only removes may run through a verifier that is out
		if err := p.listed(rel, d.Adapter, at.Time); err != nil {
			return err
		}
	}
	for _, d := range rel.On(p.leg.ChainID) {
		if d.V5() && p.knows(d.Adapter) {
			if against, err := p.chain.stated(ctx, d); err != nil {
				return err
			} else if against != "" {
				return held(rowContradicted, "%s", against)
			}
		}
	}
	p.rests = append(p.rests, at)
	core := evidence.Core{
		Release: evidence.Release{ID: rel.ID, SHA256: rel.SHA256},
		Leg: evidence.Leg{ChainID: strconv.FormatUint(p.leg.ChainID, 10), Kernel: p.leg.Kernel, Kind: p.leg.Kind, LegIndex: p.leg.Index,
			Time: strconv.FormatUint(p.rule.Time, 10), TxHash: p.leg.TxHash},
		Intent: evidence.Intent{Transaction: hx(p.leg.Record.Transaction)},
		Kernel: *kernel, Authorization: evidence.Authorization{Status: d.Authorization},
		Outcome: evidence.Outcome{Status: d.Status, Event: run, Block: block, Epochs: []evidence.Epoch{}},
	}
	notRun := d.Status == rules.NotExecuted

	var c rules.Core
	if notRun {
		if c, err = p.notExecuted(ctx, &core, marks, at); err != nil {
			return err
		}
	}

	var row release.Row
	var way *path
	if d.Authorization == rules.ProvenOnChain {
		rows := rel.On(p.leg.ChainID)
		of := slices.IndexFunc(rows, func(r release.Row) bool { return r.Adapter == d.Adapter })
		if of < 0 { // of a core that stays: the release in force always has it
			return fmt.Errorf("%w: its release does not have the verifier %s", ErrCore, d.Adapter)
		}
		row = rows[of]
		i := p.proofOf(row, at.Number.Uint64(), notRun)
		if ran := p.ran(); row.V5() && !notRun && !p.chain.Agreed() && ran >= 0 {
			if !p.knows(row.Adapter) { // so its anchor was not walked: the node left out the log that added it
				return p.doubt(ctx, p.kernel, "log_gap", "the leg ran through %s, which no log of the kernel adds", row.Adapter)
			}
			if p.kernelLog[ran].log.BlockNumber > p.walked {
				return held("awaiting_committee", "the logs of the anchor are certain up to block %d, and the leg ran after it", p.walked)
			}
		}
		if i < 0 && row.V5() && !notRun && p.unlisted(row) {
			return held("evidence_refused:executor_version", "the adapter took a proof whose rules the release does not list")
		}
		if i < 0 {
			return p.doubt(ctx, common.HexToAddress(row.Anchor), "log_gap", "the adapter took a proof that no log of its anchor shows")
		}
		if way, err = p.proven(ctx, &core.Authorization, row, p.events[i].log, notRun); err != nil {
			return err
		}
	} else {
		core.Authorization.AccumulateReceipt = &p.leg.Record.Receipt
	}

	raw, err := evidence.Bytes(&core)
	if err == nil && stays != nil {
		raw, err = stays.instead(&core, way)
	}
	if err != nil {
		return err
	}
	name := evidence.Hash(raw)
	// What a later block W must show: the kernel and the anchors of a leg that did not run, and the headers of wrapped steps.
	want, records := map[common.Address][]common.Hash{}, map[common.Address][]common.Hash{}
	var rows []release.Row
	if notRun {
		want, rows = p.toShow(c, rel, d.Adapter)
		if way != nil {
			want[common.HexToAddress(row.LightClient)] = headerSlots(way.named)
		}
	}
	if way != nil && len(way.wrapped) > 0 {
		records[common.HexToAddress(row.LightClient)] = headerSlots(way.wrapped)
	}
	var shown map[common.Address]chain.Account
	if len(want)+len(records) > 0 {
		all := map[common.Address][]common.Hash{}
		for _, m := range []map[common.Address][]common.Hash{want, records} {
			for a, s := range m {
				all[a] = append(all[a], s...)
			}
		}
		st, err := p.stateAfter(ctx, at.Number.Uint64(), all)
		if err != nil {
			return err
		}
		p.rests = append(p.rests, st.Header)
		if shown, _, err = st.Read(all); err != nil {
			return err
		}
		if notRun {
			if err := p.showState(ctx, name, c, marks, st, want, shown[p.kernel], shown, rows, d.Adapter); err != nil {
				return err
			}
		}
		if len(records) > 0 {
			if p.files.records, err = beside(st, records, func(block string, nodes []string) any {
				return &evidence.Records{Block: block, Core: name, Nodes: nodes}
			}); err != nil {
				return err
			}
		}
	}
	if way != nil && notRun {
		if err := way.checkRecord(row, shown[common.HexToAddress(row.Anchor)], p.leg.TxHash, p.account); err != nil {
			return err
		}
	}
	if way != nil {
		if err := p.checkPath(ctx, row, way, shown[common.HexToAddress(row.LightClient)], notRun); err != nil {
			return err
		}
	}

	// On Adiri the committee must have signed for every block that the answer rests on.
	if p.chain.Committee != nil {
		for _, h := range p.rests {
			if ok, err := p.chain.Committee.Certified(ctx, h); err != nil {
				return err
			} else if !ok {
				return held("awaiting_committee", "no certificate covers block %d yet", h.Number)
			}
		}
	}
	if way != nil {
		p.files.authority = p.whoApproved(ctx, name)
	}
	file, err := p.bundle(raw, way)
	if p.files.authority != nil {
		// A kept row that makes no file, or that nobody could take out of it again, is damaged or of another build. It holds no payment.
		if _, ok := unapproved(file); err != nil || !ok {
			p.w.tell("%s: what is kept of who approved it is no addition, so its file names no approver: %v", subject(p.leg.Key), err)
			p.files.authority = nil
			file, err = p.bundle(raw, way)
		}
	}
	if err != nil {
		return err
	}
	// Nothing has been kept up to here, so a block that nobody signed for leaves no file behind.
	kept := map[string][]byte{name: raw, evidence.Hash(file): file}
	if way != nil {
		maps.Copy(kept, way.segments)
	}
	for hash, bytes := range kept {
		if err := p.w.Store.PutFile(ctx, hash, bytes); err != nil {
			return err
		}
	}
	delete(p.chain.taken, p.leg.Key)
	p.out.Phase, p.out.Final, p.out.Evidence, p.out.Size, p.out.File = store.Built, true, name, len(raw), evidence.Hash(file)
	return nil
}

// notExecuted fills in the outcome of a leg that can never run.
func (p *pass) notExecuted(ctx context.Context, core *evidence.Core, marks []uint64, at *types.Header) (rules.Core, error) {
	if err := p.openControls(ctx); err != nil {
		return rules.Core{}, err
	}
	f, err := p.history(ctx, p.events, marks...) // again, now with the salts
	if err != nil {
		return rules.Core{}, err
	}
	c, ok, err := p.core(f)
	if err != nil || !ok || c.Hash != at.Hash().Hex() {
		return c, errors.Join(errors.New("the rules gave two answers for one history"), err)
	}
	parent, err := evidence.Header(p.headers[c.Number-1])
	if err != nil {
		return c, err
	}
	core.Outcome.Reason, core.Outcome.Parent = &c.Reason, &parent
	core.Outcome.Epochs = p.epochs(c.Controls)
	if core.Outcome.Created, err = p.show(ctx, c.Created); err == nil && c.AfterRun != nil {
		core.Outcome.AfterRun, err = p.show(ctx, *c.AfterRun)
	}
	return c, err
}

// openControls finds the salt of every CONTROL, and makes the file of its receipt.
func (p *pass) openControls(ctx context.Context) error {
	epoch := "0"
	p.files.receipts = map[string]receipt{}
	for _, e := range p.kernelLog {
		c := e.event.Control
		if c == nil {
			continue
		}
		in, _, err := p.fromReceipt(ctx, e) // first, so that the search for the salt begins with what is on the chain
		if err != nil {
			return err
		}
		salt, err := p.salt(ctx, e.log, epoch, c)
		var h *hold
		if errors.As(err, &h) {
			return p.doubt(ctx, p.kernel, h.name, "%s", h.detail) // it may be that the nodes left out the CONTROL before it
		}
		if err != nil {
			return err
		}
		c.Salt, epoch = salt, c.NewEpoch
		raw, err := evidence.Bytes(&evidence.Control{Event: in})
		if err != nil {
			return err
		}
		p.controls[c.TxHash] = rules.Log{Number: e.log.BlockNumber, Hash: e.log.BlockHash.Hex(), Event: e.event}
		p.files.receipts[c.TxHash] = receipt{in, raw}
	}
	return nil
}

func (p *pass) epochs(steps []rules.ControlStep) []evidence.Epoch {
	out := []evidence.Epoch{}
	for _, x := range steps {
		p.files.epochs = append(p.files.epochs, x.TxHash)
		e := evidence.Epoch{BlockHash: x.Hash, BlockNumber: strconv.FormatUint(x.Number, 10), Changes: []evidence.Change{}, Salt: x.Salt, TxHash: x.TxHash}
		for _, c := range x.Changes {
			if c.Add != nil {
				e.Changes = append(e.Changes, evidence.Change{Add: c.Add.Address, CodeHash: c.Add.CodeHash})
			} else {
				e.Changes = append(e.Changes, evidence.Change{Remove: c.Remove})
			}
		}
		out = append(out, e)
		p.rests = append(p.rests, p.headers[x.Number])
	}
	return out
}

// find is the node's log of an event that the rules named.
func (p *pass) find(x rules.Log) types.Log {
	return p.events[slices.IndexFunc(p.events, func(e logged) bool {
		return e.log.BlockNumber == x.Number && e.event == x.Event // the members are pointers, so this is the same event
	})].log
}

func (p *pass) show(ctx context.Context, x rules.Log) (*evidence.Inclusion, error) {
	in, _, err := p.included(ctx, p.find(x))
	p.rests = append(p.rests, p.headers[x.Number])
	return in, err
}

// toShow is what the state addition has to show of a leg that did not run, and the rows of the release whose anchors are in it: those of the
// verifiers of the leg's epoch, up to the one that holds the proof.
func (p *pass) toShow(c rules.Core, rel release.Release, proven string) (map[common.Address][]common.Hash, []release.Row) {
	want, rows := map[common.Address][]common.Hash{p.kernel: p.kernelSlots(p.rule.AfterTx != "" && c.Reason != rules.EpochMoved)}, []release.Row{}
	set := rules.SetOf(p.rule, c)
	for _, r := range rel.On(p.leg.ChainID) {
		if !set.Has(rules.Row{Adapter: r.Adapter, CodeHash: r.AdapterCodeHash}) {
			continue
		}
		rows = append(rows, r)
		record, a := anchorRecord(r, p.leg.TxHash), common.HexToAddress(r.Anchor)
		if r.Adapter == proven {
			want[a] = append(want[a], record...)
			break
		}
		want[a] = append(want[a], record[3]) // the word that says whether there is a record
	}
	return want, rows
}

func (p *pass) kernelSlots(afterTx bool) []common.Hash {
	slots := []common.Hash{usedSlot(p.rule.Kind, p.leg.TxHash)}
	for i := uint64(1); i <= 9; i++ {
		slots = append(slots, slot(i))
	}
	if afterTx {
		slots = append(slots, usedSlot(1, p.rule.AfterTx))
	}
	return slots
}

// early takes the state while the block that decides is there and not final yet. Most nodes forget a state within minutes, so without this a leg
// that did not run would wait for two blocks to become final, one after the other. It takes all that may be asked for. Where it fails, stateAfter
// takes the state later, so a failure here says nothing.
func (p *pass) early(ctx context.Context) {
	if st, ok := p.waiting(ctx); ok && st.Header.Number.Uint64() > p.final.Number.Uint64() {
		return
	}
	newest, err := p.chain.Newest(ctx, p.final)
	if err != nil {
		return
	}
	first := map[common.Address][]common.Hash{p.kernel: {slot(1)}}
	head, err := p.chain.StateAt(ctx, newest, first)
	if err != nil {
		return
	}
	got, _, err := head.Read(first)
	if err != nil {
		return
	}
	epoch, now := got[p.kernel].Slots[slot(1)].Hex(), newest.Time
	if epoch == (common.Hash{}).Hex() {
		epoch = "0"
	}
	if now < p.rule.Time || now <= p.rule.NotAfter && epoch == p.rule.Epoch {
		return
	}
	want := map[common.Address][]common.Hash{p.kernel: p.kernelSlots(p.rule.AfterTx != "")}
	for _, r := range p.w.Releases {
		for _, row := range r.On(p.leg.ChainID) {
			a := common.HexToAddress(row.Anchor)
			if _, ok := want[a]; ok || !p.knows(row.Adapter) { // the anchor of another verifier may not exist yet
				continue
			}
			want[a] = anchorRecord(row, p.leg.TxHash)
			i := slices.IndexFunc(p.events, func(e logged) bool { return e.event.Proof != nil && e.event.Proof.Anchor == row.Anchor })
			if i < 0 {
				continue
			}
			way, err := p.proven(ctx, &evidence.Authorization{}, row, p.events[i].log, true)
			if err != nil {
				continue // a proof of no use, so its headers are not asked for
			}
			lc := common.HexToAddress(row.LightClient) // two anchors may have one
			want[lc] = append(want[lc], headerSlots(append(way.named, way.wrapped...))...)
		}
	}
	st, err := p.chain.StateAt(ctx, newest, want)
	if err == nil {
		p.keep(st)
	}
}

// knows says whether the kernel has ever had this verifier.
func (p *pass) knows(adapter string) bool {
	return slices.ContainsFunc(p.kernelLog, func(e logged) bool {
		if c := e.event.Create; c != nil {
			return slices.ContainsFunc(c.Set, func(v rules.Verifier) bool { return v.Address == adapter })
		}
		c := e.event.Control
		return c != nil && slices.ContainsFunc(c.Changes, func(x rules.Change) bool { return x.Add != nil && x.Add.Address == adapter })
	})
}

func (p *pass) keep(st chain.State) {
	if p.chain.taken == nil {
		p.chain.taken = map[store.Key]taken{}
	}
	p.chain.taken[p.leg.Key] = taken{st, p.w.now()}
}

// longest is how long a state waits for its block to become final.
const longest = 3 * time.Hour

// waiting is the state that was taken for the leg. While its block is not final it is thrown away when the chain has another block of that number, and
// when it has waited too long: on a chain with one operator the node may have made the block up.
func (p *pass) waiting(ctx context.Context) (chain.State, bool) {
	st, ok := p.chain.taken[p.leg.Key]
	if !ok || st.Header.Number.Uint64() <= p.final.Number.Uint64() {
		return st.State, ok
	}
	h, err := p.chain.Header(ctx, st.Header.Number.Uint64())
	if p.w.now().Sub(st.at) > longest || err == nil && h.Hash() != st.Header.Hash() {
		delete(p.chain.taken, p.leg.Key)
		return chain.State{}, false
	}
	return st.State, true
}

// stateAfter is the state at a final block W not before D: the one that was taken before, else one at the newest final block, else one at the
// newest block of all, which waits here until it is final. It stays the same one until the leg is finished, because Adiri's committee signs for a
// block hours later.
func (p *pass) stateAfter(ctx context.Context, D uint64, want map[common.Address][]common.Hash) (chain.State, error) {
	fits := func(st chain.State) (bool, error) {
		n := st.Header.Number.Uint64()
		if n < D {
			return false, nil
		}
		h, err := p.header(ctx, n)
		if err != nil {
			return false, err
		}
		_, _, bad := st.Read(want)
		return bad == nil && h.Hash() == st.Header.Hash(), nil
	}
	st, waiting := p.waiting(ctx)
	if waiting && st.Header.Number.Uint64() <= p.final.Number.Uint64() {
		if ok, err := fits(st); err != nil || ok {
			return st, err
		}
		delete(p.chain.taken, p.leg.Key) // the chain has replaced the block, or it shows too little
		waiting = false
	}
	if final, err := p.chain.StateAt(ctx, p.final, want); err == nil {
		if ok, err := fits(final); err != nil || ok {
			p.keep(final)
			return final, err
		}
	}
	if !waiting {
		newest, err := p.chain.Newest(ctx, p.final)
		if err == nil {
			st, err = p.chain.StateAt(ctx, newest, want)
		}
		if err != nil {
			if ctx.Err() != nil {
				return st, err
			}
			return st, held("state_pending", "no node proves the state of its newest block: %v", err)
		}
		p.keep(st)
	}
	return st, held("state_pending", "taken at block %d, which is not final yet", st.Header.Number)
}

// showState makes the state addition and judges the core with it. What the logs say of the state counts for nothing here: it is read from the
// proof, and where the two do not fit, a log is missing.
func (p *pass) showState(ctx context.Context, name string, c rules.Core, marks []uint64, st chain.State, want map[common.Address][]common.Hash,
	k chain.Account, shown map[common.Address]chain.Account, rows []release.Row, proven string) error {
	W := st.Header.Number.Uint64()
	f, err := p.history(ctx, p.events, append(slices.Clone(marks), W)...)
	if err != nil {
		return err
	}
	s, err := p.state(f, W)
	if err != nil {
		return err
	}
	if code, err := p.w.Releases.KernelCode(p.creation.CreationHash, p.creation.PrincipalURL, p.creation.ControlURL); err != nil {
		return err
	} else if k.CodeHash != code {
		return held("evidence_refused:kernel_code", "the kernel has other code at block %d than its build", W)
	}
	s.Used = k.Slots[usedSlot(p.rule.Kind, p.leg.TxHash)] != common.Hash{}
	s.AfterUsed = p.rule.AfterTx != "" && k.Slots[usedSlot(1, p.rule.AfterTx)] != common.Hash{} // not asked for when the epoch moved
	if s.Epoch = k.Slots[slot(1)].Hex(); s.Epoch == (common.Hash{}).Hex() {
		s.Epoch = "0"
	}
	for i := range s.Slots {
		s.Slots[i] = rules.Verifier{}
		if a := k.Slots[slot(uint64(2+i))]; a != (common.Hash{}) {
			s.Slots[i] = rules.Verifier{Address: hx(a[12:]), CodeHash: k.Slots[slot(uint64(6+i))].Hex()}
		}
	}
	s.Records = []string{}
	for _, r := range rows {
		a := shown[common.HexToAddress(r.Anchor)]
		if a.CodeHash.Hex() != r.AnchorCodeHash {
			return held("evidence_refused:anchor_code", "the code of %s is not the release's", r.Anchor)
		}
		if a.Slots[recordSlots(common.HexToHash(p.leg.TxHash), 0, 4)[3]][7] == 1 && !slices.Contains(s.Records, r.Anchor) { // two adapters may share an anchor
			s.Records = append(s.Records, r.Anchor)
		}
	}
	// The file holds only what decides: the run of this leg's hash, the run of afterTx when that counts, and the first proof on an anchor shown.
	s.Later = slices.DeleteFunc(s.Later, func(l rules.Log) bool {
		if l.Event.Run != nil {
			return !(p.rule.Kind == 1 && l.Event.Run.TxHash == p.leg.TxHash || l.Event.Run.TxHash == p.rule.AfterTx && c.Reason != rules.EpochMoved)
		}
		return !l.First || !slices.ContainsFunc(rows, func(r release.Row) bool { return r.Anchor == l.Event.Proof.Anchor && r.Adapter != proven })
	})
	// zkev/1 takes the later proofs in the order of the release's rows, not of the chain. rules.StateOf already gives them in that order
	// (state.go:192-200); this sort is a second copy of that order, kept so the file never depends on how the state was read.
	row := func(l rules.Log) int {
		if l.Event.Proof == nil {
			return -1
		}
		return slices.IndexFunc(rows, func(r release.Row) bool { return r.Anchor == l.Event.Proof.Anchor })
	}
	slices.SortStableFunc(s.Later, func(a, b rules.Log) int { return cmp.Compare(row(a), row(b)) })

	final := map[string]uint64{}
	for n, h := range p.headers {
		final[h.Hash().Hex()] = n
	}
	bad := rules.CheckState(p.rule, p.releases, c, s, rules.StateSources{Final: final, NextEpoch: rules.NextEpoch,
		Receipt: func(tx string) (rules.Log, bool) { l, ok := p.controls[tx]; return l, ok }})
	switch bad {
	case "":
	case "epoch_history", "replay_slot_set", "after_tx_unproven":
		return p.doubt(ctx, p.kernel, "log_gap", "the state of block %d does not fit the logs: %s", W, bad)
	case "proof_event_missing":
		p.doubted = true
		for _, r := range rows {
			if err := p.w.doubt(ctx, p.chain, p.leg.Key, common.HexToAddress(r.Anchor)); err != nil {
				return err
			}
		}
		return held("log_gap", "the state of block %d does not fit the logs: %s", W, bad)
	default:
		return held("evidence_refused:"+bad, "by our own rules, at block %d", c.Number)
	}

	x := evidence.State{Core: name, Later: evidence.Later{Epochs: p.epochs(s.Controls), Proofs: []evidence.LaterProof{}}}
	for _, l := range s.Later {
		switch r := l.Event.Run; {
		case r != nil && p.rule.Kind == 1 && r.TxHash == p.leg.TxHash:
			x.Later.LegRun, err = p.show(ctx, l)
		case r != nil:
			x.Later.AfterRun, err = p.show(ctx, l)
		default:
			a := rows[slices.IndexFunc(rows, func(r release.Row) bool { return r.Anchor == l.Event.Proof.Anchor })]
			var in *evidence.Inclusion
			in, _, err = p.firstProof(ctx, p.find(l), a)
			x.Later.Proofs = append(x.Later.Proofs, evidence.LaterProof{Adapter: a.Adapter, Event: in})
		}
		if err != nil {
			return err
		}
	}
	if s.Edges != nil {
		x.EpochEnds = &evidence.EpochEnds{}
		for _, side := range []struct {
			marks []rules.Mark
			to    *[]string
		}{{s.Edges.After, &x.EpochEnds.After}, {s.Edges.Before, &x.EpochEnds.Before}} {
			*side.to = []string{}
			for _, m := range side.marks {
				raw, err := evidence.Header(p.headers[m.Number])
				if err != nil {
					return err
				}
				*side.to = append(*side.to, raw)
				p.rests = append(p.rests, p.headers[m.Number])
			}
		}
	}
	p.files.state, err = beside(st, want, func(block string, nodes []string) any {
		x.Block, x.Nodes = block, nodes
		return &x
	})
	return err
}

// beside is an addition with the proof nodes that `want` needs, and no others.
func beside(st chain.State, want map[common.Address][]common.Hash, file func(block string, nodes []string) any) ([]byte, error) {
	block, err := evidence.Header(st.Header)
	if err != nil {
		return nil, err
	}
	_, nodes, err := st.Read(want)
	if err != nil {
		return nil, err
	}
	return evidence.Bytes(file(block, evidence.Hexes(nodes)))
}
