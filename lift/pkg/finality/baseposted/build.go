// Copyright 2026 Certen Protocol

package baseposted

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
	"github.com/certen/proofs-service/lift/pkg/finality/l1adapt"
	"github.com/certen/proofs-service/lift/pkg/finality/olderhead"
	"github.com/certen/proofs-service/lift/pkg/metrics"
)

// L2BlockData is a Base Sepolia block as the builder needs it: its transactions (EIP-2718 encodings, deposits first).
type L2BlockData struct {
	Number uint64
	Txs    [][]byte
}

// L2Source reads the L2: only the transactions are needed, the header is the leg's Settlement.Header.
type L2Source interface {
	Block(ctx context.Context, number uint64) (L2BlockData, error)
}

// LCSource supplies the L1-finality part of the evidence (a Sepolia light-client chain from a pinned anchor to a finality update).
type LCSource interface {
	Finalized(ctx context.Context) (ethl1.LC, error)
}

// HeaderSource reads one L1 header by hash: its raw RLP, parent hash and number.
type HeaderSource interface {
	HeaderByHash(ctx context.Context, hash [32]byte) (raw []byte, parent [32]byte, number uint64, err error)
}

// Builder is the finality.Prover of Base Sepolia level 2 (l1_posted). It builds from CAPTURED rows (leg-independent capture, spec
// 2.8), waits for the spine of the finalized head to cover the frame blocks, assembles the container, runs the verifier and
// returns the addendum, or a named pending/unavailability state. It never returns a weaker level.
type Builder struct {
	Pins    *finality.Pins
	Store   CaptureStore
	L1      L1Source
	Headers HeaderSource
	L2      L2Source
	LC      LCSource
	Now     func() time.Time
	// CursorSlack is how many blocks before its first cursor row the capture loop may have started scanning (the loop's first range:
	// its per-tick block bound or its start-back, whichever is larger; default 64). A leg whose frames all lie below the first cursor
	// row minus this slack was posted before the capture existed.
	CursorSlack uint64
	// HasArchive is whether an archive provider (OD4) is configured; it is carried by the capture-not-covering state so an operator can
	// see whether a deeper source exists.
	HasArchive bool
	// Index, when set, answers 'which channel carries this timestamp' from the capture index (index.go) instead of reading and
	// decompressing the leg's window; the evidence is still assembled from the captured rows and judged by Kind.Verify.
	Index *IndexReader
	// Prefix is the policy for extending the capture store BELOW the first block its loop scanned (RB12-ARCHIVE-BACKFILL): a leg whose
	// window lies there asks for its window to be captured (finality.RequestPrefix) and is judged l1_capture_gap until it is. The zero
	// value is off: such a leg is l1_capture_not_covering, as before.
	Prefix finality.PrefixPolicy

	// heldMu guards held: the last HELD answer (l1_capture_gap) of each window (RB12-GO-INT D4).
	heldMu sync.Mutex
	held   map[heldKey]heldMemo
}

// heldKey names the question a search answers: the window of the leg and the L2 time the channel is looked for at.
type heldKey struct{ origin, end, l2Time uint64 }

// heldMemo is a held answer and the state of the store it was given under: the recorded gaps of the window and how many captured blocks
// (inbox keys) the window holds. Rows are insert-only, so when neither has changed the captured rows of the window are the ones that
// were read, the search would find no channel again, and the answer is the same.
type heldMemo struct {
	fingerprint string
	state       *finality.StateError
}

const maxHeldMemos = 512

// Codes of this builder that are not verifier refusals (class U, go_operational scope of testdata/finality/states.json).
const (
	// CodeCaptureNotCovering: the L1 blocks that can hold the leg's batch were not scanned by this validator's capture loop.
	CodeCaptureNotCovering = "l1_capture_not_covering"
	// CodeL2BlockContentMismatch: the L2 provider's answer for the leg's block does not hash to the transactions root of the leg's own header, so
	// nothing in it (the L1 origin of its first deposit least of all) is used: a window is never derived from an unauthenticated word.
	CodeL2BlockContentMismatch = "l2_block_content_mismatch"
	// CodeWindowNoChannel: every L1 block of the leg's sequencer window was captured (or is a recorded, filled prefix) and the cursor is past it,
	// and no channel in it carries the leg's batch: the statement is determinate, not "not posted yet".
	CodeWindowNoChannel = "l1_posted_not_found"
	// windowCompleteMargin is how far behind the capture cursor the end of a window must lie before it is called complete: the capture loop
	// retries a failed block for its 96-block window, and a block that near the head can still be re-orged.
	windowCompleteMargin = 96
)

// The window of L1 blocks the builder must COVER for a leg's frames is [E, E+SeqWindowSize] with E the L1 origin of its L2 block; the rows it
// READS start streamLead blocks lower, because the verifier judges the sequencing window on the completing frame alone (R12-SPEC-Q1) and
// op-batcher streams the frames of an open channel, so early frames can lie below E (RB12-F14). A leg is searched in widening parts anchored
// at E (the first part reaches down to the start of the rows read).
var searchSteps = []uint64{96, 384, 1536}

// memoryPerStoredByte is the heap a loaded row costs per stored byte (measured 1.43 on blob rows: the row, the decoded frame data and
// the frames it carries), rounded to 3/2.
func rowCost(n int) int64 { return int64(n) * 3 / 2 }

func (b *Builder) Chain() uint64           { return uint64(Chain) }
func (b *Builder) Ceiling() finality.Level { return finality.LevelL1Posted }

// capturedTx is one batch-inbox transaction of a captured L1 block with the frames it carries.
type capturedTx struct {
	key    CaptureKey
	index  uint32
	raw    []byte
	blobs  []Blob
	frames []Frame
}

// withFrames returns txs with the frames each transaction carries decoded. loadRange decodes them as it reads the window; the index path
// assembles a channel's transactions from rows (Assemble) without decoding, and a judgement that needs the batches of the channel (a Denim
// second names five batches, the parent hash tells them apart) decodes them here, from the same bytes the verifier is given.
func withFrames(txs []capturedTx) ([]capturedTx, error) {
	out := make([]capturedTx, len(txs))
	for i, ct := range txs {
		var tx txView
		if err := tx.parse(ct.raw); err != nil {
			return nil, err
		}
		var datas [][]byte
		if tx.isBlob {
			for _, bl := range ct.blobs {
				d, err := blobToData(bl.Raw)
				if err != nil {
					continue // a blob that is not frame data belongs to no channel
				}
				datas = append(datas, d)
			}
		} else {
			datas = append(datas, tx.data)
		}
		ct.frames = nil
		for _, d := range datas {
			if fr, err := parseFrames(d); err == nil {
				ct.frames = append(ct.frames, fr...)
			}
		}
		out[i] = ct
	}
	return out, nil
}

// load reads every captured inbox block (the diagnostic listing of Channels). A build never calls it: it reads the window of its leg.
func (b *Builder) load(ctx context.Context, bp *Pins) ([]capturedTx, error) {
	return b.loadRange(ctx, bp, 0, finality.MaxCaptureBlock, nil)
}

// loadRange reads the captured inbox blocks in [from, to] with their transactions and blobs. Every row read is reserved against the
// memory budget through hold first (nil hold: unbounded, tests and the listing); a refusal is the named state
// finality_memory_budget_exceeded and nothing more is read.
func (b *Builder) loadRange(ctx context.Context, bp *Pins, from, to uint64, hold *finality.Hold) ([]capturedTx, error) {
	reserve := func(n int) error {
		if hold == nil {
			return nil
		}
		return hold.Add(rowCost(n))
	}
	blocks, err := finality.CaptureKeysOfItemIn(ctx, b.Store, uint64(Chain), from, to, ItemInbox)
	if err != nil {
		return nil, err
	}
	var out []capturedTx
	for _, k := range blocks {
		raw, ok, err := b.Store.Get(ctx, k)
		if err != nil || !ok {
			return nil, fmt.Errorf("baseposted: capture row %s vanished", k.Item)
		}
		if err := reserve(len(raw)); err != nil {
			return nil, err
		}
		flt, err := loadSenderFilter(ctx, b.Store, k, bp, hold, false) // F19: only the batcher's transactions carry channels
		if err != nil {
			return nil, err
		}
		r := finality.NewReader(raw, finality.DefaultLimits())
		n, err := r.Count("inbox", 4096, 4)
		if err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			idx, err := r.U32("inbox.index")
			if err != nil {
				return nil, err
			}
			tk := k
			tk.Item = ItemTx(idx)
			txb, ok, err := b.Store.Get(ctx, tk)
			if err != nil || !ok {
				return nil, fmt.Errorf("baseposted: capture row %s missing", tk.Item)
			}
			if err := reserve(len(txb)); err != nil {
				return nil, err
			}
			ct := capturedTx{key: k, index: idx, raw: txb}
			var datas [][]byte
			var tx txView
			if err := tx.parse(txb); err != nil {
				return nil, err
			}
			if flt.foreign(txb) {
				metrics.AddFinalityCaptureForeignTxs(uint64(Chain), 1)
				continue // not the batcher's: no blob row is read and no frame is taken
			}
			if tx.isBlob {
				for j := 0; ; j++ {
					bk := k
					bk.Item = ItemBlob(idx, j)
					bb, ok, err := b.Store.Get(ctx, bk)
					if err != nil {
						return nil, err
					}
					if !ok {
						break
					}
					if err := reserve(len(bb)); err != nil {
						return nil, err
					}
					br := finality.NewReader(bb, finality.DefaultLimits())
					var bl Blob
					if bl.Raw, err = br.LP("blob.raw", BlobSize); err != nil {
						return nil, err
					}
					c, _ := br.Fixed("blob.commitment", 48)
					p, _ := br.Fixed("blob.proof", 48)
					copy(bl.Commitment[:], c)
					copy(bl.Proof[:], p)
					ct.blobs = append(ct.blobs, bl)
					d, err := blobToData(bl.Raw)
					if err != nil {
						continue // a blob that is not frame data belongs to no channel; the verifier refuses it if it is cited
					}
					datas = append(datas, d)
				}
			} else {
				datas = append(datas, tx.data)
			}
			for _, d := range datas {
				if fr, err := parseFrames(d); err == nil {
					ct.frames = append(ct.frames, fr...)
				}
			}
			out = append(out, ct)
		}
	}
	return out, nil
}

// Build implements finality.Prover for level 2.
func (b *Builder) Build(ctx context.Context, s *ethproof.Settlement, have finality.LevelSet, target finality.Level) (*finality.Addendum, *finality.PendingState, error) {
	if target != finality.LevelL1Posted {
		return nil, nil, nil // finalized is the sibling prover's level (basefinal)
	}
	if have.Has(target) {
		return nil, nil, finality.NewState(finality.CodeLevelAlreadyPresent, "chain", uint64(Chain), "level", target)
	}
	bp, err := ParsePins(b.Pins)
	if err != nil {
		return nil, nil, err
	}
	eth, err := b.Pins.Sepolia()
	if err != nil {
		return nil, nil, err
	}
	ep := l1adapt.Pins(eth)
	l2, err := finality.ReadHeader(s.Header)
	if err != nil {
		return nil, nil, err
	}
	if err := bp.denimGate(l2.Timestamp); err != nil {
		return nil, nil, err
	}
	pend := func(reason string, kv map[string]any) (*finality.Addendum, *finality.PendingState, error) {
		return nil, &finality.PendingState{Chain: uint64(Chain), LevelReached: finality.LevelIncluded, NextLevel: finality.LevelL1Posted, Reason: reason, Judged: kv}, nil
	}
	hold := finality.NewHold(ctx, uint64(Chain), "base_posted_window")
	defer hold.Release()
	sr, err := b.search(ctx, bp, l2, hold)
	if err != nil {
		return nil, nil, err
	}
	ch, frameTxs, bt, l2blk := sr.ch, sr.frameTxs, sr.bt, sr.l2blk
	if ch == nil && sr.pending != "" {
		return pend(sr.pending, sr.judged)
	}
	if ch == nil {
		return pend("l1_posted_unproven", map[string]any{"l2_timestamp": l2.Timestamp, "last_scanned_l1": sr.lastScanned})
	}
	// L1 finality: the pending state when the spine of the finalized head does not yet reach the frame blocks.
	lc, err := b.LC.Finalized(ctx)
	if err != nil {
		return nil, nil, st("finality_source_unavailable", "reason", "lc", "endpoints", "lc")
	}
	head, err := ethl1.VerifyFinalizedHead(ep, lc)
	if err != nil {
		return nil, nil, st(CodeL1FinalityUnproven, "reason", LCRefused, "inner", faultCode(err))
	}
	minBlock, maxBlock := frameBlockRange(frameTxs, bt)
	raw0, _, top, err := b.Headers.HeaderByHash(ctx, head.ExecHash)
	if err != nil {
		return nil, nil, st("finality_source_unavailable", "reason", "l1_header", "endpoints", "headers")
	}
	_ = raw0
	if top < maxBlock {
		var observedSlot uint64
		if n, err := b.L1.Head(ctx); err == nil {
			if blk, err := b.L1.Block(ctx, n); err == nil && blk.Timestamp >= eth.GenesisTime {
				observedSlot = (blk.Timestamp - eth.GenesisTime) / 12
			}
		}
		return pend("block_not_yet_covered", map[string]any{"latest_finalized_exec_number": top, "latest_finalized_slot": head.Slot, "observed_head_slot": observedSlot})
	}
	// Frames too far below the newest head are proven under the oldest finalized head that still covers them.
	older, _, err := olderhead.For(ep, olderhead.Head{LC: lc, Fin: head, Number: top}, minBlock, maxBlock, func(hash [32]byte) (uint64, error) {
		_, _, n, err := b.Headers.HeaderByHash(ctx, hash)
		return n, err
	})
	if err != nil {
		return nil, nil, st("finality_source_unavailable", "reason", "l1_header", "endpoints", "headers")
	}
	lc, head, top = older.LC, older.Fin, older.Number
	// The spine: finalized head down to the lowest block the evidence cites.
	var spine [][]byte
	hash := head.ExecHash
	byNumber := map[uint64][32]byte{}
	for n := top; ; n-- {
		raw, parent, num, err := b.Headers.HeaderByHash(ctx, hash)
		if err != nil || num != n {
			return nil, nil, st("finality_source_unavailable", "reason", "l1_header", "endpoints", "headers")
		}
		spine = append(spine, raw)
		byNumber[n] = hash
		hash = parent
		if n == minBlock {
			break
		}
	}
	for _, f := range frameTxs {
		if byNumber[f.key.L1Block] != f.key.L1Hash {
			b.markOrphanFrames(ctx, frameTxs, byNumber)
			return nil, nil, st("l1_proof_window_unavailable", "l1_block", f.key.L1Block, "providers", "captured block is not on the finalized chain (reorg)")
		}
	}
	// Body.
	if l2blk == nil { // a builder without the window's L2 read (the whole-store search) reads the block now
		blk, err := b.L2.Block(ctx, l2.Number)
		if err != nil {
			return nil, nil, st("l2_header_unavailable", "block", l2.Number)
		}
		l2blk = &blk
	}
	body := Body{LC: lc, L1Spine: spine, ChannelID: ch.ID, Deposits: leadingDeposits(l2blk.Txs)}
	seenSys := map[CaptureKey]bool{}
	for _, f := range frameTxs {
		body.Frames = append(body.Frames, FrameTx{L1Block: f.key.L1Block, TxIndex: f.index, TxRaw: f.raw, Blobs: f.blobs})
		nk := f.key
		nk.Item = ItemTxNodes(f.index)
		nb, ok, err := b.Store.Get(ctx, nk)
		if err != nil || !ok {
			return nil, nil, fmt.Errorf("baseposted: capture row %s missing", nk.Item)
		}
		nodes, err := finality.NewReader(nb, finality.DefaultLimits()).LPList("txnodes", 64, finality.DefaultLimits().MaxTxLeafBytes)
		if err != nil {
			return nil, nil, err
		}
		body.Nodes = append(body.Nodes, nodes...)
		if !seenSys[f.key] {
			seenSys[f.key] = true
			sk := f.key
			sk.Item = ItemSysCfg
			sb, ok, err := b.Store.Get(ctx, sk)
			if err != nil || !ok {
				return nil, nil, st("batcher_state_unavailable", "l1_block", f.key.L1Block)
			}
			sn, err := finality.NewReader(sb, finality.DefaultLimits()).LPList("syscfg", 256, finality.DefaultLimits().MaxTxLeafBytes)
			if err != nil {
				return nil, nil, err
			}
			body.Nodes = append(body.Nodes, sn...)
		}
	}
	sortFrames(body.Frames)
	c := finality.Container{Header: finality.ContainerHeader{Kind: KindName, Chain: uint64(Chain), Level: finality.LevelL1Posted,
		BlockNumber: l2.Number, BlockHash: l2.Hash}, Body: EncodeBody(body)}
	evidence, err := c.Encode()
	if err != nil {
		return nil, nil, err
	}
	if _, err := (Kind{}).Verify(b.Pins, finality.BlockRef{Chain: uint64(Chain), Number: l2.Number, Hash: l2.Hash, HeaderRLP: s.Header}, evidence); err != nil {
		return nil, nil, err
	}
	return &finality.Addendum{Level: finality.LevelL1Posted, Chain: uint64(Chain), Kind: KindName, Evidence: evidence}, nil, nil
}

// searched is what search found: the channel (nil when none), the transactions that carry it, its batch, the highest L1 block the
// capture is known to have scanned, and the L2 block when the search read it.
type searched struct {
	ch          *channelRef
	frameTxs    []capturedTx
	bt          *Batch
	lastScanned uint64
	l2blk       *L2BlockData
	// pending, when set with no channel, is the named pending reason of the index path (with the position it was judged at);
	// without it a missing channel is l1_posted_unproven.
	pending string
	judged  map[string]any
}

// search finds the channel that carries the batch of the leg's L2 block in the captured rows, reading the window of the store the leg
// can need and no more (RB12-F1/F3). The completing frame of a batch lies in [E, E+SeqWindowSize], E being the L1 origin that the L2 block's first
// deposit names (the verifier refuses a later one), earlier frames of a streamed channel can lie up to streamLead blocks below E (RB12-F14:
// the rows from lo = E-streamLead are read, the coverage obligations stay on [E, E+SeqWindowSize]), and the rows are read in widening parts of that window, so the cost of a
// leg is the rows after its origin and not the whole table. When the capture cursor shows that the window lies wholly below the first
// block this validator's capture scanned, nothing is read at all: the evidence cannot be built from this store and the state says so
// (l1_capture_not_covering), instead of a 300 s build that ends in a timeout. A builder without an L2 source has no origin to
// start from and reads the whole range, still under the memory budget.
func (b *Builder) search(ctx context.Context, bp *Pins, l2 finality.HeaderFields, hold *finality.Hold) (searched, error) {
	var sr searched
	if b.L2 == nil {
		txs, err := b.loadRange(ctx, bp, 0, finality.MaxCaptureBlock, hold)
		if err != nil {
			return sr, err
		}
		twins, err := b.twinHeights(ctx, 0, finality.MaxCaptureBlock)
		if err != nil {
			return sr, err
		}
		if txs, err = b.dropOrphans(ctx, txs, twins); err != nil {
			return sr, err
		}
		sr.ch, sr.frameTxs, sr.bt, sr.lastScanned = findChannel(txs, bp, l2)
		return sr, nil
	}
	blk, err := b.L2.Block(ctx, l2.Number)
	if err != nil {
		return sr, st("l2_header_unavailable", "block", l2.Number)
	}
	sr.l2blk = &blk
	deps := leadingDeposits(blk.Txs)
	if len(deps) == 0 {
		return sr, st(CodeBatchBindingMismatch, "field", "l1_info_deposit")
	}
	origin, _, ok := l1Info(deps[0])
	if !ok {
		return sr, st(CodeBatchBindingMismatch, "field", "l1_info_deposit")
	}
	end := origin + bp.SeqWindowSize
	if end < origin {
		end = finality.MaxCaptureBlock
	}
	// lo is where the rows are READ from. op-batcher streams the ready frames of an open channel (R12-SPEC-Q1), so the first frame of a channel
	// can lie up to a channel timeout BELOW the epoch of a later block it carries, and the verifier accepts that shape (RB12-F14). The window the
	// capture must COVER (gaps, prefix, not-covering, the determinate not-found) stays [origin, end]: a leg's coverage is not widened, only the
	// rows already captured below the epoch are read. A streamed channel whose early frames were never captured stays an incomplete channel.
	lo := origin - minU64(origin, streamLead(bp, l2.Timestamp))
	cov, known, err := finality.CaptureCoverageOf(ctx, b.Store, uint64(Chain))
	if err != nil {
		return sr, err
	}
	var lower uint64 // the first block the capture loop may have scanned
	if known {
		slack := b.CursorSlack
		if slack == 0 {
			slack = 64
		}
		if cov.First > slack {
			lower = cov.First - slack
		}
		sr.lastScanned = cov.Last
	}
	notCovering := func(extra ...any) error {
		archive := "unset"
		if b.HasArchive {
			archive = "set"
		}
		return st(CodeCaptureNotCovering, append([]any{"chain", uint64(Chain), "kind", KindName, "epoch_l1_block", origin, "window_end_l1_block", end,
			"capture_first_l1_block", cov.First, "capture_slack", slackOf(b.CursorSlack), "archive_provider", archive}, extra...)...)
	}
	// The L2 provider is untrusted: where its answer decides coverage BELOW the scanned region (a durable request, or the verdict that the
	// leg predates the capture) it is the leg's block only if its transactions hash to the transactions root of the leg's own header. Elsewhere
	// the origin only selects rows and the verifier re-proves the batch against the header.
	authentic := func() error {
		if [32]byte(ethproof.TrieRoot(blk.Txs)) != l2.TransactionRoot {
			return st(CodeL2BlockContentMismatch, "block", l2.Number)
		}
		return nil
	}
	// belowScanned judges the part of the window that lies below the region the loop scanned: nil when it is a requested prefix (its blocks are
	// captured, and the index digests them as late blocks), l1_capture_not_covering (with the prefix state) when it is not. The window reader
	// and the index path ask the same question here.
	belowScanned := func() error {
		if err := authentic(); err != nil {
			return err
		}
		if ok, extra, err := b.prefixCovers(ctx, origin, end, lower); err != nil {
			return err
		} else if !ok {
			return notCovering(extra...)
		}
		return nil
	}
	if known && end < lower {
		if err := belowScanned(); err != nil {
			return sr, err
		}
	}
	// F18: a window that holds a reorged height is read by the window reader, which keeps the canonical twin's rows (the index digests are per
	// hash); both readers then give one answer by construction. Without an L1 provider the twins cannot be told apart and nothing changes.
	twins, err := b.twinHeights(ctx, lo, end)
	if err != nil {
		return sr, err
	}
	if b.Index != nil && !(len(twins) > 0 && b.L1 != nil) {
		err := b.searchIndexed(ctx, bp, l2, hold, &sr, origin, lo, end, cov, known, lower, belowScanned, authentic)
		return sr, err
	}
	// A held ask rebuilds no evidence and used to read the whole window (up to ~300 MB of rows) before the gap lookup. The lookups that decide
	// whether the answer could have changed are key-only (the gap pieces of the window and the number of captured blocks in it); when
	// they match the last held answer of this window, that answer is returned without reading a row (RB12-GO-INT D4). The fingerprint is
	// taken BEFORE the read, so a row that arrives during it is seen by the next ask.
	hk := heldKey{origin: lo, end: end, l2Time: l2.Timestamp}
	fp, err := b.windowFingerprint(ctx, lo, end)
	if err != nil {
		return sr, err
	}
	b.heldMu.Lock()
	memo, memoOK := b.held[hk]
	b.heldMu.Unlock()
	if memoOK && memo.fingerprint == fp {
		return sr, finality.NewState(memo.state.Code, stateKV(memo.state)...)
	}
	var all []capturedTx
	next := lo
	for i := 0; ; i++ {
		hi := end
		if i < len(searchSteps) && origin+searchSteps[i] < end {
			hi = origin + searchSteps[i]
		}
		part, err := b.loadRange(ctx, bp, next, hi, hold)
		if err != nil {
			return sr, err
		}
		all = append(all, part...)
		var last uint64
		cands, derr := b.dropOrphans(ctx, all, twins)
		if derr != nil {
			return sr, derr
		}
		sr.ch, sr.frameTxs, sr.bt, last = findChannel(cands, bp, l2)
		if !known && last > sr.lastScanned {
			sr.lastScanned = last
		}
		if sr.ch != nil || hi >= end {
			break
		}
		next = hi + 1
	}
	if sr.ch == nil && known && origin < lower {
		// part of the window was never scanned by the loop: the channel may have been posted there, unless that part is a requested prefix
		if err := belowScanned(); err != nil {
			return sr, err
		}
	}
	if sr.ch == nil {
		aerr := b.absentChannel(ctx, origin, end, cov, known, authentic, nil)
		if gs, ok := finality.AsNamed(aerr); ok && gs.Code == CodeCaptureGap { // the held answer of this window (RB12-GO-INT D4)
			b.heldMu.Lock()
			if b.held == nil || len(b.held) >= maxHeldMemos {
				b.held = map[heldKey]heldMemo{}
			}
			b.held[hk] = heldMemo{fingerprint: fp, state: gs}
			b.heldMu.Unlock()
		}
		return sr, aerr
	}
	return sr, nil
}

// absentChannel is what a search that found NO channel answers, for the window reader and the index path alike (one function, so the two
// cannot diverge again: RB12-TRAIN3-INT N-I1). In order: a recorded gap inside the window may hold the channel, so "not posted yet" cannot be
// said while it is open (RB12-CAPTURE-GAP), and a terminal one carries the evidence of what closes it (the archive backfill's goneEvidence);
// then infer, when given (the index path's inference of a hole no record names, which the window reader has no way to make); then, when the
// capture is known to have covered the window, the determinate verdict that no channel was posted in it (l1_posted_not_found), which is as
// determinate as the origin it was derived from, so authentic() comes first. nil means "not posted yet": the caller's pending.
func (b *Builder) absentChannel(ctx context.Context, origin, end uint64, cov finality.CaptureCoverage, known bool, authentic func() error,
	infer func() (*finality.StateError, error)) error {
	pieces, err := finality.GapsIn(ctx, b.Store, uint64(Chain), origin, end)
	if err != nil {
		return err
	}
	if gs := gapState(pieces, origin, end, b.HasArchive); gs != nil {
		extra, err := b.goneEvidence(ctx, gs, pieces, end)
		if err != nil {
			return err
		}
		if len(extra) > 0 {
			gs = finality.NewState(gs.Code, append(stateKV(gs), extra...)...)
		}
		return gs
	}
	if infer != nil {
		gs, err := infer()
		if err != nil {
			return err
		}
		if gs != nil {
			return gs
		}
	}
	if known && cov.Last >= windowCompleteMargin && end <= cov.Last-windowCompleteMargin {
		if err := authentic(); err != nil {
			return err
		}
		return st(CodeWindowNoChannel, "chain", uint64(Chain), "kind", KindName, "from", origin, "to", end, "covered_to", cov.Last)
	}
	return nil
}

// windowFingerprint is the key-only description of the store as a search of [origin, end] sees it: the recorded gap pieces and the number
// of captured blocks (keys of the inbox item).
func (b *Builder) windowFingerprint(ctx context.Context, origin, end uint64) (string, error) {
	pieces, err := finality.GapsIn(ctx, b.Store, uint64(Chain), origin, end)
	if err != nil {
		return "", err
	}
	inbox, err := b.Store.ListByRange(ctx, uint64(Chain), origin, end, ItemInbox)
	if err != nil {
		return "", err
	}
	// the held answer also depends on WHICH inbox transactions are the batcher's, and that is decided by the header row and the syscfg row of
	// each block (authorize.go): a block whose rows complete after the answer was held can change who is authorized, so their counts are part
	// of the question (RB12-INDEX-FIX; key listings only)
	sys, err := b.Store.ListByRange(ctx, uint64(Chain), origin, end, ItemSysCfg)
	if err != nil {
		return "", err
	}
	hdr, err := b.Store.ListByRange(ctx, uint64(Chain), origin, end, ItemHeader)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%v|%d|%d|%d", pieces, len(inbox), len(sys), len(hdr)), nil
}

// stateKV is the key/value list of a state's fields, in key order, for NewState.
func stateKV(s *finality.StateError) []any {
	keys := make([]string, 0, len(s.Fields))
	for k := range s.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	kv := make([]any, 0, 2*len(keys))
	for _, k := range keys {
		kv = append(kv, k, s.Fields[k])
	}
	return kv
}

func slackOf(v uint64) uint64 {
	if v == 0 {
		return 64
	}
	return v
}

// frameBlockRange is the lowest and the highest L1 block the evidence cites: the blocks of the frame transactions and, for a span batch,
// its L1 origin when that is lower (the origin's deposit is part of what the verifier binds). frameTxs is not empty.
func frameBlockRange(frameTxs []capturedTx, bt *Batch) (minBlock, maxBlock uint64) {
	maxBlock, minBlock = frameTxs[0].key.L1Block, frameTxs[0].key.L1Block
	for _, f := range frameTxs {
		if f.key.L1Block > maxBlock {
			maxBlock = f.key.L1Block
		}
		if f.key.L1Block < minBlock {
			minBlock = f.key.L1Block
		}
	}
	if bt.Type == 1 && bt.EpochNum < minBlock {
		minBlock = bt.EpochNum
	}
	return minBlock, maxBlock
}

// leadingDeposits is the deposit transactions (type 0x7e) that open an L2 block; the first other transaction ends them.
func leadingDeposits(txs [][]byte) [][]byte {
	var deposits [][]byte
	for _, t := range txs {
		if len(t) > 0 && t[0] == 0x7e {
			deposits = append(deposits, t)
		} else {
			break
		}
	}
	return deposits
}

// sortFrames orders the frame transactions as the verifier requires them: by L1 block, then by index inside the block.
func sortFrames(frames []FrameTx) {
	sort.SliceStable(frames, func(i, j int) bool {
		if frames[i].L1Block != frames[j].L1Block {
			return frames[i].L1Block < frames[j].L1Block
		}
		return frames[i].TxIndex < frames[j].TxIndex
	})
}

// channelRef identifies a channel found in the captured frames.
type channelRef struct{ ID [16]byte }

// findChannel groups the captured frames by channel id, assembles every complete channel, decodes it and returns the first
// whose batch for the block l2 exists (selectBatch), with the inbox transactions that carry its frames and the batch. lastScanned is the highest
// captured L1 block (for the pending state).
func findChannel(txs []capturedTx, bp *Pins, l2 finality.HeaderFields) (*channelRef, []capturedTx, *Batch, uint64) {
	var last uint64
	byCh := map[[16]byte][]capturedTx{}
	var order [][16]byte
	for _, t := range txs {
		if t.key.L1Block > last {
			last = t.key.L1Block
		}
		seen := map[[16]byte]bool{}
		for _, f := range t.frames {
			if !seen[f.ID] {
				seen[f.ID] = true
				if _, ok := byCh[f.ID]; !ok {
					order = append(order, f.ID)
				}
				byCh[f.ID] = append(byCh[f.ID], t)
			}
		}
	}
	for _, id := range order {
		var frames []Frame
		for _, t := range byCh[id] {
			for _, f := range t.frames {
				if f.ID == id {
					frames = append(frames, f)
				}
			}
		}
		complete := len(frames) > 0
		var stream []byte
		for i, f := range frames {
			if uint64(f.Number) != uint64(i) || f.IsLast != (i == len(frames)-1) {
				complete = false
				break
			}
			stream = append(stream, f.Data...)
		}
		if !complete {
			continue
		}
		raw, err := decompress(stream, bp.MaxRLPBytesPerChannel)
		if err != nil {
			continue
		}
		batches, err := decodeBatches(raw, spanParams{GenesisTime: bp.L2GenesisTime, BlockTime: bp.L2BlockTime, ChainID: bp.ChainID})
		if err != nil {
			continue
		}
		// selectBatch: the batch of the block (for a Denim second, the one with its parent hash: the second may straddle two channels)
		if bt, err := selectBatch(bp, batches, l2); err == nil {
			return &channelRef{ID: id}, byCh[id], bt, last
		}
	}
	return nil, nil, nil, last
}

func faultCode(err error) string {
	if f, ok := err.(*ethl1.Fault); ok {
		return f.Code
	}
	return ""
}

// txView reads the two things the builder needs of a batch-inbox transaction without a signature check (the verifier checks).
type txView struct {
	isBlob bool
	nBlobs int // the blobs the transaction names
	data   []byte
}

func (v *txView) parse(raw []byte) error {
	var t = new(types.Transaction)
	if err := t.UnmarshalBinary(raw); err != nil {
		return err
	}
	v.isBlob = t.Type() == types.BlobTxType
	v.nBlobs = len(t.BlobHashes())
	v.data = t.Data()
	return nil
}

// ChannelInfo describes one complete channel found in the captured frames: its id, the L1 blocks that carry its frames and the
// timestamps of the L2 blocks its batches cover.
type ChannelInfo struct {
	ID         [16]byte
	L1Blocks   []uint64
	Timestamps []uint64
}

// Channels lists the complete channels in the capture store, in capture order.
func (b *Builder) Channels(ctx context.Context) ([]ChannelInfo, error) {
	bp, err := ParsePins(b.Pins)
	if err != nil {
		return nil, err
	}
	txs, err := b.load(ctx, bp)
	if err != nil {
		return nil, err
	}
	byCh := map[[16]byte][]capturedTx{}
	var order [][16]byte
	for _, t := range txs {
		seen := map[[16]byte]bool{}
		for _, f := range t.frames {
			if !seen[f.ID] {
				seen[f.ID] = true
				if _, ok := byCh[f.ID]; !ok {
					order = append(order, f.ID)
				}
				byCh[f.ID] = append(byCh[f.ID], t)
			}
		}
	}
	var out []ChannelInfo
	for _, id := range order {
		var stream []byte
		ok := true
		n := 0
		for _, t := range byCh[id] {
			for _, f := range t.frames {
				if f.ID != id {
					continue
				}
				if uint64(f.Number) != uint64(n) {
					ok = false
				}
				n++
				stream = append(stream, f.Data...)
				if f.IsLast {
					n = -1 << 30
				}
			}
		}
		if !ok || n >= 0 {
			continue
		}
		raw, err := decompress(stream, bp.MaxRLPBytesPerChannel)
		if err != nil {
			continue
		}
		batches, err := decodeBatches(raw, spanParams{GenesisTime: bp.L2GenesisTime, BlockTime: bp.L2BlockTime, ChainID: bp.ChainID})
		if err != nil {
			continue
		}
		ci := ChannelInfo{ID: id}
		for _, t := range byCh[id] {
			ci.L1Blocks = append(ci.L1Blocks, t.key.L1Block)
		}
		for _, bt := range batches {
			ci.Timestamps = append(ci.Timestamps, bt.Timestamp)
		}
		out = append(out, ci)
	}
	return out, nil
}

var (
	_ finality.Prover    = (*Builder)(nil)
	_ finality.Ceilinged = (*Builder)(nil)
	_ finality.Kind      = Kind{}
)

// RegisterProver adds a configured Builder to the registry (explicit; there is no init()).
func RegisterProver(reg *finality.Registry, b *Builder) error { return reg.RegisterProver(b) }

// prefixCovers decides whether the part of the window [origin, end] that lies below the scanned region (lower) is a requested prefix,
// asking for it when the policy allows. It returns the extra fields of l1_capture_not_covering when it is not: prefix_state (off,
// below_floor, over_budget), the lowest block any recorded window reaches and the blocks they hold. Only keys are read.
func (b *Builder) prefixCovers(ctx context.Context, origin, end, lower uint64) (bool, []any, error) {
	below := end
	if below >= lower {
		below = lower - 1
	}
	ws, err := finality.PrefixWindowsOf(ctx, b.Store, uint64(Chain))
	if err != nil {
		return false, nil, err
	}
	merged := finality.MergePrefixWindows(ws)
	if ok, _ := finality.PrefixCovers(merged, origin, below); ok {
		return true, nil, nil
	}
	verdict := finality.PrefixOff
	if b.Prefix.Enabled() {
		if verdict, err = finality.RequestPrefix(ctx, b.Store, uint64(Chain), origin, below, b.Prefix); err != nil {
			return false, nil, err
		}
		if verdict == finality.PrefixRecorded || verdict == finality.PrefixKnown {
			return true, nil, nil
		}
	}
	lowest, _ := finality.PrefixLowest(merged)
	return false, []any{"prefix_state", string(verdict), "prefix_lowest_l1_block", lowest, "prefix_blocks", finality.PrefixBlocks(merged)}, nil
}

// streamLead is how many L1 blocks below the epoch of its batch a streamed channel's first frame can lie: the channel timeout in force for
// the frames. Every frame is within that timeout of the first one (verify.go O4) and the completing frame is not below the epoch in any real
// posting, so the first frame is at most one timeout below the epoch. A leg whose frames are all after Granite has the Granite value; the
// L1 block times are not known here, and an L2 block is at most the sequencer drift (1800 s) past its origin and a Granite timeout of 50
// blocks is 600 s, so a 3600 s margin on the L2 time (or an unset Granite pin) is what lets the smaller value be used; otherwise the larger.
func streamLead(bp *Pins, l2Time uint64) uint64 {
	if bp.GraniteTime != 0 && l2Time >= bp.GraniteTime && l2Time-bp.GraniteTime >= 3600 {
		return bp.ChannelTimeoutGranite
	}
	if bp.ChannelTimeoutGranite > bp.ChannelTimeout {
		return bp.ChannelTimeoutGranite
	}
	return bp.ChannelTimeout
}
