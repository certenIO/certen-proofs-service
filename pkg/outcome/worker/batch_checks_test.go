package worker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// emits is the code of a contract that writes these logs at every call, whatever they say.
func emits(logs ...types.Log) []byte {
	word := func(op byte, n int) []byte { return binary.BigEndian.AppendUint16([]byte{op}, uint16(n)) }
	size := 1
	for _, l := range logs {
		size += 9 + 33*len(l.Topics) + 5
	}
	var code, data []byte
	for _, l := range logs {
		code = slices.Concat(code, word(0x61, len(l.Data)), word(0x61, size+len(data)), []byte{0x60, 0, 0x39}) // its data into the memory
		for _, topic := range slices.Backward(l.Topics) {
			code = append(append(code, 0x7f), topic[:]...)
		}
		code = append(append(code, word(0x61, len(l.Data))...), 0x5f, 0xa0+byte(len(l.Topics)))
		data = append(data, l.Data...)
	}
	return slices.Concat(code, []byte{0}, data)
}

// anchorSays lets the anchor write these logs, one list in a block, by a code that it has for that long. It gives the last block.
func (f *five) anchorSays(at uint64, blocks ...[]types.Log) (n uint64) {
	f.t.Helper()
	var code hexutil.Bytes
	f.s.Do(&code, "eth_getCode", f.anchor, "latest")
	for i, logs := range blocks {
		f.s.Code(f.anchor, emits(logs...))
		n = f.s.Calls(at+uint64(i), simchain.Call{To: f.anchor})
	}
	f.s.Code(f.anchor, code)
	return n
}

// batchLogs are the logs that the anchor's own code writes of a payment proven in a batch, and of the same one proven alone, made on a second anchor
// that is in no release: the section, the two of the payment, and that it was in the section; and the two of the payment alone.
type batchLogs struct {
	section, named types.Log
	leaf, alone    []types.Log
}

func (f *five) batchLogs(at uint64) (out batchLogs) {
	f.t.Helper()
	for i, alone := range []bool{false, true} {
		second, tx := common.HexToAddress("0x7411000000000000000000000000000000000005"), f.proof
		second[0] += byte(i)
		tx.To = &second
		f.s.Five(second, common.HexToAddress(f.row.LightClient), common.HexToAddress(f.row.VerifierA), common.HexToAddress(f.row.VerifierB), level2)
		var n uint64
		if alone {
			n = f.s.Calls(at+uint64(i), f.s.ProofFive(base, tx, level2, 1))
		} else {
			section, leaf := f.s.BatchFive(base, tx, cfdcTime, level2, 1)
			n = f.s.Calls(at+uint64(i), section, leaf)
		}
		var logs []types.Log
		f.s.Do(&logs, "eth_getLogs", map[string]any{"blockHash": f.s.BlockHash(n), "address": second})
		if alone && len(logs) == 2 {
			out.alone = logs
		} else if !alone && len(logs) == 4 && logs[0].Topics[0] == sectionAccepted && logs[3].Topics[0] == intentInBatch {
			out.section, out.leaf, out.named = logs[0], logs[1:3], logs[3]
		} else {
			f.t.Fatalf("%+v", logs)
		}
	}
	return out
}

// shows changes the section that the logs show: its words by edit, and then its hash in both logs that name it.
func (b *batchLogs) shows(edit func(word func(i int) []byte)) {
	b.section.Data = slices.Clone(b.section.Data)
	edit(func(i int) []byte { return b.section.Data[64+32*i : 96+32*i] })
	hash := sha256.Sum256(b.section.Data[64:])
	b.section.Topics = []common.Hash{sectionAccepted, hash}
	b.named.Topics = []common.Hash{intentInBatch, b.named.Topics[1], hash}
}

// What the anchor says is held against its own words and against the light client, also where its code would never say it: the anchor has another
// code here while it writes the logs.
func TestBatchWordsOfTheAnchor(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	type blocks = [][]types.Log
	usual := func(b *batchLogs) blocks { return blocks{{b.section}, append(slices.Clone(b.leaf), b.named)} }
	word := func(i int, edit func(w []byte)) func(*batchLogs) blocks {
		return func(b *batchLogs) blocks {
			b.shows(func(word func(int) []byte) { edit(word(i)) })
			return usual(b)
		}
	}
	turn := func(w []byte) { w[31] ^= 1 }
	bit := func(n int) func(w []byte) { return func(w []byte) { w[31-n/8] |= 1 << (n % 8) } }
	const refused, other = "evidence_refused:batch_section", "evidence_refused:header_hash"
	for name, c := range map[string]struct {
		says func(*batchLogs) blocks
		hold string // none: there is evidence, with the batch
	}{
		"what is right":                       {usual, ""},
		"another root, which nobody compares": {word(11, turn), ""},
		"the section after the payment":       {func(b *batchLogs) blocks { x := usual(b); return blocks{x[1], x[0]} }, "log_gap"},
		"the section behind it in one block":  {func(b *batchLogs) blocks { x := usual(b); return blocks{append(x[1], x[0]...)} }, "log_gap"},
		"the section before it in one block":  {func(b *batchLogs) blocks { x := usual(b); return blocks{append(x[0], x[1]...)} }, ""},
		"other bytes than those of the hash":  {func(b *batchLogs) blocks { b.section.Data[64+32*11] ^= 1; return usual(b) }, refused},
		"bytes at another place":              {func(b *batchLogs) blocks { b.section.Data[31] ^= 0x40; return usual(b) }, refused},
		"another length":                      {func(b *batchLogs) blocks { b.section.Data[63]--; return usual(b) }, refused},
		"a word more": {func(b *batchLogs) blocks {
			b.section.Data = append(b.section.Data, make([]byte, 32)...)
			return usual(b)
		}, refused},
		"a height above 64 bits":                 {word(2, bit(64)), refused},
		"a time above 64 bits":                   {word(5, bit(64)), refused},
		"nanoseconds above 32 bits":              {word(6, bit(32)), refused},
		"nanoseconds above 30 bits":              {word(6, bit(30)), refused},
		"another header than the light client's": {word(3, turn), other},
		"another next validator set":             {word(4, turn), other},
		"another time":                           {word(5, turn), other},
		"other nanoseconds":                      {word(6, turn), other},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			b := f.batchLogs(at)
			b.section.Data = slices.Clone(b.section.Data)
			b.shows(func(word func(int) []byte) { copy(word(1)[12:], f.anchor[:]) })
			f.anchorSays(at+10, c.says(&b)...)
			f.run(at+100, simchain.RunCfdc)
			f.s.Finish()
			x := f.worker(nil)
			s := judge(t, x, f.leg(cfdc, cfdcTime))
			if c.hold != "" {
				wantHold(t, s, c.hold)
			} else if a := authorizationOf(t, x, s); a.Batch == nil {
				t.Fatalf("%+v", a)
			}
		})
	}
}

func authorizationOf(t *testing.T, x *Worker, s store.State) evidence.Authorization {
	t.Helper()
	if s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	var v struct{ Core evidence.Core }
	if err := json.Unmarshal(fileOf(t, x, s), &v); err != nil {
		t.Fatal(err)
	}
	return v.Core.Authorization
}

// The log behind a payment's own says that another payment was in a batch. That one has no part in it: this payment was proven alone.
func TestBatchOfAnotherPayment(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	b := f.batchLogs(at)
	b.named.Topics[1][31] ^= 1
	in := f.anchorSays(at+10, slices.Concat([]types.Log{b.section}, b.alone, []types.Log{b.named}))
	f.run(at+100, simchain.RunCfdc)
	f.s.Finish()
	x := f.worker(nil)
	f.batched(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.Executed, 0, in)
}

// The time in the anchor's record is the one of the header, or the record is not what the proof made.
func TestFiveTimeInTheRecord(t *testing.T) {
	t.Parallel()
	for name, batch := range map[string]bool{"in a batch": true, "alone": false} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			if section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 1); batch {
				f.s.Calls(1796881705, section, leaf)
			} else {
				f.prove(1796881705, level2, 1)
			}
			l := f.leg(cfdc, cfdcTime)
			at := recordSlots(common.HexToHash(l.TxHash), 0, 5)[4]
			var was common.Hash
			if f.s.Do(&was, "eth_getStorageAt", f.anchor, at, "latest"); was != slot(cfdcTime) {
				t.Fatal("the record holds the time elsewhere: ", was)
			}
			f.s.Do(nil, "anvil_setStorageAt", f.anchor, at, slot(cfdcTime+1))
			f.s.Mine(cfdcEnd+1, 0)
			f.s.Finish()
			s := judge(t, f.worker(nil), l)
			if wantHold(t, s, "evidence_refused:anchor_record"); !strings.Contains(s.Detail, "the time") {
				t.Fatal(s.Detail)
			}
		})
	}
}

// The committee must have signed for the block of the section too: the evidence rests on it.
func TestBatchSectionNotSigned(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	section, leaf := f.s.BatchFive(base, f.proof, cff7Time, level3, 33)
	in := f.s.Calls(at, section)
	proof := f.s.Calls(at+1, leaf)
	f.run(at+5, simchain.ControlCff7)
	f.s.Finish()
	w := &adiriWorld{world: f.world, node: f.s.Provider(5), end: f.s.Head()}
	f.s.Epochs(w.node, chain.Adiri, func(h *types.Header) { h.Nonce = [8]byte{} })
	x := w.worker2017(nil)
	x.Chains[base] = x.Chains[chain.Adiri]
	w.com.refuses = func(h *types.Header) bool { return h.Number.Uint64() == in }
	wantHold(t, judge(t, x, f.leg(cff7, cff7Time)), "awaiting_committee")
	w.com.refuses = nil
	f.batched(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, in, proof)
}
