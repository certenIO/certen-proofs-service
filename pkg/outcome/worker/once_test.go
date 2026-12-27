package worker

import (
	"encoding/json"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

type shownLog struct {
	Address     common.Address
	BlockNumber hexutil.Uint64
	Topics      []common.Hash
}

// leaveOut leaves logs out of eth_getLogs, and counts them.
func leaveOut(hits *atomic.Int64, which func(shownLog) bool) simchain.Edit {
	return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		var logs []json.RawMessage
		_ = json.Unmarshal(r, &logs)
		return json.Marshal(slices.DeleteFunc(logs, func(raw json.RawMessage) bool {
			var l shownLog
			_ = json.Unmarshal(raw, &l)
			is := which(l)
			if is {
				hits.Add(1)
			}
			return is
		}))
	}
}

// Two nodes leave out the proof that made the record normal, for one look only.
func TestFiveNormalHiddenOnce(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	f.prove(at, level3, 32)
	second := f.prove(at+1, level2, 1)
	f.run(at+100, simchain.RunCfdc)
	f.s.Finish()
	var hits atomic.Int64
	f.set(leaveOut(&hits, func(l shownLog) bool { return l.Address == f.anchor && uint64(l.BlockNumber) == second }))
	x, l := f.worker(nil), f.leg(cfdc, cfdcTime)
	for i := range 5 {
		s := judge(t, x, l)
		if i == 0 {
			if wantHold(t, s, "log_gap"); hits.Load() == 0 {
				t.Fatal("the case proves nothing: no log was left out")
			}
		} else if i == 4 && s.Phase != store.Built {
			t.Fatalf("%+v", s)
		}
		f.set(nil)
		f.s.Finish()
	}
}

// The only node leaves out the CONTROLs before the leg, one of which gave the kernel its adapter, for one look only.
func TestFiveControlHiddenOnce(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	f.prove(at, level3, 32)
	run := f.run(at+5, simchain.ControlCff7)
	f.s.Finish()
	w := &adiriWorld{world: f.world, node: f.s.Provider(5), end: f.s.Head()}
	f.s.Epochs(w.node, chain.Adiri, func(h *types.Header) { h.Nonce = [8]byte{} })
	x := w.worker2017(nil)
	x.Chains[base] = x.Chains[chain.Adiri]
	var hits atomic.Int64
	w.node.Also(leaveOut(&hits, func(l shownLog) bool {
		return l.Address == f.s.Kernel && uint64(l.BlockNumber) != run &&
			(l.Topics[0] == controlApplied || l.Topics[0] == verifierAdded && l.Topics[1] == common.HexToHash(f.row.Adapter))
	}))
	l := f.leg(cff7, cff7Time)
	for i := range 5 {
		s := judge(t, x, l)
		if i == 0 {
			if wantHold(t, s, "log_gap"); hits.Load() == 0 {
				t.Fatal("the case proves nothing: no log was left out")
			}
		} else if i == 4 && s.Phase != store.Built {
			t.Fatalf("%+v", s)
		}
		w.node.Also(nil)
		f.s.Finish()
		w.com.to = f.s.Head()
	}
}
