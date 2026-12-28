package worker

import (
	"encoding/binary"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The kernel had an adapter for version 5 with another anchor before. The only node leaves out, once, the CONTROL that added the one that ran.
func TestFiveSecondPairHiddenOnce(t *testing.T) {
	t.Parallel()
	for _, hide := range []bool{false, true} {
		const at = 1796885683
		f := startFive(t, proveCff7, release.ControlOnly)
		old, now := f.list[0].On(base)[0], f.row
		if old.Adapter == now.Adapter {
			old = f.list[0].On(base)[1]
		}
		second := common.HexToAddress("0x7411000000000000000000000000000000000005")
		old.Anchor = hx(second[:])
		old.AnchorCodeHash = f.s.Five(second, common.HexToAddress(now.LightClient), common.HexToAddress(now.VerifierA), common.HexToAddress(now.VerifierB), level2).Hex()
		f.says(old)
		f.release([]release.Row{old, now})
		f.prove(at, level3, 32)
		f.run(at+5, simchain.ControlCff7)
		f.s.Finish()
		var added []struct{ BlockNumber hexutil.Uint64 }
		f.s.Do(&added, "eth_getLogs", map[string]any{"fromBlock": "0x0", "address": f.s.Kernel, "topics": []any{verifierAdded, common.HexToHash(now.Adapter)}})
		if len(added) != 1 {
			t.Fatal(added)
		}
		w := &adiriWorld{world: f.world, node: f.s.Provider(5), end: f.s.Head()}
		f.s.Epochs(w.node, chain.Adiri, func(h *types.Header) { h.Nonce = [8]byte{} })
		x := w.worker2017(nil)
		x.Chains[base] = x.Chains[chain.Adiri]
		var hits atomic.Int64
		if hide {
			w.node.Also(leaveOut(&hits, func(l shownLog) bool { return l.Address == f.s.Kernel && l.BlockNumber == added[0].BlockNumber }))
		}
		var s store.State
		for range 5 {
			s = judge(t, x, f.leg(cff7, cff7Time))
			w.node.Also(nil)
			f.s.Finish()
			w.com.to = f.s.Head()
		}
		if hide != (hits.Load() > 0) {
			t.Fatal("the case proves nothing: ", hits.Load(), " logs were left out")
		}
		if s.Phase != store.Built {
			t.Errorf("hide %v: held for ever: %+v", hide, s)
		}
	}
}

func TestFiveKnows(t *testing.T) {
	t.Parallel()
	a, b := rules.Verifier{Address: "a"}, rules.Verifier{Address: "b"}
	born := func(v ...rules.Verifier) logged { return logged{event: rules.Event{Create: &rules.Create{Set: v}}} }
	control := func(c ...rules.Change) logged { return logged{event: rules.Event{Control: &rules.Control{Changes: c}}} }
	for name, c := range map[string]struct {
		logs []logged
		want bool
	}{
		"in the creation":        {[]logged{born(a, b)}, true},
		"removed":                {[]logged{born(a, b), control(rules.Change{Remove: "a"})}, true},
		"removed and added":      {[]logged{born(a, b), control(rules.Change{Remove: "a"}), control(rules.Change{Add: &a})}, true},
		"added, not in creation": {[]logged{born(b), control(), control(rules.Change{Add: &a})}, true},
		"never":                  {[]logged{born(b), control(rules.Change{Remove: "b"})}, false},
	} {
		if got := (&pass{kernelLog: c.logs}).knows("a"); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Every history of up to three proofs, as _record keeps it, a run that the adapter for payments takes, and every choice of logs that are missing.
func TestFiveUnlisted(t *testing.T) {
	t.Parallel()
	const level4 = 9 + 4*65536
	next := func(q, p record) (record, bool) {
		unread := q.flags & p.flags & 32
		if q.rules != p.rules {
			if (q.flags^p.flags)&32 == 0 {
				return q, false
			}
			if p.flags&32 != 0 {
				p.rules = q.rules
			}
		}
		p.flags = (q.flags|p.flags)&^32 | unread
		return p, p != q
	}
	var all []record
	for _, r := range []uint32{0, level2, level3, level4} {
		for _, f := range []uint32{12, 13, 44, 45} {
			all = append(all, record{f, r})
		}
	}
	row := release.Row{Anchor: "x", Role: release.Payments, StatementVersion: 5, Examined: []release.Rules{{Version: 9, Level: 2}}}
	anchorLists := map[uint32]bool{level2: true, level3: true} // the release leaves level 3 out
	runs, wrong := 0, 0
	check := func(h []record) {
		last := h[len(h)-1]
		if !last.complete() || !anchorLists[last.rules] {
			return // the adapter refuses
		}
		runs++
		for seen := range 1 << len(h) {
			p := &pass{leg: store.Leg{Key: store.Key{Kind: 1, TxHash: "t"}}, rule: rules.Leg{Kind: 1}}
			p.kernelLog = []logged{{types.Log{BlockNumber: 100}, rules.Event{Run: &rules.Run{TxHash: "t"}}}}
			for i, r := range h {
				if seen>>i&1 == 1 {
					data := make([]byte, 160)
					binary.BigEndian.PutUint32(data[124:], r.flags)
					binary.BigEndian.PutUint32(data[156:], r.rules)
					p.events = append(p.events, logged{types.Log{BlockNumber: uint64(i), Data: data}, rules.Event{Proof: &rules.Proof{Anchor: "x", TxHash: "t"}}})
				}
			}
			whole, bad := seen == 1<<len(h)-1, last.rules == level3
			found, hold := p.proofOf(row, 100, false) >= 0, p.unlisted(row)
			switch {
			case hold && !bad, found && bad, found && hold:
				t.Fatalf("%v seen %b: found %v, unlisted %v", h, seen, found, hold)
			case whole && bad && !hold, whole && !bad && !found:
				t.Fatalf("%v, all seen: found %v, unlisted %v", h, found, hold)
			}
			if hold {
				wrong++
			}
		}
	}
	for _, a := range all {
		check([]record{a})
		for _, x := range all {
			b, ok := next(a, x)
			if !ok {
				continue
			}
			check([]record{a, b})
			for _, y := range all {
				if c, ok := next(b, y); ok {
					check([]record{a, b, c})
				}
			}
		}
	}
	if runs < 50 || wrong == 0 {
		t.Fatalf("%d histories, %d holds", runs, wrong)
	}
}
