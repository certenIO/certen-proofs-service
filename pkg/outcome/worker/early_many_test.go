package worker

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// The accounts of other customers that wait on the same chain make a look dearer. They take away nothing of its room for proofs: neither in a look nor in a glance.
func TestManyAccountsLeaveRoomForAProof(t *testing.T) {
	for _, x := range []struct {
		others, accounts int
		glance           bool
	}{{0, 2, true}, {9, 2, true}, {10, 2, true}, {20, 2, true}, {20, 1, true}, {0, 16, false}, {10, 2, false}, {80, 2, false}, {90, 16, false}} {
		t.Run(fmt.Sprintf("%d others, %d accounts, glance %v", x.others, x.accounts, x.glance), func(t *testing.T) {
			n := start(t).naming(nil)
			w := n.worker(nil)
			n.s.Until(simchain.RunCfdc, false)
			n.run(0)
			want := map[common.Address][]common.Hash{}
			for a := range x.accounts {
				want[common.Address{18: 1, 19: byte(a)}] = []common.Hash{{}}
			}
			if err := errors.Join(w.Store.AddLeg(ctx, n.l), w.Store.NameSlots(ctx, n.l.Key, cfdcEnd, want)); err != nil {
				t.Fatal(err)
			}
			for i := range x.others {
				l := n.l
				l.Kernel, l.TxHash = common.Address{1: 5, 18: 7, 19: byte(i)}.Hex(), common.Hash{30: 3, 31: byte(i)}.Hex()
				if err := errors.Join(w.Store.AddLeg(ctx, l), w.Store.NameSlots(ctx, l.Key, cfdcEnd, want)); err != nil {
					t.Fatal(err)
				}
			}
			m := &looks{debt: x.glance}
			if _, err := w.look(ctx, w.Chains[base], m); err != nil {
				t.Fatal(err)
			}
			// with the header of its block, which the look may have to ask for
			if most := chain.LookTakes(x.others+1) + 1 + x.accounts; m.asked > most {
				t.Errorf("%d requests, more than %d", m.asked, most)
			}
			legs, err := w.Store.NamedSlots(ctx, base, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range legs {
				if l.TxHash == n.l.TxHash && len(l.Kept) != 1 {
					t.Errorf("no proof, after %d requests", m.asked)
				}
			}
		})
	}
}
