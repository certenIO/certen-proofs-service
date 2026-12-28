package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

const bvn2 = "0xfcb5d09f9dfa2b973b6644fedea8864e7a38fc40f9faaf86bd331b3404efacc6"

// A list whose rows are right by themselves and wrong together, as with two partitions exchanged: what the contracts say of themselves is not what the
// row of the leg's verifier says. There is no evidence by such a row, an operator is called by its name, and that the leg ran is told all the same.
func TestFiveRowContradicted(t *testing.T) {
	each := func(l release.List, edit func(d *release.Row)) {
		for i := range l[0].Deployments {
			if d := &l[0].Deployments[i]; d.V5() {
				edit(d)
			}
		}
	}
	for name, c := range map[string]struct {
		edit func(f *five)
		word string
	}{
		"the partition of another": {func(f *five) {
			each(f.list, func(d *release.Row) { d.Partition, d.ChainIDHash = "DevNet.BVN2", bvn2 })
		}, "CHAIN_ID_HASH"},
		"the anchor of another": {func(f *five) { // the right contracts of the other partition, with this one's adapter
			other := common.HexToAddress("0x7411000000000000000000000000000000000005")
			row := f.row
			f.s.Five(other, common.HexToAddress(row.LightClient), common.HexToAddress(row.VerifierA), common.HexToAddress(row.VerifierB), level2)
			f.saysAs(func(d *release.Row) { d.Anchor = hx(other[:]) })
		}, "ANCHOR"},
		"the light client of another": {func(f *five) {
			each(f.list, func(d *release.Row) { d.LightClient = "0x7411000000000000000000000000000000000006" })
		}, "LIGHT_CLIENT"},
		"another floor": {func(f *five) { each(f.list, func(d *release.Row) { d.MinHeaderHeight = "2" }) }, "MIN_HEADER_HEIGHT"},
		"the roles exchanged": {func(f *five) {
			each(f.list, func(d *release.Row) {
				d.Role = map[string]string{release.Payments: release.ControlOnly, release.ControlOnly: release.Payments}[d.Role]
			})
		}, "ROLE"},
		"no contract there": {func(f *five) { f.s.Code(common.HexToAddress(f.row.Adapter), nil) }, "ANCHOR"},
	} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			f.prove(1796881705, level2, 1)
			f.run(1796882154, simchain.RunCfdc)
			c.edit(f)
			f.s.Finish()
			x := f.worker(nil)
			s := judge(t, x, f.leg(cfdc, cfdcTime))
			wantHold(t, s, rowContradicted)
			if !strings.Contains(s.Detail, c.word) || !strings.Contains(s.Detail, f.row.Adapter) {
				t.Fatal(s.Detail)
			}
			if s.Status != rules.Executed {
				t.Fatalf("the customer does not hear that it ran: %+v", s)
			}
		})
	}
}

// saysAs lets the adapters say what their rows did not say.
func (f *five) saysAs(edit func(d *release.Row)) {
	for i := range f.list[0].Deployments {
		if d := f.list[0].Deployments[i]; d.V5() {
			edit(&d)
			f.says(d)
		}
	}
}

// The round looks at each row once: it calls an operator for a wrong one also where no leg goes through it, asks no more about one that fits, and asks
// nothing about a row for version 4.
func TestTheRoundAsksAboutTheRows(t *testing.T) {
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	f.s.Finish()
	adapters := map[common.Address]bool{}
	for _, d := range f.list[0].On(base) {
		adapters[common.HexToAddress(d.Adapter)] = true
	}
	asked, dark := 0, false
	f.set(func(m string, params []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		var call struct{ To common.Address }
		if m != "eth_call" || len(params) == 0 || json.Unmarshal(params[0], &call) != nil {
			return r, nil
		}
		if adapters[call.To] {
			if asked++; dark {
				return nil, errors.New("no answer")
			}
		}
		return r, nil
	})
	var heard []string
	x := f.worker(nil)
	x.Log = func(format string, args ...any) { heard = append(heard, fmt.Sprintf(format, args...)) }
	round := func() {
		t.Helper()
		if answers, err := x.follow(ctx, x.Chains[base]); err != nil || !answers {
			t.Fatal(answers, err)
		}
	}
	dark = true
	round() // no answer about the rows holds nothing up
	// two nodes for one question about the first row, and none about the second
	if all := strings.Join(heard, "\n"); asked == 0 || asked > 2 || strings.Contains(all, rowContradicted) || !strings.Contains(all, "verifier "+f.row.Adapter) {
		t.Fatal(asked, all)
	}
	dark, heard = false, nil
	round()
	at := asked
	if round(); asked != at || len(heard) != 0 {
		t.Fatal(asked, at, heard)
	}
	for i := range f.list[0].Deployments { // the next list
		if d := &f.list[0].Deployments[i]; d.V5() {
			d.Partition, d.ChainIDHash = "DevNet.BVN2", bvn2
		}
	}
	round()
	if all := strings.Join(heard, "\n"); strings.Count(all, "ALARM") != 2 || !strings.Contains(all, rowContradicted) || !strings.Contains(all, "DevNet.BVN2") {
		t.Fatal(all)
	}
	f.sayFour()
	at = asked
	if round(); asked != at {
		t.Fatal("a row for version 4 was asked about")
	}
}
