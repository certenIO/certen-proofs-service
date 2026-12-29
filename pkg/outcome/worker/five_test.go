package worker

import (
	"bytes"
	"encoding/json"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const (
	level2, level3 = 9 + 2*65536, 9 + 3*65536 // the examined rules, and later ones that are not
	proveCff7      = "0x98576974"
)

// five is the history up to the proof of a leg, which it leaves out, with the anchor for version 5 at the address of the release's one. The release has
// two rows with that anchor then: the adapter that ran the leg in the role given, and the one that the kernel had before it in the other.
type five struct {
	*world
	proof  simchain.Tx
	anchor common.Address
	row    release.Row // of the adapter that ran the leg
	said   []byte      // the release list, as a file
}

func startFive(t *testing.T, proof, role string) *five {
	w := start(t)
	w.s.Until(proof, false)
	w.s.Skip()
	row := w.list[0].On(base)[0]
	f := &five{world: w, proof: w.s.Find(proof), anchor: common.HexToAddress(row.Anchor)}
	row.AnchorCodeHash = w.s.Five(f.anchor, common.HexToAddress(row.LightClient), common.HexToAddress(row.VerifierA), common.HexToAddress(row.VerifierB), level2).Hex()
	row.StatementVersion, row.Role, row.Examined = 5, role, []release.Rules{{Version: 9, Level: 2}}
	row.Executors, row.Flags = nil, nil
	other := row
	other.Role = map[string]string{release.Payments: release.ControlOnly, release.ControlOnly: release.Payments}[role]
	for i := uint64(2); i < 6; i++ { // the other verifier in the kernel's set
		var a, code common.Hash
		w.s.Do(&a, "eth_getStorageAt", w.s.Kernel, slot(i), "latest")
		w.s.Do(&code, "eth_getStorageAt", w.s.Kernel, slot(i+4), "latest")
		if v := hx(a[12:]); a != (common.Hash{}) && v != row.Adapter {
			other.Adapter, other.AdapterCodeHash = v, code.Hex()
		}
	}
	two := []release.Row{row, other}
	if role == release.ControlOnly {
		two = []release.Row{other, row}
	}
	if other.Adapter == row.Adapter { // the kernel has one verifier only
		two = []release.Row{row}
	}
	f.row = row
	f.says(two...)
	f.release(two)
	return f
}

// says gives each row's adapter a code that says of itself what the row does, and takes everything.
func (f *five) says(rows ...release.Row) {
	for _, r := range rows {
		f.s.Code(common.HexToAddress(r.Adapter), adapterCode(r))
	}
}

// adapterCode answers 1, and to the questions of stated.go what an adapter for version 5 with this row answers.
func adapterCode(r release.Row) []byte {
	code := []byte{0x60, 1}
	role := map[string]string{release.Payments: "ZKLC v5 adapter", release.ControlOnly: "ZKLC v5 control adapter"}[r.Role]
	floor, _ := new(big.Int).SetString(r.MinHeaderHeight, 10)
	for _, q := range []struct {
		name string
		v    *big.Int
	}{{"ROLE()", new(big.Int).SetBytes(common.RightPadBytes([]byte(role), 32))}, {"ANCHOR()", common.HexToAddress(r.Anchor).Big()}, {"MIN_HEADER_HEIGHT()", floor}} {
		code = append(append(code, 0x63), crypto.Keccak256([]byte(q.name))[:4]...)                               // if it is this question
		code = append(code, 0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x14, 0x7f)                                            // then the word
		code = append(append(code, common.BigToHash(new(big.Int).Sub(q.v, common.Big1)).Bytes()...), 0x02, 0x01) // less 1 is added to the 1
	}
	return append(code, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3)
}

// release writes the first release of the list again, whole and with a hash of its own, with these rows in place of the adapter's one.
func (f *five) release(two []release.Row) {
	f.t.Helper()
	var file struct {
		Format   string           `json:"format"`
		ReadAt   string           `json:"readAt"`
		Releases []map[string]any `json:"releases"`
	}
	if err := json.Unmarshal(simchain.Releases, &file); err != nil {
		f.t.Fatal(err)
	}
	rows := []any{}
	for _, d := range file.Releases[0]["deployments"].([]any) {
		was := d.(map[string]any)
		if was["chainId"] != f.row.ChainID || was["adapter"] != f.row.Adapter {
			rows = append(rows, was)
			continue
		}
		for _, r := range two {
			now := maps.Clone(was)
			delete(now, "allowedExecutorVersions")
			delete(now, "requiredFlags")
			raw, err := json.Marshal(r)
			if err == nil {
				err = json.Unmarshal(raw, &now)
			}
			if err != nil {
				f.t.Fatal(err)
			}
			accepts := crypto.Keccak256Hash(simchain.Accepts).Hex()
			now["verifierACodeHash"], now["verifierBCodeHash"] = accepts, accepts
			now["intentProgramA"], now["intentProgramB"] = simchain.IntentProgramA.Hex(), simchain.IntentProgramB.Hex()
			now["batchProgramA"], now["batchProgramB"] = simchain.BatchProgramA.Hex(), simchain.BatchProgramB.Hex()
			rows = append(rows, now)
		}
	}
	file.Releases[0]["deployments"] = rows
	raw, err := json.Marshal(file)
	if err != nil {
		f.t.Fatal(err)
	}
	list, err := release.Parse(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	f.list, f.said = list, raw
}

func (f *five) prove(at uint64, rules, flags uint32) uint64 {
	return f.s.Calls(at, f.s.ProofFive(base, f.proof, rules, flags))
}

// run sends the leg's own transaction.
func (f *five) run(at uint64, tx string) uint64 {
	f.t.Helper()
	f.adapter()
	return f.s.Send(at, f.s.Find(tx))
}

// adapter gives the leg's adapter code that takes everything: this kernel's real one is made for the other anchor.
func (f *five) adapter() {
	f.t.Helper()
	a := common.HexToAddress(f.row.Adapter)
	f.says(f.row)
	done := false
	for i := uint64(2); i < 6; i++ {
		var v common.Hash
		if f.s.Do(&v, "eth_getStorageAt", f.s.Kernel, slot(i), "latest"); common.BytesToAddress(v[12:]) == a {
			f.s.Do(nil, "anvil_setStorageAt", f.s.Kernel, slot(i+4), crypto.Keccak256Hash(adapterCode(f.row)))
			done = true
		}
	}
	if !done {
		f.t.Fatal("the kernel does not have the adapter")
	}
}

// file requires finished evidence whose proof stands in the block given, and gives its state addition, if it has one. The reference verifier of
// zkev/1 judges the file too, by the release list of the test.
func (f *five) file(x *Worker, s store.State, status string, proof uint64) *evidence.State {
	f.t.Helper()
	if s.Phase != store.Built || s.Status != status || s.Authorization != rules.ProvenOnChain && proof != 0 {
		f.t.Fatalf("%+v", s)
	}
	raw := fileOf(f.t, x, s)
	if err := keepFor(keptAs(f.t, s), raw, s); err != nil {
		f.t.Fatal(err)
	}
	keepList(f.t, s, f.said)
	var v struct {
		Core      evidence.Core
		Additions []json.RawMessage
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		f.t.Fatal(err)
	}
	if e := v.Core.Authorization.Event; (e == nil) != (proof == 0) {
		f.t.Fatalf("%+v", v.Core.Authorization)
	} else if e != nil {
		h, err := x.Chains[base].Header(ctx, proof)
		if err != nil {
			f.t.Fatal(err)
		}
		if raw, _ := evidence.Header(h); raw != e.Header {
			f.t.Fatal("the proof is of another block")
		}
	}
	if status != rules.NotExecuted {
		return nil
	}
	st := stateOf(f.t, x, s)
	return &st
}

// The adapter for payments took the record from the first normal proof on, whichever that was.
func TestFivePayment(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	for name, c := range map[string]struct {
		proofs [][2]uint32 // rules and flags, all before the run
		takes  int
	}{
		"at once":                       {[][2]uint32{{level2, 1}}, 0},
		"the results come later":        {[][2]uint32{{level2, 0}, {level2, 1}}, 1},
		"read whole later":              {[][2]uint32{{level3, 33}, {level2, 0}}, 1},
		"results, then the rules, then": {[][2]uint32{{level3, 32}, {level2, 0}, {level2, 1}}, 2},
		"unread, with the right rules":  {[][2]uint32{{level2, 33}, {level2, 1}}, 1},
		"proved again after that":       {[][2]uint32{{level2, 1}, {level3, 33}, {level2, 1}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			var in []uint64
			for i, p := range c.proofs {
				in = append(in, f.prove(at+uint64(i), p[0], p[1]))
			}
			f.run(at+100, simchain.RunCfdc)
			f.s.Finish()
			x := f.worker(nil)
			f.file(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.Executed, in[c.takes])
		})
	}
}

// The adapter for a CONTROL took the record as it stood: what the last proof before the run made of it.
func TestFiveControl(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	f.prove(at, level3, 32)
	second := f.prove(at+1, level3, 33)
	f.run(at+5, simchain.ControlCff7)
	f.prove(at+6, level2, 1)
	f.s.Finish()
	x := f.worker(nil)
	f.file(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, second)
}

// A leg that did not run: the proof is the first one, and the record may be what later ones made of it.
func TestFiveNotRun(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	t.Run("proved in time", func(t *testing.T) {
		f := startFive(t, simchain.ProveCfdc, release.Payments)
		first := f.prove(at, level3, 32)
		f.prove(at+1, level2, 1)
		f.s.Mine(cfdcEnd+1, 0)
		f.s.Finish()
		x := f.worker(nil)
		if s := f.file(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.NotExecuted, first); s == nil || len(s.Later.Proofs) != 0 {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("proved too late", func(t *testing.T) { // two adapters of the kernel have the anchor, and its proof is there once
		f := startFive(t, simchain.ProveCfdc, release.Payments)
		if l := f.list[0].On(base); l[0].Adapter != f.row.Adapter || l[1].Anchor != f.row.Anchor || l[1].Adapter == f.row.Adapter {
			t.Fatalf("%+v", l)
		}
		f.s.Mine(cfdcEnd+1, 0)
		f.prove(cfdcEnd+2, level3, 32)
		f.prove(cfdcEnd+3, level2, 1)
		f.s.Finish()
		x := f.worker(nil)
		s := f.file(x, judge(t, x, f.leg(cfdc, cfdcTime)), rules.NotExecuted, 0)
		if s == nil || len(s.Later.Proofs) != 1 || s.Later.Proofs[0].Adapter != f.row.Adapter {
			t.Fatalf("%+v", s)
		}
	})
}

// A release that says the wrong version of its anchor gives no evidence.
func TestFiveWrongVersion(t *testing.T) {
	t.Parallel()
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	f.prove(1796881705, level2, 1)
	f.run(1796882154, simchain.RunCfdc)
	f.s.Finish()
	f.sayFour()
	wantHold(t, judge(t, f.worker(nil), f.leg(cfdc, cfdcTime)), "evidence_refused:statement_version")

	f = startFive(t, simchain.ProveCfdc, release.Payments) // and when the proof came too late
	f.s.Mine(cfdcEnd+1, 0)
	f.prove(cfdcEnd+2, level2, 1)
	f.s.Finish()
	f.sayFour()
	wantHold(t, judge(t, f.worker(nil), f.leg(cfdc, cfdcTime)), "evidence_refused:statement_version")
}

// sayFour makes every row one for version 4.
func (f *five) sayFour() {
	for i := range f.list[0].Deployments {
		d := &f.list[0].Deployments[i]
		d.StatementVersion, d.Role, d.Examined = 0, "", nil
	}
}

// A release that does not list the rules that its anchor lists is wrong, and the logs are not: they are not thrown away.
func TestFiveRulesNotListed(t *testing.T) {
	t.Parallel()
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	f.prove(1796881705, level2, 1)
	f.run(1796882154, simchain.RunCfdc)
	f.s.Finish()
	for i := range f.list[0].Deployments {
		if d := &f.list[0].Deployments[i]; d.V5() {
			d.Examined = []release.Rules{{Version: 10, Level: 0}}
		}
	}
	x := f.worker(nil)
	wantHold(t, judge(t, x, f.leg(cfdc, cfdcTime)), "evidence_refused:executor_version")
	if len(x.Chains[base].dropped) != 0 {
		t.Fatal("the logs were dropped")
	}
}

// The only node of a chain leaves the second proof out of its logs. The header walk finds it, so the evidence is the same.
func TestFiveHiddenChange(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	var said [2]store.State
	for i, hide := range []bool{false, true} {
		f := startFive(t, proveCff7, release.ControlOnly)
		f.prove(at, level3, 32)
		second := f.prove(at+1, level3, 33)
		f.run(at+5, simchain.ControlCff7)
		f.s.Finish()
		w := &adiriWorld{world: f.world, node: f.s.Provider(5), end: f.s.Head()}
		f.s.Epochs(w.node, chain.Adiri, func(h *types.Header) { h.Nonce = [8]byte{} })
		x := w.worker2017(nil)
		x.Chains[base] = x.Chains[chain.Adiri]
		hidden := 0
		if hide {
			w.node.Also(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
				if m != "eth_getLogs" {
					return r, nil
				}
				var all []json.RawMessage
				if err := json.Unmarshal(r, &all); err != nil {
					return nil, err
				}
				return json.Marshal(slices.DeleteFunc(all, func(raw json.RawMessage) bool {
					var l struct {
						Address     common.Address
						BlockNumber hexutil.Uint64
					}
					_ = json.Unmarshal(raw, &l)
					is := uint64(l.BlockNumber) == second && l.Address == f.anchor
					if is {
						hidden++
					}
					return is
				}))
			})
		}
		committee := w.com.to
		w.com.to = second // it has not signed for the run yet
		early := judge(t, x, f.leg(cff7, cff7Time))
		wantHold(t, early, "awaiting_committee")
		if !strings.Contains(early.Detail, "certain up to block") { // held for the logs, also where a signature for the run comes while it is judged
			t.Fatal(early.Detail)
		}
		w.com.to = committee
		said[i] = judge(t, x, f.leg(cff7, cff7Time))
		f.file(x, said[i], rules.Executed, second)
		if hidden > 0 { // the walk does not ask the node for what the committee has signed for
			t.Fatal("the node was asked for the log")
		}
	}
	if said[0].Evidence != said[1].Evidence {
		t.Fatalf("%+v", said)
	}
}

// The release has a row that the kernel does not have, one with another anchor, and then the one that the leg was proven for, with the first one's anchor.
func TestFiveRowBetween(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	rows := f.list[0].On(base)
	has, other := rows[0], rows[1]
	not := has
	not.Adapter, not.Role = "0x7411000000000000000000000000000000000003", release.ControlOnly
	second := common.HexToAddress("0x7411000000000000000000000000000000000005")
	other.Anchor, other.Role = hx(second[:]), release.Payments
	other.AnchorCodeHash = f.s.Five(second, common.HexToAddress(has.LightClient), common.HexToAddress(has.VerifierA), common.HexToAddress(has.VerifierB), level2).Hex()
	f.list[0].Deployments = []release.Row{not, other, has}
	f.says(other)
	first := f.prove(at, level2, 1)
	f.s.Mine(cfdcEnd+1, 0)
	tx := f.proof
	tx.To = &second
	f.s.Calls(cfdcEnd+2, f.s.ProofFive(base, tx, level2, 1))
	f.s.Finish()
	x := f.worker(nil)
	s := judge(t, x, f.leg(cfdc, cfdcTime))
	if s.Phase != store.Built {
		t.Fatalf("%+v", s)
	}
	if st := stateOf(t, x, s); s.Authorization != rules.ProvenOnChain || len(st.Later.Proofs) != 1 || st.Later.Proofs[0].Adapter != other.Adapter {
		t.Fatalf("proven in %d: %+v", first, st.Later)
	}
}

// Three proofs of one leg in one block, through another contract: the third made the record that the adapter took.
func TestFiveOneBlock(t *testing.T) {
	t.Parallel()
	const at = 1796881705
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	via := common.Address{0xab}
	f.s.Code(via, simchain.Forwarder)
	through := func(rules, flags uint32) simchain.Call {
		c := f.s.ProofFive(base, f.proof, rules, flags)
		return simchain.Through(via, c.To, c.Data)
	}
	in := f.s.Calls(at, through(level3, 32), through(level2, 0), through(level2, 1))
	f.run(at+100, simchain.RunCfdc)
	f.s.Finish()
	x := f.worker(nil)
	s := judge(t, x, f.leg(cfdc, cfdcTime))
	f.file(x, s, rules.Executed, in)
	var v struct{ Core evidence.Core }
	if err := json.Unmarshal(fileOf(t, x, s), &v); err != nil || v.Core.Authorization.Event.Index != 2 {
		t.Fatalf("%v %+v", err, v.Core.Authorization.Event)
	}
}

// What later proofs can make of a record, and what they cannot.
func TestMayBecome(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		was, now record
		may      bool
	}{
		{record{12, level2}, record{12, level2}, true},
		{record{12, level2}, record{13, level2}, true},
		{record{13, level2}, record{12, level2}, false},
		{record{44, level3}, record{12, level2}, true},
		{record{44, level3}, record{12, level3}, true},
		{record{44, level3}, record{44, level2}, false},
		{record{44, 0}, record{13, level2}, true},
		{record{12, level2}, record{44, level2}, false},
		{record{12, level2}, record{12, level3}, false},
		{record{12, level2}, record{8, level2}, false},
		{record{44, level2}, record{45, level2}, true},
		{record{76, level2}, record{77, level2}, true},
		{record{108, level3}, record{77, level2}, true},
		{record{13, level2}, record{77, level2}, false}, // a payment names its further approvers from the beginning or never
		{record{77, level2}, record{13, level2}, false},
	} {
		if got := c.was.mayBecome(c.now); got != c.may {
			t.Errorf("%+v to %+v: %v", c.was, c.now, got)
		}
	}
}

// A proof in the block of the run, but after it, is not what the adapter saw.
func TestFiveSameBlock(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	before := f.prove(at, level3, 32)
	var from []common.Address
	f.s.Do(&from, "eth_accounts")
	late := f.s.ProofFive(base, f.proof, level3, 33)
	f.adapter()
	tx := f.s.Find(simchain.ControlCff7)
	f.s.Do(nil, "anvil_setBalance", tx.From, "0x3635c9adc5dea00000")
	f.s.Do(nil, "anvil_setNonce", tx.From, tx.Nonce)
	f.s.Do(nil, "eth_sendRawTransaction", hexutil.Bytes(tx.Raw))
	var sent common.Hash
	f.s.Do(&sent, "eth_sendTransaction", map[string]any{"from": from[0], "to": late.To, "data": hexutil.Bytes(late.Data), "gas": "0x1c9c380", "maxFeePerGas": "0x1", "maxPriorityFeePerGas": "0x0"}) // it pays less, so it comes after
	f.s.Mine(at+5, 2)
	var r struct{ TransactionIndex hexutil.Uint64 }
	if f.s.Do(&r, "eth_getTransactionReceipt", sent); r.TransactionIndex != 1 {
		t.Fatal("the case proves nothing: the proof is before the run")
	}
	f.s.Finish()
	x := f.worker(nil)
	f.file(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, before)
}

// Nodes that leave the first proof out of their logs: the next one says itself that it is not the first, so there is no evidence with it.
func TestFiveFirstHidden(t *testing.T) {
	t.Parallel()
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	first := f.prove(1796881705, level3, 32)
	f.prove(1796881706, level2, 1)
	f.s.Mine(cfdcEnd+1, 0)
	f.s.Finish()
	number := []byte(`"blockNumber":"` + hexutil.EncodeUint64(first) + `"`)
	f.set(func(m string, _ []json.RawMessage, result json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return result, nil
		}
		var logs []json.RawMessage
		_ = json.Unmarshal(result, &logs)
		return json.Marshal(slices.DeleteFunc(logs, func(l json.RawMessage) bool { return bytes.Contains(l, number) }))
	})
	x := f.worker(nil)
	wantHold(t, judge(t, x, f.leg(cfdc, cfdcTime)), "log_gap")
}

// What the adapter for payments takes.
func TestNormal(t *testing.T) {
	t.Parallel()
	row := release.Row{Examined: []release.Rules{{Version: 9, Level: 2}}}
	for r, want := range map[record]bool{{13, level2}: true, {12, level2}: false, {45, level2}: false, {13, level3}: false, {13, 0}: false} {
		if r.normal(row) != want {
			t.Errorf("%+v", r)
		}
	}
}
