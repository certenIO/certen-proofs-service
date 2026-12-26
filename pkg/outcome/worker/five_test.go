package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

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
	rows := []release.Row{}
	for _, d := range w.list[0].Deployments {
		if d.ChainID == row.ChainID && d.Adapter == row.Adapter {
			rows = append(rows, two...)
		} else {
			rows = append(rows, d)
		}
	}
	f.row = row
	w.list[0].Deployments = rows
	return f
}

func (f *five) prove(at uint64, rules, flags uint32) uint64 {
	return f.s.Calls(at, f.s.ProofFive(base, f.proof, rules, flags))
}

// run sends the leg's own transaction, with an adapter that takes everything: this kernel's real one is made for the other anchor.
func (f *five) run(at uint64, tx string) uint64 {
	f.t.Helper()
	a := common.HexToAddress(f.row.Adapter)
	f.s.Code(a, simchain.Accepts)
	done := false
	for i := uint64(2); i < 6; i++ {
		var v common.Hash
		if f.s.Do(&v, "eth_getStorageAt", f.s.Kernel, slot(i), "latest"); common.BytesToAddress(v[12:]) == a {
			f.s.Do(nil, "anvil_setStorageAt", f.s.Kernel, slot(i+4), crypto.Keccak256Hash(simchain.Accepts))
			done = true
		}
	}
	if !done {
		f.t.Fatal("the kernel does not have the adapter")
	}
	return f.s.Send(at, f.s.Find(tx))
}

// file requires finished evidence whose proof stands in the block given, and gives its state addition, if it has one. OUTCOME_DUMP_V5 keeps the file, with
// the release's rows, for the verifier of zkev/1.
func (f *five) file(x *Worker, s store.State, status string, proof uint64) *evidence.State {
	f.t.Helper()
	if s.Phase != store.Built || s.Status != status || s.Authorization != rules.ProvenOnChain && proof != 0 {
		f.t.Fatalf("%+v", s)
	}
	raw := fileOf(f.t, x, s)
	if dir := os.Getenv("OUTCOME_DUMP_V5"); dir != "" {
		rows, err := json.Marshal(f.list[0].Deployments)
		name := filepath.Join(dir, keptAs(f.t, s))
		if err == nil {
			err = os.WriteFile(name+".rows", rows, 0o600)
		}
		if err == nil {
			err = os.WriteFile(name+".json", raw, 0o600)
		}
		if err != nil {
			f.t.Fatal(err)
		}
	}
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
	f := startFive(t, simchain.ProveCfdc, release.Payments)
	f.prove(1796881705, level2, 1)
	f.run(1796882154, simchain.RunCfdc)
	f.s.Finish()
	x := f.worker(nil)
	for i := range x.Releases[0].Deployments {
		d := &x.Releases[0].Deployments[i]
		d.StatementVersion, d.Role, d.Examined = 0, "", nil
	}
	wantHold(t, judge(t, x, f.leg(cfdc, cfdcTime)), "evidence_refused:statement_version")
}

// What later proofs can make of a record, and what they cannot.
func TestMayBecome(t *testing.T) {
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
	} {
		if got := c.was.mayBecome(c.now); got != c.may {
			t.Errorf("%+v to %+v: %v", c.was, c.now, got)
		}
	}
}
