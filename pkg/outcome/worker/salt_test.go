package worker

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The input that made the kernels of BVN2 and BVN3 on Base Sepolia (programme VR, C04).
//
//go:embed testdata/kernels-84532.json
var kernelsOfC04 []byte

// The salt of a kernel may be any word. It is in the core, and it comes from the transaction that made the kernel or from a call in its trace. A word that
// gives another address is not taken, whoever shows it.
func TestSaltOfTheKernel(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.DeployKernel, true)
	made := w.s.Find(simchain.DeployKernel)
	deployer, code := *made.To, made.Input[32:]
	in := func(salt common.Hash) []byte { return append(salt.Bytes(), code...) }
	none, other, forwarded, hidden, wrong := common.Hash{}, common.Hash{1}, common.Hash{31: 7}, crypto.Keccak256Hash([]byte("hidden")), common.Hash{9}
	forwarder, hider := common.Address{0xfa}, common.Address{0xfb}
	w.s.Code(forwarder, simchain.Forwarder)
	w.s.Code(hider, simchain.Hider)
	T := w.s.Time()
	for _, c := range []simchain.Call{{To: deployer, Data: in(none)}, {To: deployer, Data: in(other)}, simchain.Through(forwarder, deployer, in(forwarded)),
		simchain.Hidden(hider, deployer, in(hidden))} {
		T += 10
		w.s.Calls(T, c)
	}
	D := w.s.Mine(T+400, 0)
	w.s.Mine(T+500, 0)
	w.s.Finish()
	leg := func(salt common.Hash) store.Leg {
		return legOf(t, w.s.Intents[cfdc], T+200, func(g *derivation.Leg) {
			g.Kernel, g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = crypto.CreateAddress2(deployer, salt, crypto.Keccak256(code)), [32]byte{}, T+200, T+300, [32]byte{}
		})
	}
	lie := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			r = bytes.ReplaceAll(r, []byte(hidden.Hex()[2:]), []byte(wrong.Hex()[2:]))
		}
		return r, nil
	}
	x := w.worker(nil)
	w.set(lie)
	wantHold(t, judge(t, x, leg(hidden)), "kernel_salt_unknown")
	w.set(down("debug_traceTransaction"))
	wantHold(t, judge(t, x, leg(hidden)), "kernel_salt_unknown")
	w.set(lie, nil)
	for _, salt := range []common.Hash{none, other, forwarded, hidden} {
		c := built(t, x, judge(t, x, leg(salt)), rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, D)
		if c.Kernel.Salt != salt.Hex() {
			t.Errorf("%s, want %s", c.Kernel.Salt, salt)
		}
	}
	// No node gives the transaction itself, and one gives its trace.
	y := w.worker(nil)
	w.set(down("eth_getTransactionByHash"))
	built(t, y, judge(t, y, leg(hidden)), rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, D)
	w.set(down("debug_traceTransaction")) // it is known now
	if s := judge(t, x, leg(hidden)); s.Phase != store.Built {
		t.Errorf("%+v", s)
	}
}

// The kernels of BVN2 and BVN3 have salts of their own and are of the second build. Their verifiers are not on the simulated chain, so their
// constructors fail there; the transactions that made them are the same all the same.
func TestKernelsOfC04(t *testing.T) {
	var made []struct {
		Address common.Address
		Salt    common.Hash
		Data    hexutil.Bytes
	}
	if err := json.Unmarshal(kernelsOfC04, &made); err != nil || len(made) != 2 {
		t.Fatal(err)
	}
	w := start(t)
	x := w.worker(nil)
	build := w.list[0].Kernels[1]
	var accounts []common.Address
	w.s.Do(&accounts, "eth_accounts")
	for _, k := range made {
		var sent common.Hash
		w.s.Do(&sent, "eth_sendTransaction", map[string]any{"from": accounts[0], "to": build.Deployer, "data": k.Data, "gas": "0x1c9c380"})
		w.s.Do(nil, "evm_mine")
		args, err := launchArgs.Unpack(k.Data[32+len(common.FromHex(build.CreationCode)):])
		if err != nil {
			t.Fatal(err)
		}
		words, err := createdArgs.Pack(args[0], args[1], [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		var set []rules.Verifier
		for i, a := range args[2].([]common.Address) {
			code := args[3].([][32]byte)[i]
			set = append(set, rules.Verifier{Address: hx(a[:]), CodeHash: hx(code[:])})
		}
		p := &pass{w: x, chain: x.Chains[base], leg: store.Leg{Key: store.Key{Kernel: hx(k.Address[:])}}, kernel: k.Address}
		made := logged{types.Log{TxHash: sent, Data: words}, rules.Event{Create: &rules.Create{Set: set}}}
		got, with, err := p.born(made)
		if err == nil {
			err = p.launch(ctx, made, got, with)
		}
		if err != nil || got.Salt != k.Salt.Hex() || got.CreationHash != build.CreationHash {
			t.Errorf("%s: %+v, %v", k.Address, got, err)
		}
	}
}

// madeBy gives a world in which the kernel of the history was deployed by another call.
func madeBy(t *testing.T, code []byte, call func(via common.Address, tx simchain.Tx) simchain.Call) (*world, common.Hash) {
	t.Helper()
	w := start(t)
	w.s.Until(simchain.DeployKernel, false)
	tx, via := w.s.Find(simchain.DeployKernel), common.Address{0xfc}
	if code == nil {
		code = factory(*tx.To, tx.Input[32:])
	}
	w.s.Code(via, code)
	w.s.Calls(tx.Time, call(via, tx))
	w.s.Skip()
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	return w, common.Hash(tx.Input[:32])
}

// factory is a contract that has a creation code in itself and takes only the salt, after four bytes of a selector.
func factory(deployer common.Address, code []byte) []byte {
	size := func(n int) []byte { return []byte{0x62, byte(n >> 16), byte(n >> 8), byte(n)} }
	out := common.FromHex("0x602060045f37") // the salt is at 4 in the input, and goes to the start of the memory
	out = append(append(out, size(len(code))...), common.FromHex("0x6030602039")...)
	out = append(append(append(out, 0x5f, 0x5f), size(32+len(code))...), 0x5f, 0x5f, 0x73)
	out = append(append(out, deployer[:]...), common.FromHex("0x5af15000")...)
	return append(out, code...) // which begins at 0x30
}

// No node shows how the kernel was made. That the leg ran is told all the same, and a person can give the salt.
func TestRunIsToldWithoutTheSalt(t *testing.T) {
	w, salt := madeBy(t, simchain.Hider, func(via common.Address, tx simchain.Tx) simchain.Call { return simchain.Hidden(via, *tx.To, tx.Input) })
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.set(down("debug_traceTransaction"))
	wantHold(t, judge(t, x, l), "kernel_salt_unknown")
	if got := phases(t, x.Store, l.Key); got != "seen held:kernel_salt_unknown" {
		t.Error(got)
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Status != rules.Executed || s.Tx == "" {
		t.Errorf("%+v", s)
	}
	// The salt in the config counts as little as any other one: the address proves it.
	x.Chains[base].Salts = map[common.Address]common.Hash{w.s.Kernel: {1}}
	s := judge(t, x, l)
	if wantHold(t, s, "kernel_salt_unknown"); !strings.Contains(s.Detail, "the config does not give") {
		t.Error(s.Detail)
	}
	x.Chains[base].Salts[w.s.Kernel] = salt
	want := judge(t, x, l)
	built(t, x, want, rules.Executed, "", rules.ProvenOnChain, w.blockOf(simchain.RunCfdc))
	w.set(nil)
	if s := judge(t, w.worker(nil), l); s != want {
		t.Errorf("%+v", s)
	}
}

// Most kernels have the salt zero, and no node need show that.
func TestSaltZero(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.DeployKernel, true)
	made := w.s.Find(simchain.DeployKernel)
	code, via := made.Input[32:], common.Address{0xfb}
	w.s.Code(via, simchain.Hider)
	at := w.s.Time() + 10
	w.s.Calls(at, simchain.Hidden(via, *made.To, append(make([]byte, 32), code...)))
	D := w.s.Mine(at+400, 0)
	w.s.Finish()
	w.set(down("debug_traceTransaction"))
	x := w.worker(nil)
	s := judge(t, x, legOf(t, w.s.Intents[cfdc], at+200, func(g *derivation.Leg) {
		g.Kernel, g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = crypto.CreateAddress2(*made.To, [32]byte{}, crypto.Keccak256(code)), [32]byte{}, at+200, at+300, [32]byte{}
	}))
	built(t, x, s, rules.NotExecuted, rules.WindowPassed, rules.VerifierNotInRelease, D)
}

// A factory takes the salt and makes the creation code itself, so nobody has ever sent the two side by side. No node gives a trace.
func TestSaltAlone(t *testing.T) {
	w, salt := madeBy(t, nil, func(via common.Address, tx simchain.Tx) simchain.Call {
		return simchain.Call{To: via, Data: append([]byte{1, 2, 3, 4}, tx.Input[:32]...)}
	})
	w.set(down("debug_traceTransaction"))
	x := w.worker(nil)
	if c := built(t, x, judge(t, x, w.leg(cfdc, cfdcTime)), rules.Executed, "", rules.ProvenOnChain, w.blockOf(simchain.RunCfdc)); c.Kernel.Salt != salt.Hex() {
		t.Error(c.Kernel.Salt)
	}
}
