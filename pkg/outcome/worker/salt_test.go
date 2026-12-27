package worker

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/release"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	w, salt := madeBy(t, nil, func(via common.Address, tx simchain.Tx) simchain.Call {
		return simchain.Call{To: via, Data: append([]byte{1, 2, 3, 4}, tx.Input[:32]...)}
	})
	w.set(down("debug_traceTransaction"))
	x := w.worker(nil)
	if c := built(t, x, judge(t, x, w.leg(cfdc, cfdcTime)), rules.Executed, "", rules.ProvenOnChain, w.blockOf(simchain.RunCfdc)); c.Kernel.Salt != salt.Hex() {
		t.Error(c.Kernel.Salt)
	}
}

// imitate makes a contract that writes the logs of a kernel and is none, and gives the leg that seems to have run on it. While it is made it calls
// an address n times with size bytes of its memory, which costs it next to nothing.
func (w *world) imitate(n, size int) store.Leg {
	w.t.Helper()
	three := func(n int) []byte { return []byte{0x62, byte(n >> 16), byte(n >> 8), byte(n)} }
	via, any := common.Address{0xad}, common.Address{9}
	in, err := accumulate.Open(w.s.Intents[cfdc])
	if err != nil {
		w.t.Fatal(err)
	}
	data, err := createdArgs.Pack(in.Principal, "acc://y.acme", [32]byte{}, [32]byte{})
	if err != nil {
		w.t.Fatal(err)
	}
	// LOG2(VerifierAdded), LOG1(KernelCreated; the input)
	code := append(append([]byte{0x73}, any[:]...), append([]byte{0x7f}, verifierAdded[:]...)...)
	code = append(append(code, common.FromHex("0x60205fa2365f5f377f")...), kernelCreated[:]...)
	code = append(append(code, common.FromHex("0x365fa1")...), three(n)...)
	loop := byte(len(code))
	code = append(append(code, 0x5b, 0x5f, 0x5f), three(size)...)
	code = append(code, 0x5f, 0x5f, 0x61, 0xde, 0xad, 0x5a, 0xf1, 0x50, 0x60, 1, 0x90, 0x03, 0x80, 0x60, loop, 0x57, 0)
	w.s.Code(via, code)
	w.s.Calls(w.s.Time()+10, simchain.Call{To: via, Data: data})
	at := w.s.Time()
	l := legOf(w.t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Kernel, g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = via, [32]byte{}, at, at+3600, [32]byte{}
	})
	p := &pass{w: w.worker(nil), leg: l}
	if err := p.open(); err != nil {
		w.t.Fatal(err)
	}
	// LOG3(Executed, txHash, verifier; leaf)
	code = append(append([]byte{0x7f}, common.FromHex(p.out.Leaf)...), 0x5f, 0x52, 0x73)
	code = append(append(append(code, any[:]...), 0x7f), common.FromHex(l.TxHash)...)
	code = append(append(append(code, 0x7f), executed[:]...), 0x60, 0x20, 0x5f, 0xa3, 0)
	w.s.Code(via, code)
	w.s.Calls(at+10, simchain.Call{To: via})
	return l
}

// tracing counts the traces that are asked for.
func tracing(n *int) simchain.Edit {
	return func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			*n++
		}
		return r, nil
	}
}

// Anybody can write the logs of a kernel, behind a trace of any length. The search in it has an end, is not made again in every pass, and keeps no other
// leg waiting. The gateway does not hear that such a run is final, and an operator hears what to do.
func TestImitationOfAKernel(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	l, good := w.imitate(15, 100_000), w.leg(cfdc, cfdcTime)
	w.s.Finish()
	x, asked := w.worker(nil), 0
	heard := alarms(x)
	w.set(tracing(&asked))
	add(t, x, l)
	add(t, x, good)
	s := look(t, x, l)
	if wantHold(t, s, "kernel_salt_unknown"); !strings.Contains(s.Detail, "the trace does not show it") {
		t.Error(s.Detail)
	}
	if s, _ := x.Store.State(ctx, good.Key); s.Phase != store.Built {
		t.Errorf("another leg: %+v", s)
	}
	if asked == 0 {
		t.Fatal("the test shows too little")
	}
	asked = 0
	for range 5 {
		later(x, time.Minute)
		if again := look(t, x, l); again != s {
			t.Errorf("%+v", again)
		}
	}
	if asked != 0 {
		t.Errorf("its trace is asked for %d times in five minutes", asked)
	}
	later(x, 24*time.Hour)
	if look(t, x, l); asked == 0 {
		t.Error("its trace is not asked for a day later")
	}
	// The wait grows: a day and more after the first search it is six hours.
	asked = 0
	later(x, 5*time.Hour)
	if look(t, x, l); asked != 0 {
		t.Error("its trace is asked for again after five hours")
	}
	later(x, time.Hour)
	if look(t, x, l); asked == 0 {
		t.Error("its trace is not asked for after six hours")
	}
	said, err := x.Store.Pushes(ctx, l.Key)
	if err != nil || len(said) != 2 || !strings.Contains(string(said[0].Body), `"phase":"seen"`) || !strings.Contains(string(said[1].Body), "kernel_salt_unknown") {
		t.Errorf("%v %+v", err, said)
	}
	for _, m := range said {
		if strings.Contains(string(m.Body), `"final"`) {
			t.Errorf("the gateway hears that it is final: %s", m.Body)
		}
	}
	all := strings.Join(*heard, "\n")
	for _, part := range []string{"leg " + l.TxHash, l.Kernel, "`salts` of the chain"} {
		if !strings.Contains(all, part) {
			t.Errorf("an operator does not hear %q: %s", part, all)
		}
	}
}

// The time of the round is over while a salt is looked for. That is no hold, and the run is told.
func TestTimeIsOverInTheSearch(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	l := w.imitate(1, 100_000)
	w.s.Finish()
	x := w.worker(strict{store.NewMemory()})
	add(t, x, l)
	c, stop := context.WithCancel(ctx)
	defer stop()
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			stop()
		}
		return r, nil
	})
	if s, err := x.Judge(c, l); err == nil || c.Err() == nil {
		t.Fatalf("%+v %v", s, err)
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Phase != store.Observed || s.Hold != "" || s.Final {
		t.Errorf("%+v", s)
	}
	if got := phases(t, x.Store, l.Key); got != "seen" {
		t.Error(got)
	}
	if n := len(x.Chains[base].vain); n != 0 {
		t.Errorf("%d searches that did not end count as made", n)
	}
	// The search itself looks at the time.
	c, stop = context.WithCancel(ctx)
	n, left := 0, mostWords
	ok, err := search(c, &left, make([]byte, 100_000), func([]byte) bool {
		if n++; n == 5000 {
			stop()
		}
		return false
	})
	if ok || err == nil || n > 7000 {
		t.Errorf("%v %v after %d places", ok, err, n)
	}
}

// bomb is a Hider that first calls an address n times with size bytes of its memory.
func bomb(n, size int) []byte {
	three := func(n int) []byte { return []byte{0x62, byte(n >> 16), byte(n >> 8), byte(n)} }
	c := three(n)
	loop := byte(len(c))
	c = append(append(c, 0x5b, 0x5f, 0x5f), three(size)...)
	c = append(c, 0x5f, 0x5f, 0x61, 0xde, 0xad, 0x5a, 0xf1, 0x50, 0x60, 1, 0x90, 0x03, 0x80, 0x60, loop, 0x57, 0x50)
	h, by := bytes.Clone(simchain.Hider), byte(len(c))
	for i := 0; i < len(h); i++ {
		if op := h[i]; op >= 0x60 && op <= 0x7f { // PUSH1 to PUSH32
			if op == 0x60 && (h[i+2] == 0x56 || h[i+2] == 0x57) { // a jump, whose aim has moved
				h[i+1] += by
			}
			i += int(op) - 0x5f
		}
	}
	return append(c, h...)
}

// A stranger makes the customer's own kernel before he does, behind calls whose trace is very long. The salt is found all the same, at once.
func TestKernelBehindALongTrace(t *testing.T) {
	t.Parallel()
	for _, b := range [][2]int{{1, 32}, {15, 100_000}, {300, 100_000}} {
		w, salt := madeBy(t, bomb(b[0], b[1]), func(via common.Address, tx simchain.Tx) simchain.Call { return simchain.Hidden(via, *tx.To, tx.Input) })
		x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		add(t, x, l)
		if c := built(t, x, look(t, x, l), rules.Executed, "", rules.ProvenOnChain, w.blockOf(simchain.RunCfdc)); c.Kernel.Salt != salt.Hex() {
			t.Errorf("%v: %s", b, c.Kernel.Salt)
		}
	}
}

// No node gives a trace for a while. That is no search, so the leg goes on in the first pass after it, however long it was.
func TestNoTraceForAWhile(t *testing.T) {
	t.Parallel()
	w, _ := madeBy(t, simchain.Hider, func(via common.Address, tx simchain.Tx) simchain.Call { return simchain.Hidden(via, *tx.To, tx.Input) })
	for _, long := range []time.Duration{time.Minute, 2 * time.Hour, 48 * time.Hour} {
		x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
		add(t, x, l)
		w.set(down("debug_traceTransaction"))
		for range 4 {
			wantHold(t, look(t, x, l), "kernel_salt_unknown")
			later(x, long/4)
		}
		w.set(nil)
		if s := look(t, x, l); s.Phase != store.Built {
			t.Errorf("after %s without traces: %+v", long, s)
		}
	}
}

// The kernel came from a deployer of the releases, with a creation code that none of them has. That a trace shows it is remembered too.
func TestOtherCodeFromTheDeployer(t *testing.T) {
	t.Parallel()
	w, _ := madeBy(t, simchain.Hider, func(via common.Address, tx simchain.Tx) simchain.Call { return simchain.Hidden(via, *tx.To, tx.Input) })
	x, l, asked := w.worker(nil), w.leg(cfdc, cfdcTime), 0
	list, err := release.Parse(simchain.Releases)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		for i := range r.Kernels {
			r.Kernels[i].CreationCode += "00"
		}
	}
	x.Releases = list
	w.set(tracing(&asked))
	add(t, x, l)
	wantHold(t, look(t, x, l), "kernel_code_unknown")
	if asked == 0 {
		t.Fatal("the test shows too little")
	}
	asked = 0
	for range 5 {
		later(x, time.Minute)
		wantHold(t, look(t, x, l), "kernel_code_unknown")
	}
	if asked != 0 {
		t.Errorf("its trace is asked for %d times in five minutes", asked)
	}
}

// A CONTROL that another verifier certified came through a contract that hides it. The call to the kernel shows the salt, behind a trace of any length.
// While Accumulate does not answer, nothing is settled by a trace that does not show it.
func TestSaltOfAHiddenControl(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.ControlCff7, false)
	tx, via := w.s.Find(simchain.ControlCff7), common.Address{0xab}
	w.s.Code(via, bomb(15, 100_000))
	w.s.Calls(tx.Time, simchain.Hidden(via, *tx.To, tx.Input))
	w.s.Skip()
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	const at = 1796886605
	l := legOf(t, w.s.Intents[cfdc], at, func(g *derivation.Leg) {
		g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = w.epochOf(cfdc), at-60, at+60, [32]byte{1}
	})
	if s := judge(t, w.worker(nil), l); s.Phase != store.Built || s.Reason != rules.EpochMoved {
		t.Errorf("%+v", s)
	}
	hide := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "debug_traceTransaction" {
			return json.RawMessage(`{"to":"0x0000000000000000000000000000000000000001","input":"0x"}`), nil
		}
		return r, nil
	}
	for _, away := range []bool{true, false} {
		x := w.worker(nil)
		w.set(hide)
		x.Payload = func(context.Context, [32]byte) ([]byte, error) {
			if away {
				return nil, errors.New("no answer")
			}
			return []byte("another text"), nil
		}
		add(t, x, l)
		wantHold(t, look(t, x, l), "control_salt_unknown")
		w.set(nil)
		later(x, time.Minute)
		if s := look(t, x, l); (s.Phase == store.Built) != away {
			t.Errorf("Accumulate away %v: %+v", away, s)
		}
	}
}
