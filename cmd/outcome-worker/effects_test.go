package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/effects"
	"github.com/certen/proofs-service/pkg/outcome/entry"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

var (
	things      = common.HexToAddress("0x7411000000000000000000000000000000000001")
	asserter    = common.HexToAddress("0x7411000000000000000000000000000000000003")
	stranger    = common.HexToAddress("0x7411000000000000000000000000000000000004")
	saysYes     = common.HexToAddress("0x7411000000000000000000000000000000000005")
	noted       = crypto.Keccak256Hash([]byte("Noted(uint256)"))
	batchOfLegs = abi.Arguments{effects.ABI.Methods["execute"].Inputs[1]}
)

// declared is a chain with the real kernel, a verifier that says yes to everything, the asserter and a contract that emits what it is asked to.
type declared struct {
	t     *testing.T
	s     *simchain.Sim
	nodes [2]*simchain.Provider
	code  hexutil.Bytes // of the asserter
	epoch common.Hash
}

func startDeclared(t *testing.T) *declared {
	d := &declared{t: t, s: simchain.Start(t, 84532)}
	d.s.Until(simchain.RunCfdc, true)
	raw, err := os.ReadFile("../../pkg/outcome/effects/contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ EffectAsserter, Things, Wrapper hexutil.Bytes }
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	d.code = c.EffectAsserter
	d.s.Code(things, c.Things)
	d.s.Code(asserter, c.EffectAsserter)
	d.s.Code(stranger, c.Wrapper)
	d.s.Code(saysYes, simchain.Accepts)
	word := func(n int64) common.Hash { return common.BigToHash(big.NewInt(n)) }
	d.s.Do(nil, "anvil_setStorageAt", d.s.Kernel, word(2), common.BytesToHash(saysYes[:]))
	d.s.Do(nil, "anvil_setStorageAt", d.s.Kernel, word(6), crypto.Keccak256Hash(simchain.Accepts))
	d.s.Do(&d.epoch, "eth_getStorageAt", d.s.Kernel, word(1), "latest")
	d.nodes = [2]*simchain.Provider{d.s.Provider(1), d.s.Provider(2)}
	return d
}

func call(to common.Address, data []byte) effects.Call {
	return effects.Call{Target: to, Value: new(big.Int), Data: data, MinGas: new(big.Int)}
}

func note(v byte) effects.Call {
	return call(things, append(crypto.Keccak256([]byte("note(uint256)"))[:4], common.LeftPadBytes([]byte{v}, 32)...))
}

func (d *declared) declare(document []byte) effects.Call {
	data, err := effects.ABI.Pack("declare", document)
	if err != nil {
		d.t.Fatal(err)
	}
	return call(asserter, data)
}

func (d *declared) document(list ...effects.Effect) []byte {
	raw, err := effects.Encode(list)
	if err != nil {
		d.t.Fatal(err)
	}
	return raw
}

// wants is the event that note(v) emits.
func wants(v byte) effects.Effect {
	topic, data := noted.Hex(), crypto.Keccak256Hash(common.LeftPadBytes([]byte{v}, 32)).Hex()
	return effects.Effect{Contract: strings.ToLower(things.Hex()), Kind: effects.Event, Topic0: &topic, DataHash: &data}
}

func wantsSlot() effects.Effect {
	n, v := common.Hash{31: 1}.Hex(), common.Hash{}.Hex()
	return effects.Effect{Contract: strings.ToLower(things.Hex()), Kind: effects.Slot, Slot: &n, Value: &v}
}

// pay runs a payment with these calls, signed on Accumulate, and gives its leg. wrapped: a stranger's contract runs it, and emits note(5) beside it.
func (d *declared) pay(wrapped bool, calls ...effects.Call) store.Leg {
	d.t.Helper()
	payload, err := batchOfLegs.Pack(calls)
	if err != nil {
		d.t.Fatal(err)
	}
	return d.paySigned(wrapped, payload, crypto.Keccak256Hash(payload), calls...)
}

// paySigned is pay with another item on Accumulate than the calls that run.
func (d *declared) paySigned(wrapped bool, item []byte, signed common.Hash, calls ...effects.Call) store.Leg {
	d.t.Helper()
	now := d.s.Time() + 10
	raw := d.transaction(item, func(g *derivation.Leg) {
		g.PayloadHash, g.Epoch, g.NotBefore, g.NotAfter, g.AfterTx = signed, d.epoch, now, now+3600, [32]byte{}
	})
	in, err := accumulate.Open(raw)
	if err != nil {
		d.t.Fatal(err)
	}
	g := in.Legs[0]
	data, err := effects.ABI.Pack("execute", effects.Fields{DerivationVersion: derivation.Version, TxHash: in.TxHash, Epoch: g.Epoch, NotBefore: g.NotBefore, NotAfter: g.NotAfter}, calls, saysYes, []byte{})
	if err != nil {
		d.t.Fatal(err)
	}
	to := d.s.Kernel
	if wrapped {
		list := func(name string) abi.Argument {
			x, err := abi.NewType(name, "", nil)
			if err != nil {
				d.t.Fatal(err)
			}
			return abi.Argument{Type: x}
		}
		args, err := abi.Arguments{list("address[]"), list("bytes[]")}.Pack([]common.Address{d.s.Kernel, things}, [][]byte{data, note(5).Data})
		if err != nil {
			d.t.Fatal(err)
		}
		to, data = stranger, append(crypto.Keccak256([]byte("run(address[],bytes[])"))[:4], args...)
	}
	d.s.Calls(now+1, simchain.Call{To: to, Data: data})
	d.s.Finish()
	return store.Leg{Key: worker.Key(g, in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: raw, Block: 1, Time: now,
		Receipt: accumulate.Receipt{Anchor: common.Hash(in.TxHash).Hex(), Entries: []accumulate.Entry{}}}}
}

// transaction is an intent of the history with one leg, changed, and another payload.
func (d *declared) transaction(item []byte, change func(*derivation.Leg)) []byte {
	d.t.Helper()
	field := func(n byte, b []byte) []byte { return append(binary.AppendUvarint([]byte{n}, uint64(len(b))), b...) }
	for _, old := range d.s.Intents {
		in, err := accumulate.Open(old)
		if err != nil || len(in.Legs) != 1 || in.Legs[0].Kernel != d.s.Kernel || in.Legs[0].Kind != 1 {
			continue
		}
		n, k := binary.Uvarint(old[1:])
		head := old[1+k : 1+k+int(n)]
		change(&in.Legs[0])
		entry := bytes.Join([][]byte{{1, 3}, field(2, derivation.EncodeIndex(in.Legs)), field(2, item)}, nil)
		return append(field(1, head), field(2, append([]byte{1, 5}, field(2, entry)...))...)
	}
	d.t.Fatal("no such intent in the history")
	return nil
}

// named is the release list of the tests as certen-release-list/2 with these asserters.
func named(t *testing.T, asserters ...release.Asserter) []byte {
	t.Helper()
	word := []byte("null")
	if len(asserters) > 0 {
		word, _ = json.Marshal(asserters)
	}
	list := bytes.Replace(simchain.Releases, []byte("certen-release-list/1"), []byte("certen-release-list/2"), 1)
	out := bytes.ReplaceAll(list, []byte(`"effectAsserter":null`), append([]byte(`"effectAsserter":`), word...))
	if len(asserters) > 0 && bytes.Equal(out, list) {
		t.Fatal("nothing was changed")
	}
	return out
}

func (d *declared) right() release.Asserter {
	return release.Asserter{ChainID: "84532", Address: strings.ToLower(asserter.Hex()), CodeHash: crypto.Keccak256Hash(d.code).Hex()}
}

// worker is one from a config, with a store of its own.
func (d *declared) worker(list []byte, draft string) (*worker.Worker, error) {
	d.t.Helper()
	file := filepath.Join(d.t.TempDir(), "list.json")
	if err := os.WriteFile(file, list, 0o600); err != nil {
		d.t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"releaseList": file, "chains": []any{map[string]any{"chainId": 84532, "requestsPerSecond": 1000, "from": 1, "pin": chain.Pin{Hash: d.s.BlockHash(0)},
		"providers": []chain.Provider{{Operator: "a", URL: d.nodes[0].URL}, {Operator: "b", URL: d.nodes[1].URL}}}}})
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		d.t.Fatal(err)
	}
	c.DraftEffects = draft
	ctx, stop := context.WithCancel(context.Background())
	d.t.Cleanup(stop)
	return open(ctx, c, store.NewMemory(), 0, d.t.Logf)
}

func (d *declared) must(list []byte, draft string) *worker.Worker {
	d.t.Helper()
	w, err := d.worker(list, draft)
	if err != nil {
		d.t.Fatal(err)
	}
	return w
}

// echo is a stand-in for the separate verifier: it says of the file what the worker says, for the entry's way to be walked to its end.
type echo struct {
	leg store.Leg
	is  func() store.State
}

func (e echo) Verify(_ context.Context, file []byte) ([]byte, error) {
	var f struct{ Core json.RawMessage }
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, err
	}
	s := e.is()
	some := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	which := []int{}
	_ = json.Unmarshal([]byte("["+s.Unmet+"]"), &which)
	return json.Marshal(map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
		"actionKey": map[string]any{"chainId": fmt.Sprint(e.leg.ChainID), "kernel": e.leg.Kernel, "kind": e.leg.Kind, "legIndex": e.leg.Index, "txHash": e.leg.TxHash},
		"outcome": map[string]any{"status": s.Status, "reason": some(s.Reason), "leaf": s.Leaf, "authorization": s.Authorization, "transaction": some(s.Tx),
			"block": map[string]any{"hash": s.BlockHash, "number": fmt.Sprint(s.Block), "timestamp": fmt.Sprint(s.Time)}},
		"effects": map[string]any{"declaration": some(s.Declaration), "verdict": s.Effect, "which": which, "why": some(s.Why)}})
}

func judged(t *testing.T, w *worker.Worker, l store.Leg) store.State {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if err := w.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	s, err := w.Judge(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// written is the entry of a leg that has gone the whole way, and its part "effects".
func written(t *testing.T, w *worker.Worker, l store.Leg) (whole, about string) {
	t.Helper()
	s := judged(t, w, l)
	if s.Phase != store.Built {
		t.Fatalf("no evidence: %+v", s)
	}
	v, err := w.Gate(context.Background(), echo{l, func() store.State { return s }}, l)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entry.Of(v)
	if err != nil {
		t.Fatal(err)
	}
	said, err := entry.Read(e.Bytes())
	if err != nil || !said.Same(l.Index, s) {
		t.Fatalf("the entry is not read as what the worker said: %+v %v", said, err)
	}
	var x struct {
		Core struct{ Effects json.RawMessage }
	}
	if err := json.Unmarshal(e.Bytes(), &x); err != nil {
		t.Fatal(err)
	}
	return string(e.Bytes()), string(x.Core.Effects)
}

// C07-A9: what became of the declared effects stands in the entry of the leg, from the config key to the bytes.
func TestAnEntryCarriesTheVerdictOnDeclaredEffects(t *testing.T) {
	d := startDeclared(t)
	five := d.document(wants(5))
	two := d.document(wants(5), wants(6), wantsSlot(), wants(7))
	slots := d.document(wantsSlot())
	says := func(document []byte, verdict, which, why string) string {
		hash := "null"
		if document != nil {
			hash = `"` + evidence.Hash(document) + `"`
		}
		return `{"declaration":` + hash + `,"verdict":"` + verdict + `","which":[` + which + `],"why":` + why + `}`
	}
	payload, err := batchOfLegs.Pack([]effects.Call{note(5), d.declare(five)})
	if err != nil {
		t.Fatal(err)
	}
	const invalid = `"invalid_declaration"`
	on := d.must(named(t, d.right()), effects.Format)
	for _, x := range []struct {
		name string
		leg  store.Leg
		want string
	}{
		{"the event is there", d.pay(false, note(5), d.declare(five)), says(five, "met", "", "null")},
		{"the event is missing", d.pay(false, note(6), d.declare(five)), says(five, "unmet", "0", "null")},
		{"two of four are missing", d.pay(false, note(5), d.declare(two)), says(two, "unmet", "1,3", "null")},
		{"wrapped, with a planted event", d.pay(true, d.declare(five)), says(five, "unprovable", "", `"wrapped_execution"`)},
		{"a declaration that is no document", d.pay(false, note(5), d.declare([]byte("{}"))), says(nil, "unprovable", "", invalid)},
		{"declared twice", d.pay(false, note(5), d.declare(five), d.declare(five)), says(nil, "unprovable", "", invalid)},
		{"invalid, and wrapped", d.pay(true, d.declare([]byte("{}"))), says(nil, "unprovable", "", invalid)},
		{"another payload on Accumulate", d.paySigned(false, append(bytes.Clone(payload), 0), crypto.Keccak256Hash(payload), note(5), d.declare(five)), says(nil, "unprovable", "", invalid)},
		{"only slots", d.pay(false, d.declare(slots)), says(slots, "only_slots_declared", "", "null")},
		{"nothing declared", d.pay(false, note(5)), says(nil, "no_effect_declared", "", "null")},
		{"declared to another contract", d.pay(false, note(5), call(saysYes, d.declare(five).Data)), says(nil, "no_effect_declared", "", "null")},
		{"nothing declared, and wrapped", d.pay(true, note(5)), says(nil, "no_effect_declared", "", "null")},
	} {
		t.Run(x.name, func(t *testing.T) {
			if _, got := written(t, on, x.leg); got != x.want {
				t.Errorf("the entry says\n%s, want\n%s", got, x.want)
			}
		})
	}
}

// entryBefore is the hash of the entry that the worker made of the leg below before it could judge declared effects (at 9e3bf83).
const entryBefore = "0xfec436bd5eb79aff6015f3b64fd8ffd175aeddc629e912f48a28e55b8a7340c2"

// Without the key, and with it where the release names no asserter, the entry is what it was, to the byte.
func TestWithoutAnAsserterNothingChanges(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5), d.declare(d.document(wants(6))))
	want, about := written(t, d.must(simchain.Releases, ""), l)
	if got := entry.Hash([]byte(want)); got != entryBefore {
		t.Errorf("the entry has changed, to %s\n%s", got, want)
	}
	if about != `{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null}` {
		t.Fatal(about)
	}
	if got, _ := written(t, d.must(simchain.Releases, effects.Format), l); got != want {
		t.Errorf("with the key and a list of the first format:\n%s\n%s", got, want)
	}
	if _, got := written(t, d.must(named(t), effects.Format), l); got != about {
		t.Errorf("with a list of the second format that names none: %s", got)
	}
	other := d.right()
	other.ChainID = "421614"
	if _, got := written(t, d.must(named(t, other), effects.Format), l); got != about {
		t.Errorf("with the asserter of another chain: %s", got)
	}
	// Off, or misspelt, a list that names one does not even start the worker.
	for _, draft := range []string{"", "certen-effects/2", "true"} {
		if _, err := d.worker(named(t, d.right()), draft); err == nil {
			t.Errorf("draftEffects %q takes a list that names an asserter", draft)
		}
	}
	// And a worker that has such a list all the same, with the judge off, holds the leg.
	w := d.must(named(t, d.right()), effects.Format)
	w.DraftEffects = false
	if s := judged(t, w, l); s.Phase != store.Held || s.Hold != "effects_format_unfrozen" || s.Effect != "" {
		t.Errorf("%+v", s)
	}
}

// A CONTROL has no batch, so it declares nothing, whatever its payload looks like.
func TestAControlDeclaresNothing(t *testing.T) {
	d := &declared{t: t, s: simchain.Start(t, 84532), code: simchain.Accepts}
	d.s.Until(simchain.ControlCff7, true)
	d.s.Code(asserter, d.code)
	d.s.Finish()
	d.nodes = [2]*simchain.Provider{d.s.Provider(1), d.s.Provider(2)}
	raw := d.s.Intents[9]
	in, err := accumulate.Open(raw)
	if err != nil || in.Legs[0].Kind != 2 {
		t.Fatal(in, err)
	}
	l := store.Leg{Key: worker.Key(in.Legs[0], in.TxHash), Operators: 2, Record: accumulate.Record{Transaction: raw, Block: 1, Time: 1796867014,
		Receipt: accumulate.Receipt{Anchor: common.Hash(in.TxHash).Hex(), Entries: []accumulate.Entry{}}}}
	if _, got := written(t, d.must(named(t, d.right()), effects.Format), l); got != `{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null}` {
		t.Error(got)
	}
}

// An asserter counts only with the code of the release at its address, and only from the release in force.
func TestTheAsserterIsThatOfTheRelease(t *testing.T) {
	d := startDeclared(t)
	l := d.pay(false, note(5), d.declare(d.document(wants(5))))
	other := d.right()
	other.CodeHash = common.Hash{1}.Hex()
	s := judged(t, d.must(named(t, other), effects.Format), l)
	if s.Phase != store.Held || s.Hold != "evidence_refused:asserter_code" || s.Effect != "" || s.Evidence != "" || s.Status != "executed" {
		t.Errorf("another code: %+v", s)
	}
	// One node says that the code is the release's, in a proof that is not one. The other one shows the right state.
	w := d.must(named(t, other), effects.Format)
	d.nodes[0].Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			return bytes.ReplaceAll(r, []byte(crypto.Keccak256Hash(d.code).Hex()[2:]), []byte(other.CodeHash[2:])), nil
		}
		return r, nil
	})
	if s := judged(t, w, l); s.Hold != "evidence_refused:asserter_code" {
		t.Errorf("a node that lies about the code: %+v", s)
	}
	// Nobody gives the state: the leg waits under a name, and goes on when somebody does.
	w = d.must(named(t, d.right()), effects.Format)
	for _, n := range d.nodes {
		n.Set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
			if m == "eth_getProof" {
				return nil, fmt.Errorf("pruned")
			}
			return r, nil
		})
	}
	if s := judged(t, w, l); s.Hold != "state_pending" || s.Effect != "" {
		t.Errorf("without a state: %+v", s)
	}
	for _, n := range d.nodes {
		n.Set(nil)
	}
	if s, err := w.Judge(context.Background(), l); err != nil || s.Phase != store.Built || s.Effect != "met" {
		t.Errorf("the state is there again: %+v %v", s, err)
	}
	// Another address is another contract: the batch has declared nothing to it.
	other = d.right()
	other.Address = strings.ToLower(saysYes.Hex())
	if s := judged(t, d.must(named(t, other), effects.Format), l); s.Phase != store.Built || s.Effect != "no_effect_declared" {
		t.Errorf("another address: %+v", s)
	}
}
